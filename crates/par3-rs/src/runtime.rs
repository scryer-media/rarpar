//! Shared resource limits, cancellation and typed errors for incremental work.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use thiserror::Error;

#[path = "runtime_handles.rs"]
mod handles;
pub(crate) use handles::{EngineFile, IdleHandles, OpenBudgeted};
pub use handles::{HandleBudget, HandleLease};

#[path = "runtime_diagnostics.rs"]
mod diagnostics;
pub(crate) use diagnostics::StageGuard;
pub use diagnostics::{
    AdmissionSnapshot, AmplificationSnapshot, CacheSnapshot, CodecSnapshot, ExecutionDiagnostics,
    IoSnapshot, ProgressCallback, ProgressEvent, ProgressPhase, RefusalSnapshot, Stage,
    StageSnapshot, VerifyOrderSnapshot, WaitSnapshot,
};

/// Failure of an incremental engine operation. Missing bytes are not I/O errors.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum EngineError {
    /// An authenticated packet or set could not be interpreted.
    #[error(transparent)]
    Format(#[from] crate::Par3Error),
    /// A real backing-store error, with its original error chain preserved.
    #[error(transparent)]
    Io(std::io::Error),
    /// The requested work exceeds a configured resource budget.
    #[error("PAR3 resource limit: {0}")]
    ResourceLimit(ResourceLimit),
    /// Previously published source bytes changed.
    #[error("PAR3 source changed: {0:?}")]
    SourceChanged(crate::source::SourceId),
    /// A required range has not arrived, or contains a hole.
    #[error("PAR3 source {source_id:?} unavailable at {offset}")]
    Unavailable {
        /// Source containing the range.
        source_id: crate::source::SourceId,
        /// First unavailable byte.
        offset: u64,
    },
    /// The caller cancelled the operation.
    #[error("PAR3 operation cancelled")]
    Cancelled,
    /// A supported parser recognized an unsupported execution mode.
    #[error("unsupported PAR3 feature: {0}")]
    Unsupported(&'static str),
    /// A session operation cannot run in its current state.
    #[error("invalid PAR3 engine state: {0}")]
    InvalidState(&'static str),
    /// A relative path carried by a set broke a name-safety rule.
    ///
    /// Raised by set creation before any set byte is produced, and by repair
    /// before any output byte is written. The verdict depends only on the
    /// bytes of the path, so it is the same on every platform.
    #[error("unsafe PAR3 path: {0}")]
    UnsafePath(#[from] crate::paths::PathViolation),
    /// Creation stopped after installing some independently authenticated carriers.
    #[error("PAR3 output installation stopped: {cause}")]
    OutputInterrupted {
        /// Explicit destinations already installed successfully.
        installed: Vec<std::path::PathBuf>,
        /// Original cancellation or I/O failure.
        #[source]
        cause: Box<EngineError>,
    },
    /// Repair stopped after creating outputs. Installed files remain valid;
    /// temporary paths are reported so the caller can inspect or remove them.
    ///
    /// Temporaries live beneath an exclusively created `.par3-stage-*`
    /// directory in the requested output root. After removing every reported
    /// temporary, callers may remove its now-empty staging parent. A successful
    /// repair removes its empty staging directory automatically. Native repair
    /// checks the staging identity before reporting cleanup paths; if its
    /// ambient path was replaced, it removes owned temporaries through the
    /// original directory capability instead of reporting stale paths.
    #[error("PAR3 repair stopped: {cause}")]
    RepairInterrupted {
        /// Verified files already installed before the failure.
        installed: Vec<crate::session_repair::InstalledFile>,
        /// Engine-created temporary files which have not been installed.
        /// Each is inside the private staging directory described above.
        temporary: Vec<std::path::PathBuf>,
        /// Original failure, including its underlying I/O error when applicable.
        #[source]
        cause: Box<EngineError>,
    },
    /// Column repair rebuilt an extent the [`crate::session::DamageMap`]
    /// names and it still disagrees with its fingerprint, or with the bytes
    /// the metadata carries for an inline extent: the map left out
    /// damage inside that extent, or in a column of another block it was
    /// rebuilt from. Nothing was written. Damage in extents the map does not
    /// name, at other columns, is not examined and does not raise this.
    #[error("PAR3 damage map missed damage in {source_id:?} at {range:?}")]
    DamageNotCovered {
        /// Source holding the extent.
        source_id: crate::source::SourceId,
        /// The extent's file-coordinate range.
        range: std::ops::Range<u64>,
    },
    /// A forward creation input ended before its declared length.
    #[error("PAR3 forward source {source_id:?} ended at {read} of {declared} bytes")]
    ForwardSourceEnded {
        /// The input, by its index in the list given.
        source_id: crate::source::SourceId,
        /// Length the caller declared.
        declared: u64,
        /// Bytes the reader gave before it ended.
        read: u64,
    },
    /// A forward creation input had bytes past its declared length.
    #[error("PAR3 forward source {source_id:?} runs past its {declared} bytes")]
    ForwardSourceRanLong {
        /// The input, by its index in the list given.
        source_id: crate::source::SourceId,
        /// Length the caller declared.
        declared: u64,
    },
    /// The creation options need more of a forward input than one read.
    #[error("a PAR3 forward source cannot be used with {0}")]
    ForwardSourceUnsupported(ForwardUnsupported),
    /// A [`CreationOutput`](crate::creation::CreationOutput) failed part way
    /// through its commit, after publishing some of the set. An
    /// implementation returns it from
    /// [`commit`](crate::creation::CreationOutput::commit); local files report
    /// [`Self::OutputInterrupted`], which lists the paths.
    #[error("PAR3 output commit stopped part way: {cause}")]
    OutputsCommitted {
        /// What stopped the commit.
        #[source]
        cause: Box<EngineError>,
    },
}

/// A creation option that needs a second read of its sources, and so refuses
/// a source which can only be read once.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardUnsupported {
    /// [`Deduplication`](crate::creation::Deduplication): which blocks a set
    /// holds would depend on bytes that have not arrived.
    Deduplication,
    /// [`CreationOptions::store_data`](crate::creation::CreationOptions::store_data):
    /// Data packets are written from the sources after they are hashed.
    StoredData,
}

impl std::fmt::Display for ForwardUnsupported {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Deduplication => "deduplication",
            Self::StoredData => "stored data",
        })
    }
}

/// Why a budgeted request was refused.
///
/// A refusal that was never expressed in bytes — a handle ceiling, a packet
/// count, a structural bound — reports `limit` zero and [`LimitCause::Unmeasured`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ResourceLimit {
    /// Name of the structure or budget that refused the request.
    pub what: &'static str,
    /// Bytes the refused request needed, when the refusal was measured.
    pub need: usize,
    /// Configured ceiling for `what`, when the refusal was measured.
    pub limit: usize,
    /// Bytes still available under that ceiling when the request was refused.
    pub available: usize,
}

/// Whether a refused request could ever be admitted under the same ceiling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitCause {
    /// This request would still be refused if this session were alone on the
    /// budget with the same options. No amount of waiting admits it.
    ExceedsLimit,
    /// With the same options, this exact request is admitted once other
    /// reservations release.
    ///
    /// Which reservations those are is not something this type can tell: the
    /// holder may be a peer session sharing the budget, or this session's own
    /// earlier reservations — layout, evidence and assessment state are all
    /// still held when codec scratch is requested. The host decides which,
    /// using its own knowledge of what it has in flight.
    PeerContention,
    /// The refusal was not measured in bytes: it carries neither a need nor a
    /// ceiling, because the limit it broke is structural rather than a budget.
    /// A measured refusal against a ceiling of zero is `ExceedsLimit`, not
    /// this.
    Unmeasured,
}

impl ResourceLimit {
    pub(crate) const fn named(what: &'static str) -> Self {
        Self {
            what,
            need: 0,
            limit: 0,
            available: 0,
        }
    }

    pub(crate) const fn measured(
        what: &'static str,
        need: usize,
        limit: usize,
        available: usize,
    ) -> Self {
        Self {
            what,
            need,
            limit,
            available,
        }
    }

    /// Classify the refusal for a host deciding between queueing and failing.
    ///
    /// [`LimitCause::ExceedsLimit`] means "this request would still be refused
    /// if this session were alone on the budget with the same options".
    /// [`LimitCause::PeerContention`] means "with the same options, this exact
    /// request is admitted once other reservations release".
    /// [`LimitCause::Unmeasured`] means the refusal was never expressed in
    /// bytes; treat it as terminal, like `ExceedsLimit`.
    ///
    /// The distinction is the one a host needs to requeue rather than fail:
    /// `PeerContention` is worth retrying, the other two never are.
    ///
    /// A refusal is unmeasured only when it carries no byte figures at all,
    /// which is exactly what `Self::named` produces for a structural limit
    /// (an overflowed count, a geometry the engine cannot express). A positive
    /// need against a ceiling of zero is a real, measured refusal — a budget
    /// of `MemoryBudget::new(0)` admits nothing — and is reported as
    /// `ExceedsLimit`, because no release by any peer will ever admit it.
    #[must_use]
    pub fn cause(self) -> LimitCause {
        if self.need == 0 && self.limit == 0 {
            LimitCause::Unmeasured
        } else if self.need > self.limit {
            LimitCause::ExceedsLimit
        } else {
            LimitCause::PeerContention
        }
    }

    /// Whether the request could be admitted once the memory currently held —
    /// by a peer, or by this session itself — is released. An unmeasured
    /// refusal is never reported as contention.
    #[must_use]
    pub fn contended(self) -> bool {
        self.cause() == LimitCause::PeerContention
    }
}

impl std::fmt::Display for ResourceLimit {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.cause() {
            LimitCause::Unmeasured => formatter.write_str(self.what),
            LimitCause::ExceedsLimit => write!(
                formatter,
                "{} does not fit alone (needs {} bytes, ceiling {})",
                self.what, self.need, self.limit
            ),
            LimitCause::PeerContention => write!(
                formatter,
                "{} does not fit beside the memory already reserved (needs {} bytes, {} of {} available)",
                self.what, self.need, self.available, self.limit
            ),
        }
    }
}

impl EngineError {
    /// A refusal whose ceiling is structural rather than a byte count.
    pub(crate) const fn resource_limit(what: &'static str) -> Self {
        Self::ResourceLimit(ResourceLimit::named(what))
    }

    /// A refusal measured against a byte ceiling, distinguishing a request that
    /// can never fit from one a peer is currently holding out.
    pub(crate) const fn budget_limit(
        what: &'static str,
        need: usize,
        limit: usize,
        available: usize,
    ) -> Self {
        Self::ResourceLimit(ResourceLimit::measured(what, need, limit, available))
    }
}

/// Result returned by incremental engine operations.
pub type EngineResult<T> = std::result::Result<T, EngineError>;

impl From<std::io::Error> for EngineError {
    fn from(error: std::io::Error) -> Self {
        // SourceAccess and Read transport typed engine failures through io::Error.
        // Preserve all other backing-store errors exactly, including their chain.
        if error.get_ref().is_some_and(|inner| inner.is::<Self>()) {
            *error
                .into_inner()
                .expect("checked inner")
                .downcast::<Self>()
                .expect("checked type")
        } else {
            Self::Io(error)
        }
    }
}

impl EngineError {
    pub(crate) fn into_io(self) -> std::io::Error {
        match self {
            Self::Io(error) => error,
            error => std::io::Error::other(error),
        }
    }
}

/// Cloneable cooperative cancellation, independent of an async runtime.
#[derive(Clone, Debug, Default)]
pub struct CancellationToken(Arc<AtomicBool>);

impl CancellationToken {
    /// Request cancellation of every operation using this token.
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }

    /// Check cancellation between bounded units of work.
    pub fn check(&self) -> EngineResult<()> {
        if self.0.load(Ordering::Acquire) {
            Err(EngineError::Cancelled)
        } else {
            Ok(())
        }
    }
}

/// What a reservation pays for, so a refusal or a peak names a structure rather
/// than an anonymous total. Categories describe lifetimes, not allocators.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(usize)]
#[non_exhaustive]
pub enum MemoryCategory {
    /// Reservations taken by code paths that have not been categorised.
    Uncategorized,
    /// Scanner read-ahead and authenticated packet bytes held for a carrier.
    CarrierPackets,
    /// The resolved metadata tree: descriptions, paths and block checksums.
    ResolvedMetadata,
    /// Block layouts, extents and sealed verification evidence.
    LayoutEvidence,
    /// Retained assessment state, requirements and recovery references.
    Assessment,
    /// Admission caches and deduplication maps that outlive one operation.
    Caches,
    /// Lazy payload references and out-of-order verification fragments.
    QueuedPayloads,
    /// Transform fields, Cauchy coefficients and other codec tables.
    CodecTables,
    /// Per-operation codec rows, stripes, locators and syndrome banks.
    CodecScratch,
    /// Per-operation buffers for reading, hashing or searching source bytes.
    SourceScratch,
    /// Private worker pool stacks, charged until the workers are joined.
    WorkerStacks,
    /// Output path bookkeeping and staged write buffers.
    OutputStaging,
}

/// Number of distinct [`MemoryCategory`] values.
pub const MEMORY_CATEGORIES: usize = 12;

impl MemoryCategory {
    /// Every category, in ledger order.
    pub const ALL: [Self; MEMORY_CATEGORIES] = [
        Self::Uncategorized,
        Self::CarrierPackets,
        Self::ResolvedMetadata,
        Self::LayoutEvidence,
        Self::Assessment,
        Self::Caches,
        Self::QueuedPayloads,
        Self::CodecTables,
        Self::CodecScratch,
        Self::SourceScratch,
        Self::WorkerStacks,
        Self::OutputStaging,
    ];

    /// Stable lowercase name, also used when a refusal names this category.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Uncategorized => "memory budget",
            Self::CarrierPackets => "carrier and packet storage",
            Self::ResolvedMetadata => "resolved metadata",
            Self::LayoutEvidence => "layout and evidence",
            Self::Assessment => "assessment state",
            Self::Caches => "caches",
            Self::QueuedPayloads => "queued payloads",
            Self::CodecTables => "codec tables",
            Self::CodecScratch => "codec scratch",
            Self::SourceScratch => "source scratch",
            Self::WorkerStacks => "worker stacks",
            Self::OutputStaging => "output staging",
        }
    }
}

/// One category's reservations at a sampling instant.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemoryCategorySnapshot {
    /// Bytes reserved right now.
    pub current: u64,
    /// Highest `current` observed for this category.
    pub peak: u64,
    /// Reservations taken, including those already released.
    pub reservations: u64,
}

/// Categorised reservations at one sampling instant.
///
/// Categories are sampled independently, so their peaks need not have occurred
/// together and their sum is not the budget's own peak.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemoryLedger {
    entries: [MemoryCategorySnapshot; MEMORY_CATEGORIES],
}

impl MemoryLedger {
    /// Reservations attributed to one category.
    #[must_use]
    pub fn category(&self, category: MemoryCategory) -> MemoryCategorySnapshot {
        self.entries[category as usize]
    }

    /// Every category in ledger order.
    pub fn iter(&self) -> impl Iterator<Item = (MemoryCategory, MemoryCategorySnapshot)> + '_ {
        MemoryCategory::ALL
            .into_iter()
            .map(|category| (category, self.category(category)))
    }

    /// Sum of the categories' current reservations. This equals
    /// [`MemoryBudget::used`] whenever no reservation is being taken concurrently.
    #[must_use]
    pub fn current(&self) -> u64 {
        self.entries.iter().map(|entry| entry.current).sum()
    }
}

#[derive(Debug, Default)]
struct CategoryLedger {
    current: AtomicU64,
    peak: AtomicU64,
    reservations: AtomicU64,
}

impl CategoryLedger {
    fn acquire(&self, bytes: usize) {
        let bytes = bytes as u64;
        let next = self.current.fetch_add(bytes, Ordering::Relaxed) + bytes;
        self.peak.fetch_max(next, Ordering::Relaxed);
        self.reservations.fetch_add(1, Ordering::Relaxed);
    }

    fn release(&self, bytes: usize) {
        self.current.fetch_sub(bytes as u64, Ordering::Relaxed);
    }

    fn snapshot(&self) -> MemoryCategorySnapshot {
        MemoryCategorySnapshot {
            current: self.current.load(Ordering::Relaxed),
            peak: self.peak.load(Ordering::Relaxed),
            reservations: self.reservations.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug)]
struct BudgetState {
    limit: usize,
    used: AtomicUsize,
    peak: AtomicUsize,
    ledger: [CategoryLedger; MEMORY_CATEGORIES],
}

/// Granules a budget-narrowed stripe is rounded down to, largest first.
/// Stripes are read and written at whole multiples of their width from a
/// block's start, so a width that is a multiple of the page keeps those
/// transfers off partial pages, which the page cache would otherwise read back
/// before modifying. The granule is chosen per compilation target, never
/// probed: Apple targets page at 16 KiB, so a stripe cut to 4 KiB there stays
/// on partial pages and the 16 KiB cut halved a budget-narrowed repair's wall
/// time, with 4 KiB as the fallback when the room cannot hold 16 KiB. Every
/// other target pages at 4 KiB, where 16 KiB only rounds further down and
/// issues up to 1.75× more, smaller transfers for the same alignment. Every
/// granule is a multiple of every field unit.
#[cfg(target_vendor = "apple")]
pub(crate) const STRIPE_GRANULES: &[usize] = &[16 << 10, 4 << 10];
#[cfg(not(target_vendor = "apple"))]
pub(crate) const STRIPE_GRANULES: &[usize] = &[4 << 10];

/// The stripe width `room` bytes per buffer can hold when the budget, not the
/// configured target, decides it. Rounding down never charges more than the
/// room measured. A room smaller than every granule keeps the plain
/// `alignment`-multiple, so a tight budget still runs rather than refuses.
pub(crate) fn budget_stripe(room: usize, alignment: usize) -> usize {
    let granule = STRIPE_GRANULES
        .iter()
        .copied()
        .find(|granule| room >= *granule && granule.is_multiple_of(alignment))
        .unwrap_or(alignment);
    room / granule * granule
}

/// The stripe [`MemoryBudget::reserve_stripes_with_overhead`] admits for
/// `count` buffers beside `overhead` bytes when `available` bytes are free:
/// the configured `target` when it fits, else the budget's
/// [`budget_stripe`], and 0 when not one `alignment` fits.
pub(crate) fn stripe_within(
    available: usize,
    target: usize,
    count: usize,
    alignment: usize,
    overhead: usize,
) -> usize {
    if count == 0 || alignment == 0 {
        return 0;
    }
    let room = available.saturating_sub(overhead) / count;
    if room < target {
        budget_stripe(room, alignment)
    } else {
        target / alignment * alignment
    }
}

/// A caller-owned allocation budget that may be shared across sessions.
///
/// Reservations precede allocation and include conservative bookkeeping costs.
/// Caller-owned sources and the allocator's own metadata are outside this budget.
#[derive(Clone, Debug)]
pub struct MemoryBudget(Arc<BudgetState>);

impl MemoryBudget {
    /// Create a budget with an explicit byte ceiling.
    #[must_use]
    pub fn new(limit: usize) -> Self {
        Self(Arc::new(BudgetState {
            limit,
            used: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            ledger: std::array::from_fn(|_| CategoryLedger::default()),
        }))
    }

    /// Categorised reservations. Reading the ledger allocates nothing, takes no
    /// lock, and does not synchronise the categories with each other.
    #[must_use]
    pub fn ledger(&self) -> MemoryLedger {
        MemoryLedger {
            entries: std::array::from_fn(|index| self.0.ledger[index].snapshot()),
        }
    }

    /// Whether this handle and `other` are clones of the same budget.
    ///
    /// A budget is shared by cloning it, so two handles are the same ledger
    /// only when they point at the same state; two `MemoryBudget::new` calls
    /// with the same ceiling are two separate budgets.
    #[must_use]
    pub fn is_same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Configured ceiling.
    #[must_use]
    pub fn limit(&self) -> usize {
        self.0.limit
    }

    /// Bytes currently reserved.
    #[must_use]
    pub fn used(&self) -> usize {
        self.0.used.load(Ordering::Acquire)
    }

    /// Highest concurrent reservation observed.
    #[must_use]
    pub fn peak(&self) -> usize {
        self.0.peak.load(Ordering::Acquire)
    }

    /// Start the peak over from what is reserved now.
    #[cfg(test)]
    pub(crate) fn reset_peak(&self) {
        self.0.peak.store(self.used(), Ordering::Release);
    }

    /// Bytes available for another reservation.
    #[must_use]
    pub fn available(&self) -> usize {
        self.limit().saturating_sub(self.used())
    }

    /// Reserve aligned stripes atomically, sized from what the budget has now.
    ///
    /// The width is computed, not searched. Halving a request until something
    /// fits is an allocate-fail-wake loop: it charges the budget once per
    /// failed step and reports only the last failure. One recomputation is
    /// allowed because a peer may take bytes between reading the headroom and
    /// reserving it; after that the request is refused with honest numbers
    /// rather than retried again.
    pub(crate) fn reserve_stripes(
        &self,
        category: MemoryCategory,
        target: usize,
        count: usize,
        alignment: usize,
    ) -> EngineResult<(usize, Reservation)> {
        self.reserve_stripes_with_overhead(category, target, count, alignment, 0)
    }

    pub(crate) fn reserve_stripes_with_overhead(
        &self,
        category: MemoryCategory,
        target: usize,
        count: usize,
        alignment: usize,
        overhead: usize,
    ) -> EngineResult<(usize, Reservation)> {
        if count == 0 || alignment == 0 {
            return Err(EngineError::InvalidState("invalid repair stripe layout"));
        }
        for attempt in 0..2 {
            let stripe = stripe_within(self.available(), target, count, alignment, overhead);
            if stripe == 0 {
                break;
            }
            match self.reserve_as(category, stripe * count + overhead) {
                Ok(reservation) => return Ok((stripe, reservation)),
                // A peer moved between the measurement and the charge. Measure
                // once more against what it left, then stop.
                Err(EngineError::ResourceLimit(_)) if attempt == 0 => {}
                Err(error) => return Err(error),
            }
        }
        Err(EngineError::budget_limit(
            "minimum repair stripe",
            alignment.saturating_mul(count).saturating_add(overhead),
            self.limit(),
            self.available(),
        ))
    }

    /// Reserve without naming a structure. Kept for call sites that have not
    /// been categorised; the ledger reports these as `Uncategorized`.
    pub(crate) fn reserve(&self, bytes: usize) -> EngineResult<Reservation> {
        self.reserve_as(MemoryCategory::Uncategorized, bytes)
    }

    pub(crate) fn reserve_as(
        &self,
        category: MemoryCategory,
        bytes: usize,
    ) -> EngineResult<Reservation> {
        self.charge(category, bytes)?;
        Ok(Reservation {
            budget: self.clone(),
            category,
            bytes,
        })
    }

    fn charge(&self, category: MemoryCategory, bytes: usize) -> EngineResult<()> {
        let mut previous = self.used();
        loop {
            let Some(next) = previous
                .checked_add(bytes)
                .filter(|next| *next <= self.limit())
            else {
                return Err(EngineError::budget_limit(
                    category.name(),
                    bytes,
                    self.limit(),
                    self.limit().saturating_sub(previous),
                ));
            };
            match self.0.used.compare_exchange_weak(
                previous,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.0.peak.fetch_max(next, Ordering::AcqRel);
                    self.0.ledger[category as usize].acquire(bytes);
                    return Ok(());
                }
                Err(current) => previous = current,
            }
        }
    }
}

#[derive(Debug)]
pub(crate) struct Reservation {
    budget: MemoryBudget,
    category: MemoryCategory,
    bytes: usize,
}

impl Reservation {
    pub(crate) fn shrink_to(&mut self, bytes: usize) {
        assert!(bytes <= self.bytes, "reservation can only shrink");
        let released = self.bytes - bytes;
        self.budget.0.used.fetch_sub(released, Ordering::AcqRel);
        self.budget.0.ledger[self.category as usize].release(released);
        self.bytes = bytes;
    }
    /// Take `bytes` more of the same category, or leave the reservation intact.
    /// Growing an existing reservation keeps one unwind point for a sequence of
    /// allocations, so a refusal part-way through releases everything it took.
    pub(crate) fn grow_by(&mut self, bytes: usize) -> EngineResult<()> {
        self.budget.charge(self.category, bytes)?;
        self.bytes += bytes;
        Ok(())
    }
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }
    pub(crate) fn category(&self) -> MemoryCategory {
        self.category
    }
    pub(crate) fn belongs_to(&self, budget: &MemoryBudget) -> bool {
        Arc::ptr_eq(&self.budget.0, &budget.0)
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.budget.0.used.fetch_sub(self.bytes, Ordering::AcqRel);
        self.budget.0.ledger[self.category as usize].release(self.bytes);
    }
}

/// Cumulative scanning work shared across scanners and retained sessions.
/// Each requested read is charged before I/O, including short reads, holes,
/// replay and explicit seeks. Charges are not released when a scanner is dropped.
#[derive(Clone, Debug)]
pub struct ScanWorkBudget(Arc<ScanWorkState>);

#[derive(Debug)]
struct ScanWorkState {
    limit: u64,
    used: AtomicU64,
}

impl ScanWorkBudget {
    /// Bound cumulative requested carrier bytes, independently of allocation.
    pub fn new(limit: u64) -> Self {
        Self(Arc::new(ScanWorkState {
            limit,
            used: AtomicU64::new(0),
        }))
    }
    /// Cumulative byte-read requests admitted so far.
    pub fn used(&self) -> u64 {
        self.0.used.load(Ordering::Acquire)
    }
    /// Configured work ceiling.
    pub fn limit(&self) -> u64 {
        self.0.limit
    }
    // `try_update`, its newer name, is not in the minimum supported Rust.
    #[allow(deprecated)]
    pub(crate) fn charge(&self, bytes: usize) -> EngineResult<()> {
        self.0
            .used
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(bytes as u64)
                    .filter(|next| *next <= self.0.limit)
            })
            .map(|_| ())
            .map_err(|_| EngineError::resource_limit("cumulative scanning work"))
    }
    /// Return part of a charge whose request came back short.
    pub(crate) fn refund(&self, bytes: usize) {
        self.0.used.fetch_sub(bytes as u64, Ordering::AcqRel);
    }
}

/// How verification, and creation's hash pass
/// ([`crate::creation::CreationPlan`]), read one source file of 8 MiB or
/// more while a worker pool hashes it. The engine never inspects the storage:
/// the caller, which knows what its files sit on, picks the shape. Every shape
/// issues the same reads, at the same offsets and sizes, and gives the same
/// evidence and the same created set; only the order and the concurrency of
/// the reads differ.
///
/// The default is [`ReadStrategy::Positioned`] on every worker. Where a
/// shape cannot run, the file is read by one reader in file order, as under
/// [`ReadStrategy::Sequential`]: for a source under 8 MiB, outside a worker
/// pool, under sliding deduplication in creation, for an access without
/// [`crate::source::SourceAccess::positioned_reads`] (a stream, or disk
/// reads with handle caching off), when the memory budget admits fewer than
/// two window buffers (in verification, with the hashes of the windows
/// queued for each reader) or, in creation, for the list of a buffer's
/// reads (one entry per stripe), and, under [`ReadStrategy::Prefetch`], when the
/// access gives no readahead advice or its first advice fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReadStrategy {
    /// One reader in file order, hashing on every worker. Suited to storage
    /// that serves one stream best and gives no readahead advice.
    Sequential,
    /// Up to `readers` workers take adjacent windows of the file (the
    /// sequential read size, 1 MiB by default) from a shared queue in file
    /// order, read each at its offset and hash it, so several reads of one
    /// file are in flight at once. Suited to flash storage and to files in
    /// the page cache. The count is capped by the worker count and by what
    /// the memory budget admits for one window buffer per reader.
    Positioned {
        /// Most reads of one file in flight at once.
        readers: usize,
    },
    /// [`ReadStrategy::Positioned`], with readahead advice
    /// ([`crate::source::SourceAccess::advise`]) given in file order, one
    /// window at a time, up to `ahead` bytes in front of the windows being
    /// read, so the storage sees one ordered stream and the readers copy
    /// from the page cache. Suited to rotating disks. Each advice is one
    /// extra system call per window, counted by
    /// [`crate::runtime::ExecutionDiagnostics::source_advice`]. On macOS the
    /// advised pages enter the page cache even for handles opened to bypass
    /// it.
    Prefetch {
        /// Most workers copying and hashing windows at once.
        readers: usize,
        /// Bytes the advice runs ahead of the windows being read.
        ahead: u64,
    },
}

impl Default for ReadStrategy {
    fn default() -> Self {
        Self::positioned()
    }
}

impl ReadStrategy {
    /// [`ReadStrategy::Prefetch`]'s distance ahead unless a caller picks one.
    pub const DEFAULT_PREFETCH_AHEAD: u64 = 64 << 20;

    /// Positioned reads on every worker.
    #[must_use]
    pub fn positioned() -> Self {
        Self::Positioned {
            readers: usize::MAX,
        }
    }

    /// Prefetch [`Self::DEFAULT_PREFETCH_AHEAD`] ahead, copying on every
    /// worker.
    #[must_use]
    pub fn prefetch() -> Self {
        Self::Prefetch {
            readers: usize::MAX,
            ahead: Self::DEFAULT_PREFETCH_AHEAD,
        }
    }

    /// Readers this shape allows, before the worker and budget caps:
    /// `None` for [`ReadStrategy::Sequential`].
    pub(crate) fn readers(self) -> Option<usize> {
        match self {
            Self::Sequential => None,
            Self::Positioned { readers } | Self::Prefetch { readers, .. } => Some(readers),
        }
    }

    /// Bytes of advice ahead, for [`ReadStrategy::Prefetch`] only.
    pub(crate) fn ahead(self) -> Option<u64> {
        match self {
            Self::Prefetch { ahead, .. } => Some(ahead),
            _ => None,
        }
    }
}

/// Synchronous execution controls for a session.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ExecutionOptions {
    /// Total allocation budget, including retained state.
    pub memory: MemoryBudget,
    /// Cumulative carrier scanning requests; clones share the same ceiling.
    pub scan_work: ScanWorkBudget,
    /// Per-session retained-state ceiling, also charged to `memory`.
    pub retained_bytes: usize,
    /// Maximum native workers. One is useful for hosts scheduling many jobs.
    pub workers: usize,
    /// FFT butterfly CPU selection; `kernel()` reports the detected shuffle ISA.
    /// This does not change the independent Cauchy dispatch.
    pub fft_backend: reedsolomon_rs::gf_simd::LinearBackend,
    /// FFT repair decoder. [`crate::fft::FftDecoder::Auto`], the default,
    /// picks per cohort; forcing one lets a caller or benchmark compare the
    /// two on the same set. A repair whose damaged cohorts all take the
    /// matrix decoder runs it on at most `max(3, 2 + largest_cohort_loss / 2)`
    /// workers, whichever choice put them there.
    pub fft_decoder: crate::fft::FftDecoder,
    /// Whether disk verification hashes a file whole before its extents.
    /// Whole first, an intact file is read once, and a file the whole-file
    /// hash does not settle is read a second time to hash its extents. Side
    /// by side, the extents and the whole file are hashed in one pass, so a
    /// damaged file is read once and an intact one pays for both hashes.
    /// `None`, the default, picks by [`crate::source::SourceAccess::mount_kind`]:
    /// side by side on a remote mount, whole first on a local or unknown one.
    /// A forced value wins over the mount kind, so benchmarks can measure
    /// both orders on the same build; the evidence is identical either way.
    #[doc(hidden)]
    pub disk_verify_whole_first: Option<bool>,
    /// How verification and creation's hash pass read a source file. The
    /// engine never inspects the storage: the caller, which knows what the
    /// files sit on, picks the shape. The default is
    /// [`ReadStrategy::Positioned`] on every worker. In creation the readers
    /// fill the hash pass's buffers, which the pool hashes as before.
    pub read_strategy: ReadStrategy,
    /// Maximum concurrently open engine-owned handles.
    pub open_handles: usize,
    /// Shared handle ceiling across cloned options and cooperating providers.
    pub handles: HandleBudget,
    /// Target I/O and arithmetic stripe size; execution may use smaller stripes.
    pub stripe_bytes: usize,
    /// Maximum losses in one Cauchy solve, independent of buffer size.
    /// Defaults to [`crate::cauchy::CodecLimits::DEFAULT_MAX_LOST_BLOCKS`].
    /// Raise only when the caller accepts the quadratic coefficient work.
    pub max_cauchy_lost_blocks: u64,
    /// Cancellation shared with the host.
    pub cancel: CancellationToken,
    /// Shared cumulative counters and stage timings; clones aggregate work.
    pub diagnostics: ExecutionDiagnostics,
    /// Optional synchronous observer. Callbacks must be short and must not panic.
    pub progress: Option<ProgressCallback>,
}

impl Default for ExecutionOptions {
    fn default() -> Self {
        Self {
            memory: MemoryBudget::new(default_memory_bytes()),
            scan_work: ScanWorkBudget::new(1 << 40),
            retained_bytes: 64 << 20,
            workers: std::thread::available_parallelism().map_or(1, usize::from),
            fft_backend: reedsolomon_rs::gf_simd::LinearBackend::Auto,
            fft_decoder: crate::fft::FftDecoder::Auto,
            disk_verify_whole_first: None,
            read_strategy: ReadStrategy::positioned(),
            open_handles: 32,
            handles: HandleBudget::new(32),
            stripe_bytes: 64 << 10,
            max_cauchy_lost_blocks: crate::cauchy::CodecLimits::DEFAULT_MAX_LOST_BLOCKS,
            cancel: CancellationToken::default(),
            diagnostics: ExecutionDiagnostics::default(),
            progress: None,
        }
    }
}

/// The smallest default verification and repair budget, and the one a host
/// whose memory cannot be read gets.
pub const DEFAULT_MEMORY_MIN_BYTES: usize = 128 << 20;
/// The largest default verification and repair budget.
pub const DEFAULT_MEMORY_MAX_BYTES: usize = 512 << 20;
/// The smallest default creation budget, and the one a host whose memory
/// cannot be read gets.
pub const DEFAULT_CREATION_MEMORY_MIN_BYTES: usize = 256 << 20;
/// The largest default creation budget on a 32-bit target.
pub const DEFAULT_CREATION_MEMORY_32_BIT_MAX_BYTES: usize = 1 << 30;

/// The memory budget [`ExecutionOptions::default`] gives verification and
/// repair: an eighth of the memory the host gives this process
/// ([`hostmem_scryer_media::host_memory`], its cgroup limit when that is smaller), held
/// between [`DEFAULT_MEMORY_MIN_BYTES`] and [`DEFAULT_MEMORY_MAX_BYTES`].
/// That is 512 MiB on a host with 4 GiB or more and 128 MiB on one with
/// 1 GiB or less, the derivation `par2-rs` repair uses. Read once per
/// process.
#[must_use]
pub fn default_memory_bytes() -> usize {
    static LIMIT: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *LIMIT.get_or_init(|| memory_bytes_for(hostmem_scryer_media::host_memory()))
}

/// The memory budget [`ExecutionOptions::for_creation`] gives creation: an
/// eighth of the memory the host gives this process, at least
/// [`DEFAULT_CREATION_MEMORY_MIN_BYTES`], and at most
/// [`DEFAULT_CREATION_MEMORY_32_BIT_MAX_BYTES`] on a 32-bit target, the
/// derivation `par2-rs` creation uses. Read once per process.
#[must_use]
pub fn default_creation_memory_bytes() -> usize {
    static LIMIT: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *LIMIT.get_or_init(|| {
        usize::try_from(creation_memory_bytes_for(
            hostmem_scryer_media::host_memory(),
            usize::BITS,
        ))
        .unwrap_or(usize::MAX)
    })
}

/// The largest address on a target with `address_bits`-bit pointers.
fn address_max(address_bits: u32) -> u64 {
    if address_bits >= 64 {
        u64::MAX
    } else {
        (1 << address_bits) - 1
    }
}

fn memory_bytes_for(host: Option<u64>) -> usize {
    host.map(|bytes| usize::try_from(bytes / 8).unwrap_or(usize::MAX))
        .unwrap_or(DEFAULT_MEMORY_MIN_BYTES)
        .clamp(DEFAULT_MEMORY_MIN_BYTES, DEFAULT_MEMORY_MAX_BYTES)
}

/// The creation budget for a host with `host` bytes on a target with
/// `address_bits`-bit pointers, computed in `u64` so that any target's
/// arithmetic can be checked on any host.
fn creation_memory_bytes_for(host: Option<u64>, address_bits: u32) -> u64 {
    let floor = DEFAULT_CREATION_MEMORY_MIN_BYTES as u64;
    let limit = host
        .map(|bytes| (bytes / 8).min(address_max(address_bits)))
        .unwrap_or(floor)
        .max(floor);
    if address_bits < 64 {
        limit.min(DEFAULT_CREATION_MEMORY_32_BIT_MAX_BYTES as u64)
    } else {
        limit
    }
}

/// Budget a codec leaves untouched when it stages extra source stripes for
/// grouped arithmetic: a widest stripe, which covers the small scratch a read
/// may reserve part-way through a walk. Those stripes only ever come out of
/// what is left beyond it, so staging them never refuses work that ran before.
pub(crate) const SOURCE_GROUP_SLACK: usize = 64 << 10;

/// Private pools join their workers before releasing stack reservations.
pub(crate) struct WorkerPool {
    pool: Option<rayon::ThreadPool>,
    threads: Vec<std::thread::JoinHandle<()>>,
    _memory: Reservation,
}

impl WorkerPool {
    const STACK_BYTES: usize = 256 << 10;
    pub(crate) const WORKER_BYTES: usize = Self::STACK_BYTES + (64 << 10);

    pub(crate) fn for_work_with_scratch(
        options: &ExecutionOptions,
        maximum: usize,
        per_worker: usize,
    ) -> EngineResult<Option<Self>> {
        let workers = options
            .workers
            .min(maximum)
            .min(options.memory.available() / Self::WORKER_BYTES.saturating_add(per_worker));
        Self::for_work(options, workers, workers.saturating_mul(per_worker))
    }

    /// Stacks `for_work` charges for `maximum` units when memory does not
    /// narrow it: zero when the stage would run on the calling thread anyway.
    pub(crate) fn unnarrowed_bytes(options: &ExecutionOptions, maximum: usize) -> usize {
        let workers = options.workers.min(maximum);
        if workers < 2 {
            0
        } else {
            workers.saturating_mul(Self::WORKER_BYTES)
        }
    }

    pub(crate) fn for_work(
        options: &ExecutionOptions,
        maximum: usize,
        headroom: usize,
    ) -> EngineResult<Option<Self>> {
        options.validate()?;
        let wanted = options.workers.min(maximum).max(1);
        let workers = options
            .workers
            .min(maximum)
            .min(options.memory.available().saturating_sub(headroom) / Self::WORKER_BYTES);
        // Shrinking the worker count is the first thing pressure takes, and a
        // stage that ends up serial says so rather than failing.
        options.diagnostics.note_workers(workers.max(1), wanted);
        if workers < 2 {
            return Ok(None);
        }
        let memory = options
            .memory
            .reserve_as(MemoryCategory::WorkerStacks, workers * Self::WORKER_BYTES)?;
        let mut threads = Vec::with_capacity(workers);
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .stack_size(Self::STACK_BYTES)
            .spawn_handler(|worker| {
                threads.push(
                    std::thread::Builder::new()
                        .stack_size(Self::STACK_BYTES)
                        .spawn(move || worker.run())?,
                );
                Ok(())
            })
            .build();
        match pool {
            Ok(pool) => Ok(Some(Self {
                pool: Some(pool),
                threads,
                _memory: memory,
            })),
            Err(error) => {
                for thread in threads {
                    let _ = thread.join();
                }
                Err(EngineError::Io(std::io::Error::other(error)))
            }
        }
    }

    pub(crate) fn pool(&self) -> &rayon::ThreadPool {
        self.pool.as_ref().expect("live worker pool")
    }

    /// Threads this pool was admitted, which is what a stage should tile its
    /// work by. It is at most the count the caller asked for and is often
    /// fewer, because `for_work` narrows under memory pressure.
    pub(crate) fn current_num_threads(&self) -> usize {
        self.pool().current_num_threads()
    }

    /// Bytes this pool's stacks hold of the budget.
    pub(crate) fn reserved_bytes(&self) -> usize {
        self._memory.bytes()
    }
}

impl Drop for WorkerPool {
    fn drop(&mut self) {
        drop(self.pool.take());
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

impl ExecutionOptions {
    /// The defaults with the memory budget creation takes by default,
    /// [`default_creation_memory_bytes`]; [`CreationOptions::default`] uses
    /// them. Verification and repair take [`Self::default`].
    ///
    /// [`CreationOptions::default`]: crate::creation::CreationOptions
    #[must_use]
    pub fn for_creation() -> Self {
        Self {
            memory: MemoryBudget::new(default_creation_memory_bytes()),
            ..Self::default()
        }
    }

    pub(crate) fn validate(&self) -> EngineResult<()> {
        if self.workers == 0
            || self.open_handles == 0
            || self.stripe_bytes == 0
            || matches!(
                self.read_strategy,
                ReadStrategy::Positioned { readers: 0 } | ReadStrategy::Prefetch { readers: 0, .. }
            )
        {
            return Err(EngineError::InvalidState(
                "execution limits must be nonzero",
            ));
        }
        self.cancel.check()
    }
}

#[cfg(test)]
mod stripe_tests {
    use super::*;

    /// On a 32-bit target the creation budget grows with the host up to its
    /// cap and stays there: an eighth of the host that does not fit the
    /// address space saturates instead of falling back to the floor.
    #[test]
    fn the_32_bit_creation_budget_is_monotonic_in_host_memory() {
        const GIB: u64 = 1 << 30;
        assert_eq!(creation_memory_bytes_for(Some(4 * GIB), 32), 512 << 20);
        assert_eq!(creation_memory_bytes_for(Some(16 * GIB), 32), 1 << 30);
        assert_eq!(creation_memory_bytes_for(Some(64 * GIB), 32), 1 << 30);
        let mut previous = 0;
        for gib in 0..=256 {
            let limit = creation_memory_bytes_for(Some(gib * GIB), 32);
            assert!(limit >= previous, "{gib} GiB: {limit} < {previous}");
            previous = limit;
        }
    }

    #[test]
    fn default_budgets_take_an_eighth_of_the_host_within_their_bounds() {
        const GIB: u64 = 1 << 30;
        assert_eq!(memory_bytes_for(None), 128 << 20);
        assert_eq!(memory_bytes_for(Some(GIB / 2)), 128 << 20);
        assert_eq!(memory_bytes_for(Some(2 * GIB)), 256 << 20);
        assert_eq!(memory_bytes_for(Some(4 * GIB)), 512 << 20);
        assert_eq!(memory_bytes_for(Some(64 * GIB)), 512 << 20);
        assert_eq!(memory_bytes_for(Some(u64::MAX)), 512 << 20);
        assert_eq!(creation_memory_bytes_for(None, 64), 256 << 20);
        assert_eq!(creation_memory_bytes_for(Some(GIB), 64), 256 << 20);
        assert_eq!(creation_memory_bytes_for(Some(16 * GIB), 64), 2 << 30);
        assert_eq!(creation_memory_bytes_for(Some(64 * GIB), 64), 8 << 30);
        assert_eq!(creation_memory_bytes_for(Some(u64::MAX), 32), 1 << 30);
        let creation = ExecutionOptions::for_creation();
        assert_eq!(creation.memory.limit(), default_creation_memory_bytes());
        assert_eq!(
            ExecutionOptions::default().memory.limit(),
            default_memory_bytes()
        );
    }

    /// PR #73 round 2, finding 6. `cause` filed every refusal with a zero
    /// ceiling as `Unmeasured`, so a budget of zero — which refuses everything
    /// with an honest need and an honest ceiling — was reported as a refusal
    /// that carried no numbers, and a host reading it could not tell a real
    /// exhausted budget from an overflowed count. Only a refusal with neither
    /// figure is unmeasured now.
    #[test]
    fn a_zero_ceiling_refuses_with_numbers_and_says_so() {
        let budget = MemoryBudget::new(0);
        let Err(EngineError::ResourceLimit(limit)) =
            budget.reserve_as(MemoryCategory::CodecTables, 4096)
        else {
            panic!("a zero budget admitted a reservation");
        };
        assert_eq!(limit.need, 4096);
        assert_eq!(limit.limit, 0);
        assert_eq!(limit.cause(), LimitCause::ExceedsLimit);
        assert!(!limit.contended(), "no peer can ever release this");
        let text = limit.to_string();
        assert!(
            text.contains("4096") && text.contains("ceiling 0"),
            "Display dropped the figures: {text}"
        );

        // The structural constructor is the one that carries no figures, and
        // it is the only shape left that reports `Unmeasured`.
        let structural = ResourceLimit::named("layout runs");
        assert_eq!(structural.need, 0);
        assert_eq!(structural.limit, 0);
        assert_eq!(structural.cause(), LimitCause::Unmeasured);
        assert_eq!(structural.to_string(), "layout runs");

        // A measured refusal can never carry need == 0: a zero-byte charge is
        // admitted even by a zero budget, so nothing else lands in that shape.
        assert!(
            budget.reserve_as(MemoryCategory::CodecTables, 0).is_ok(),
            "a zero-byte charge was refused, which would be an unmeasured shape"
        );
    }

    #[test]
    fn verification_workers_include_only_admitted_scratch() {
        let options = ExecutionOptions {
            workers: 8,
            memory: MemoryBudget::new(1 << 20),
            ..ExecutionOptions::default()
        };
        let pool = WorkerPool::for_work_with_scratch(&options, 8, 128 << 10)
            .unwrap()
            .expect("two workers and their scratch fit");
        assert_eq!(pool.pool().current_num_threads(), 2);
        let scratch = options.memory.reserve(2 * (128 << 10)).unwrap();
        assert!(options.memory.used() <= options.memory.limit());
        drop(scratch);
        drop(pool);
        assert_eq!(options.memory.used(), 0);
    }

    /// A stripe the budget narrows is cut to whole granules of the target's
    /// page (16 KiB on Apple targets, falling back to 4 KiB; 4 KiB elsewhere),
    /// so the reads and writes at multiples of it stay page-aligned; a budget
    /// that cannot hold one granule, and a target the budget does not narrow,
    /// keep the field-unit rounding they had.
    #[test]
    fn budget_narrowed_stripes_round_down_to_whole_granules() {
        // 49_152 is a whole number of both 16 KiB and 4 KiB granules.
        assert_eq!(budget_stripe(50_316, 2), 49_152);
        assert_eq!(budget_stripe(50_317, 1), 49_152);
        let narrow = if cfg!(target_vendor = "apple") {
            16_384
        } else {
            28_672
        };
        assert_eq!(budget_stripe(30_000, 2), narrow);
        assert_eq!(budget_stripe(16_384, 2), 16_384);
        assert_eq!(budget_stripe(16_383, 2), 12_288);
        assert_eq!(budget_stripe(4096, 2), 4096);
        assert_eq!(budget_stripe(4095, 2), 4094);
        assert_eq!(budget_stripe(4095, 1), 4095);
        assert_eq!(budget_stripe(1, 2), 0);

        // Narrowed by the budget: whole granules, never more than measured.
        let memory = MemoryBudget::new(3 * 50_317 + 64);
        let (stripe, reservation) = memory
            .reserve_stripes_with_overhead(MemoryCategory::CodecScratch, 64 << 10, 3, 2, 64)
            .unwrap();
        assert_eq!(stripe, 49_152);
        assert_eq!(memory.used(), 3 * 49_152 + 64);
        drop(reservation);

        // Too small for one granule: the GF(2^16) unit still decides.
        let memory = MemoryBudget::new(3 * 4001);
        let (stripe, reservation) = memory
            .reserve_stripes(MemoryCategory::CodecScratch, 64 << 10, 3, 2)
            .unwrap();
        assert_eq!(stripe, 4000);
        drop(reservation);

        // Not narrowed: the configured target is used as given, unrounded.
        let memory = MemoryBudget::new(1 << 20);
        let (stripe, reservation) = memory
            .reserve_stripes(MemoryCategory::CodecScratch, 5001, 3, 2)
            .unwrap();
        assert_eq!(stripe, 5000);
        drop(reservation);
        assert_eq!(memory.used(), 0);
    }

    #[test]
    fn aligned_stripes_share_and_release_the_physical_budget() {
        let memory = MemoryBudget::new(1024);
        let held = memory.reserve(400).unwrap();
        let (stripe, reservation) = memory
            .reserve_stripes(MemoryCategory::CodecScratch, 1024, 3, 2)
            .unwrap();
        assert_eq!(stripe, 208);
        assert_eq!(memory.used(), 1024);
        assert!(
            memory
                .reserve_stripes(MemoryCategory::CodecScratch, 8, 2, 2)
                .is_err()
        );
        drop(reservation);
        drop(held);
        assert_eq!(memory.used(), 0);
        assert!(
            memory
                .reserve_stripes(MemoryCategory::CodecScratch, 8, 0, 2)
                .is_err()
        );
        assert!(
            memory
                .reserve_stripes(MemoryCategory::CodecScratch, 8, 2, 0)
                .is_err()
        );
        assert!(
            memory
                .reserve_stripes(MemoryCategory::CodecScratch, 1, 2, 2)
                .is_err()
        );
    }
}
