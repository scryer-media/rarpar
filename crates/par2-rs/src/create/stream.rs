//! PAR2 creation from bytes that arrive once, in order, with no paths, seeks
//! or second read.
//!
//! [`Par2StreamCreator`] runs the same forward encoder, fused source hashing
//! and packet building as [`Par2Creator`](super::Par2Creator) in its
//! single-pass shape: every source slice is read once, hashed from the bytes
//! the encoder stages, and folded into recovery rows that stay in memory until
//! [`Par2StreamCreator::finish`]. The packets then go to a caller-supplied
//! [`Par2PacketSink`], each one complete and in an order that needs no seek.

use std::cell::RefCell;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;

use crate::checksum::{Md5State, md5};
use crate::error::{Par2Error, Result};
use crate::packet::encode::{encode_header, start_streamed_hash};
use crate::packet::header::{HEADER_SIZE, TYPE_RECOVERY};
use crate::types::{
    CancellationToken, MAX_FILES_PER_SET, MAX_SLICES_PER_FILE, MAX_TOTAL_INPUT_SLICES,
    ProgressCallback, RecoveryExponent, RecoverySetId,
};

use super::CreateByteObserver;
use super::encode::{
    EncodeAttempt, ForwardEncoder, ForwardEncoderOptions, ForwardKernel, ForwardRecoverySink,
    ForwardSourceProvider, StripePolicy,
};
use super::output::{ExpectedPacket, critical_packets_for, encode_creator_packet};
use super::source::{CreationSource, FusedSourceHasher};
use super::transform::TransformPolicy;

const MAX_RECOVERY_EXPONENT: u32 = 65_535;
const MAX_PAR2_NAME_BYTES: usize = 100_000;

/// The set id and critical packets settled once the source hashes are in,
/// filled by the hook before the rows reach the sink.
type FinishedPackets = RefCell<Option<(RecoverySetId, Vec<(PacketKind, Vec<u8>)>)>>;

/// One source file of a streamed set, declared before any byte is fed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamFile {
    /// Name recorded in the file description packet, using `/` separators.
    pub par2_name: String,
    /// Exact length of the bytes that will be fed.
    pub length: u64,
    /// MD5 of the file's first 16 KiB (of the whole file when shorter).
    ///
    /// Required for every non-empty file when the set has two or more
    /// non-empty files: PAR2 orders input slices by file identifier, the
    /// identifier depends on this digest, and the recovery arithmetic weights
    /// each slice by its place in that order. A set of one non-empty file
    /// needs none. When given, the fed bytes are checked against it.
    pub prefix_md5: Option<[u8; 16]>,
}

/// Options for [`Par2StreamCreator`].
pub struct StreamCreatorOptions {
    /// Slice size in bytes: nonzero and a multiple of 4.
    pub slice_size: u64,
    /// Every source file, in the order the bytes will be fed.
    pub files: Vec<StreamFile>,
    /// Recovery blocks to create; at least one.
    pub recovery_count: u32,
    /// Exponent of the first recovery block.
    pub first_exponent: u32,
    /// Memory budget for the encoder, as [`Par2CreatorOptions::memory_limit`].
    ///
    /// [`Par2CreatorOptions::memory_limit`]: super::Par2CreatorOptions::memory_limit
    pub memory_limit: Option<usize>,
    /// Arithmetic path; `Auto` follows the creator's runtime ladder.
    pub forward_kernel: ForwardKernel,
    /// Cooperative cancellation.
    pub cancellation: CancellationToken,
    /// Optional progress callback, as for [`Par2Creator`](super::Par2Creator).
    pub progress: Option<ProgressCallback>,
    /// Also build the BLAKE3 index packet.
    #[cfg(feature = "blake3")]
    pub blake3_index: bool,
}

impl StreamCreatorOptions {
    /// Options with the default memory limit, kernel and first exponent.
    pub fn new(slice_size: u64, files: Vec<StreamFile>, recovery_count: u32) -> Self {
        Self {
            slice_size,
            files,
            recovery_count,
            first_exponent: 0,
            memory_limit: None,
            forward_kernel: ForwardKernel::Auto,
            cancellation: CancellationToken::default(),
            progress: None,
            #[cfg(feature = "blake3")]
            blake3_index: false,
        }
    }
}

/// What a packet handed to a [`Par2PacketSink`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PacketKind {
    /// The main packet.
    Main,
    /// One file description packet.
    FileDescription,
    /// One input file slice checksum packet.
    SliceChecksums,
    /// The creator packet.
    Creator,
    /// One recovery slice packet.
    Recovery,
    /// The BLAKE3 index packet.
    Blake3Index,
}

impl PacketKind {
    /// Whether the packet is one of the set's critical packets, which a
    /// writer usually repeats in several volumes.
    pub fn is_critical(self) -> bool {
        matches!(
            self,
            Self::Main | Self::FileDescription | Self::SliceChecksums | Self::Creator
        )
    }
}

/// Destination of a streamed set's packets.
pub trait Par2PacketSink {
    /// One complete packet, as the concatenation of `parts`. Packets arrive
    /// in their final form and are never revisited. A recovery packet's
    /// payload parts borrow the encoder's buffers and are valid only for the
    /// call.
    fn packet(&mut self, kind: PacketKind, parts: &[&[u8]]) -> Result<()>;
}

/// Result of a creation that handed its packets to a [`Par2PacketSink`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamCreateOutcome {
    /// Recovery set identifier written into every packet.
    pub recovery_set_id: RecoverySetId,
    /// Source slices across the set.
    pub source_slice_count: u32,
    /// Recovery packets emitted.
    pub recovery_count: u32,
    /// Indexes of the empty files, which a PAR2 set does not describe (as
    /// [`Par2Creator`](super::Par2Creator) skips them): into
    /// [`StreamCreatorOptions::files`], or into the inputs of the creator
    /// whose [`create_packets`](super::Par2Creator::create_packets) ran.
    pub skipped_empty: Vec<usize>,
    /// Pin of the BLAKE3 index packet, when one was built.
    #[cfg(feature = "blake3")]
    pub blake3_pin: Option<crate::Blake3Pin>,
}

/// Streaming PAR2 creator.
///
/// The caller declares every file (name and exact length, and for a set of
/// two or more non-empty files the MD5 of each file's first 16 KiB) up
/// front, then feeds the files in the declared order: [`begin_file`],
/// any number of [`update`] or [`fill`] calls, [`end_file`]. The declared
/// order is the feed order and may differ from PAR2's file identifier order;
/// naming a file out of turn is an error. Each call returns once the
/// encoder has taken its bytes, which is the only back-pressure. Nothing is
/// emitted before [`finish`], which writes the main, file description and
/// slice checksum packets, the creator packet, every recovery packet in
/// exponent order and, when requested, the BLAKE3 index packet.
///
/// The recovery rows (`recovery_count * slice_size` bytes) and the encoder's
/// staging stay resident for the whole feed. [`new`] refuses a shape whose
/// one-pass encode does not fit the memory limit.
///
/// Any error poisons the creator: every later call fails. Dropping it
/// unfinished stops the encoder thread.
///
/// [`begin_file`]: Self::begin_file
/// [`update`]: Self::update
/// [`fill`]: Self::fill
/// [`end_file`]: Self::end_file
/// [`finish`]: Self::finish
/// [`new`]: Self::new
pub struct Par2StreamCreator {
    shared: Arc<Shared>,
    worker: Option<JoinHandle<Result<()>>>,
    files: Vec<StreamFile>,
    next_file: usize,
    /// The file being fed and the bytes fed so far.
    current: Option<(usize, u64)>,
    poisoned: bool,
    source_slice_count: u32,
    recovery_count: u32,
    skipped_empty: Vec<usize>,
}

/// Encoder state shared between the caller and the encoder thread.
struct Shared {
    state: Mutex<State>,
    changed: Condvar,
}

/// A raw pointer handed between the two threads. See [`Request`] and
/// [`RecoveryRow`] for the protocol that keeps it valid.
#[derive(Clone, Copy)]
struct SendPtr(*mut u8);

// SAFETY: the pointer is only dereferenced under the protocol described on
// `Request` and `RecoveryRow`, which keeps the pointee alive and unaliased.
unsafe impl Send for SendPtr {}

/// The encoder thread's open request for one source slice: it publishes
/// its own staging destination and blocks until the slice is filled or the
/// creator is closed, so the destination is live and untouched by the
/// encoder for as long as the request is published.
struct Request {
    dest: SendPtr,
    len: usize,
    filled: usize,
}

/// One finished recovery packet: its header and exponent, and its payload
/// as chunks of the encoder's output buffer. The encoder thread blocks in
/// its sink until the caller has consumed the rows or closed the creator,
/// so the chunks stay valid while published.
struct RecoveryRow {
    header: [u8; HEADER_SIZE],
    exponent: [u8; 4],
    chunks: Vec<(SendPtr, usize)>,
}

struct Packets {
    set_id: RecoverySetId,
    critical: Vec<(PacketKind, Vec<u8>)>,
    rows: Vec<RecoveryRow>,
    index: Option<Vec<u8>>,
    #[cfg(feature = "blake3")]
    pin: Option<crate::Blake3Pin>,
}

#[derive(Default)]
struct State {
    request: Option<Request>,
    packets: Option<Packets>,
    consumed: bool,
    closed: bool,
    worker_done: bool,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Block until the state may have changed.
    ///
    /// The encoder thread hands its parallel work to the Rayon pool. A caller
    /// that is itself a worker of that pool would, by sleeping here, hold
    /// back the very work it is waiting for: with every worker of the pool
    /// parked in the creator, nothing is left to run it. Such a caller wakes
    /// at short intervals and runs the pool's queued work between sleeps.
    fn wait<'a>(&'a self, guard: MutexGuard<'a, State>) -> MutexGuard<'a, State> {
        if rayon::current_thread_index().is_none() {
            return self
                .changed
                .wait(guard)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        let (guard, timeout) = self
            .changed
            .wait_timeout(guard, POOL_WORKER_NAP)
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !timeout.timed_out() {
            return guard;
        }
        drop(guard);
        while matches!(rayon::yield_now(), Some(rayon::Yield::Executed)) {}
        self.lock()
    }
}

/// How long a caller on a Rayon worker sleeps before it looks for pool work;
/// see [`Shared::wait`].
const POOL_WORKER_NAP: std::time::Duration = std::time::Duration::from_micros(500);

fn invalid(reason: impl Into<String>) -> Par2Error {
    Par2Error::InvalidCreationOptions {
        reason: reason.into(),
    }
}

/// What the encoder thread needs, all owned.
struct Job {
    /// Non-empty sources in feed order.
    sources: Vec<CreationSource>,
    /// Real length of each slice in feed order.
    slice_lens: Vec<usize>,
    /// Each feed-order slice's index in the set's own slice order.
    global: Vec<usize>,
    /// Input constants in feed order, when feed order is not set order.
    constants: Option<Vec<u16>>,
    learn_prefixes: bool,
    slice_size: u64,
    exponents: Vec<RecoveryExponent>,
    options: ForwardEncoderOptions,
    #[cfg(feature = "blake3")]
    capture: Option<crate::blake3_extension::Capture>,
}

impl Par2StreamCreator {
    /// Validate the declared set, size the encoder and start its thread.
    pub fn new(options: StreamCreatorOptions) -> Result<Self> {
        let StreamCreatorOptions {
            slice_size,
            files,
            recovery_count,
            first_exponent,
            memory_limit,
            forward_kernel,
            cancellation,
            progress,
            #[cfg(feature = "blake3")]
            blake3_index,
        } = options;
        if slice_size == 0 || !slice_size.is_multiple_of(4) {
            return Err(invalid("slice size must be a nonzero multiple of 4"));
        }
        usize::try_from(slice_size).map_err(|_| Par2Error::ResourceLimitExceeded {
            reason: "slice size exceeds addressable memory".to_string(),
        })?;
        if recovery_count == 0 {
            return Err(invalid("a streamed set needs at least one recovery block"));
        }
        if first_exponent
            .checked_add(recovery_count - 1)
            .is_none_or(|last| last > MAX_RECOVERY_EXPONENT)
        {
            return Err(invalid("recovery exponents exceed 65535"));
        }
        if files.len() > MAX_FILES_PER_SET {
            return Err(invalid("too many source files"));
        }
        let mut names = std::collections::HashSet::with_capacity(files.len());
        let mut declared_slices = 0u64;
        for file in &files {
            if file.par2_name.is_empty()
                || file.par2_name.len() > MAX_PAR2_NAME_BYTES
                || file.par2_name.contains('\0')
            {
                return Err(invalid(format!(
                    "invalid PAR2 file name {:?}",
                    file.par2_name
                )));
            }
            if !names.insert(file.par2_name.as_str()) {
                return Err(invalid(format!(
                    "duplicate PAR2 file name {:?}",
                    file.par2_name
                )));
            }
            let slices = file.length.div_ceil(slice_size);
            if slices > MAX_SLICES_PER_FILE as u64 {
                return Err(Par2Error::ResourceLimitExceeded {
                    reason: format!("{} has too many slices", file.par2_name),
                });
            }
            declared_slices += slices;
        }
        // Checked before any per-file checksum table is allocated.
        if declared_slices > MAX_TOTAL_INPUT_SLICES as u64 {
            return Err(Par2Error::ResourceLimitExceeded {
                reason: format!(
                    "declared input slice count {declared_slices} exceeds {MAX_TOTAL_INPUT_SLICES}"
                ),
            });
        }
        let skipped_empty: Vec<usize> = files
            .iter()
            .enumerate()
            .filter(|(_, file)| file.length == 0)
            .map(|(index, _)| index)
            .collect();
        let data: Vec<&StreamFile> = files.iter().filter(|file| file.length > 0).collect();
        if data.is_empty() {
            return Err(invalid("a streamed set needs at least one non-empty file"));
        }
        let learn_prefixes = data.len() == 1 && data[0].prefix_md5.is_none();
        if !learn_prefixes && data.iter().any(|file| file.prefix_md5.is_none()) {
            return Err(invalid(
                "every non-empty file of a multi-file set needs its 16 KiB prefix MD5 declared",
            ));
        }
        let sources = data
            .iter()
            .map(|file| {
                CreationSource::streamed(
                    file.par2_name.clone(),
                    file.length,
                    file.prefix_md5.unwrap_or([0; 16]),
                    slice_size,
                )
            })
            .collect::<Result<Vec<_>>>()?;
        let total: usize = sources.iter().map(|s| s.slice_count() as usize).sum();

        // Set order: by file identifier. Each feed-order slice maps to its
        // place there, which fixes its input constant.
        let mut by_id: Vec<usize> = (0..sources.len()).collect();
        by_id.sort_by_key(|&index| sources[index].file_id);
        if by_id
            .windows(2)
            .any(|pair| sources[pair[0]].file_id == sources[pair[1]].file_id)
        {
            return Err(invalid("two files share a PAR2 file identifier"));
        }
        let mut set_start = vec![0usize; sources.len()];
        let mut at = 0;
        for &index in &by_id {
            set_start[index] = at;
            at += sources[index].slice_count() as usize;
        }
        let mut global = Vec::with_capacity(total);
        let mut slice_lens = Vec::with_capacity(total);
        for (index, source) in sources.iter().enumerate() {
            for slice in 0..source.slice_count() as u64 {
                global.push(set_start[index] + slice as usize);
                slice_lens.push((source.file_length - slice * slice_size).min(slice_size) as usize);
            }
        }
        let constants = global
            .iter()
            .enumerate()
            .any(|(feed, &set)| feed != set)
            .then(|| {
                let set_order = crate::gf::input_slice_constants(total);
                global.iter().map(|&set| set_order[set]).collect()
            });

        let exponents: Vec<RecoveryExponent> = (0..recovery_count)
            .map(|offset| first_exponent + offset)
            .collect();
        let limit = memory_limit.unwrap_or_else(super::plan::default_memory_limit);
        if limit == 0 {
            return Err(Par2Error::ResourceLimitExceeded {
                reason: "memory limit must be greater than zero".to_string(),
            });
        }
        let shape = super::encode::forward_feed_shape(
            slice_size,
            total,
            &exponents,
            limit,
            memory_limit.is_some(),
            forward_kernel,
            StripePolicy::SinglePass,
            TransformPolicy::Never,
        )?;
        if shape.passes != 1 || shape.transform {
            return Err(Par2Error::ResourceLimitExceeded {
                reason: format!(
                    "{recovery_count} recovery blocks of {slice_size} bytes do not fit a one-pass \
                     encode within the {limit}-byte memory limit"
                ),
            });
        }

        #[cfg(feature = "blake3")]
        let capture = blake3_index
            .then(|| {
                let ordered: Vec<&CreationSource> =
                    by_id.iter().map(|&index| &sources[index]).collect();
                crate::blake3_extension::Capture::for_layout(
                    slice_size,
                    ordered.iter().map(|source| {
                        (
                            source.par2_name.as_str(),
                            source.file_length,
                            source.slice_count(),
                        )
                    }),
                    total as u32,
                    first_exponent,
                    recovery_count,
                    1,
                )
            })
            .transpose()?;

        reedsolomon_rs::threading::ensure_pool(super::encode::configured_create_threads);
        let job = Job {
            sources,
            slice_lens,
            global,
            constants,
            learn_prefixes,
            slice_size,
            exponents,
            options: ForwardEncoderOptions {
                memory_limit,
                cancel: Some(cancellation),
                progress,
                kernel: forward_kernel,
                stripe: StripePolicy::SinglePass,
                transform: TransformPolicy::Never,
                beside_hash_bytes: 0,
            },
            #[cfg(feature = "blake3")]
            capture,
        };
        let shared = Arc::new(Shared {
            state: Mutex::new(State::default()),
            changed: Condvar::new(),
        });
        let worker = {
            let shared = Arc::clone(&shared);
            std::thread::Builder::new()
                .name("par2-stream-create".into())
                .spawn(move || run_worker(&shared, job))
                .map_err(Par2Error::Io)?
        };
        Ok(Self {
            shared,
            worker: Some(worker),
            files,
            next_file: 0,
            current: None,
            poisoned: false,
            source_slice_count: total as u32,
            recovery_count,
            skipped_empty,
        })
    }

    /// The declared files, in feed order.
    pub fn files(&self) -> &[StreamFile] {
        &self.files
    }

    /// Start feeding file `index`, which must be the next declared file:
    /// the declared order is the feed order. Any other index returns an
    /// error (it does not panic) and poisons the creator, as does an index
    /// past the declared files. Empty files are begun and ended like any
    /// other.
    pub fn begin_file(&mut self, index: usize) -> Result<()> {
        self.live()?;
        if self.current.is_some() {
            return self.poison(invalid("the previous file has not ended"));
        }
        if index >= self.files.len() {
            return self.poison(invalid(format!(
                "file {index} was not declared; the set declares {} files",
                self.files.len()
            )));
        }
        if index != self.next_file {
            return self.poison(invalid(format!(
                "file {index} begun out of turn; the declared feed order expects file {}",
                self.next_file
            )));
        }
        self.current = Some((index, 0));
        Ok(())
    }

    /// Feed the next bytes of the current file.
    pub fn update(&mut self, mut bytes: &[u8]) -> Result<()> {
        self.check_room(bytes.len() as u64)?;
        while !bytes.is_empty() {
            let taken = self.with_destination(|dest| {
                let take = dest.len().min(bytes.len());
                dest[..take].copy_from_slice(&bytes[..take]);
                Ok(take)
            })?;
            bytes = &bytes[taken..];
        }
        Ok(())
    }

    /// Let `read` write the next bytes of the current file directly into the
    /// encoder's buffer, as `std::io::Read::read` does, and return how many
    /// it wrote. The buffer never reaches past the current file's declared
    /// end. Returns zero without calling `read` once the file has all its
    /// bytes; a file that ends early is an error at
    /// [`end_file`](Self::end_file).
    pub fn fill(
        &mut self,
        read: impl FnOnce(&mut [u8]) -> std::io::Result<usize>,
    ) -> Result<usize> {
        self.live()?;
        match self.current {
            Some((index, fed)) if fed == self.files[index].length => return Ok(0),
            _ => self.check_room(1)?,
        }
        self.with_destination(|dest| {
            let wrote = read(dest).map_err(Par2Error::Io)?;
            if wrote > dest.len() {
                return Err(invalid("fill reported more bytes than its buffer holds"));
            }
            Ok(wrote)
        })
    }

    /// Finish the current file, which must have received exactly its
    /// declared length.
    pub fn end_file(&mut self) -> Result<()> {
        self.live()?;
        let Some((index, fed)) = self.current else {
            return self.poison(invalid("no file has begun"));
        };
        if fed != self.files[index].length {
            let path = self.files[index].par2_name.clone();
            return self.poison(Par2Error::CreationSourceChanged { path });
        }
        self.current = None;
        self.next_file += 1;
        Ok(())
    }

    /// Wait for the encoder, then hand every packet of the set to `sink`.
    pub fn finish(mut self, sink: &mut dyn Par2PacketSink) -> Result<StreamCreateOutcome> {
        self.live()?;
        if self.current.is_some() || self.next_file != self.files.len() {
            return self.poison(invalid("finish before every declared file was fed"));
        }
        let shared = Arc::clone(&self.shared);
        let mut state = shared.lock();
        while state.packets.is_none() && !state.worker_done {
            state = shared.wait(state);
        }
        let Some(packets) = state.packets.take() else {
            drop(state);
            return Err(self.worker_failure());
        };
        drop(state);
        let emitted = emit(&packets, sink);
        {
            let mut state = shared.lock();
            match emitted {
                Ok(()) => state.consumed = true,
                Err(_) => state.closed = true,
            }
        }
        shared.changed.notify_all();
        let joined = self.join();
        emitted?;
        joined?;
        Ok(StreamCreateOutcome {
            recovery_set_id: packets.set_id,
            source_slice_count: self.source_slice_count,
            recovery_count: self.recovery_count,
            skipped_empty: std::mem::take(&mut self.skipped_empty),
            #[cfg(feature = "blake3")]
            blake3_pin: packets.pin,
        })
    }

    fn live(&self) -> Result<()> {
        if self.poisoned {
            return Err(invalid("the streamed creation already failed"));
        }
        Ok(())
    }

    fn poison<T>(&mut self, error: Par2Error) -> Result<T> {
        self.poisoned = true;
        self.close();
        Err(error)
    }

    fn check_room(&mut self, len: u64) -> Result<()> {
        self.live()?;
        let Some((index, fed)) = self.current else {
            return self.poison(invalid("no file has begun"));
        };
        if fed + len > self.files[index].length {
            let path = self.files[index].par2_name.clone();
            return self.poison(Par2Error::CreationSourceChanged { path });
        }
        Ok(())
    }

    /// Run `write` on the unfilled part of the encoder's open request, and
    /// complete the request once it is full.
    fn with_destination(
        &mut self,
        write: impl FnOnce(&mut [u8]) -> Result<usize>,
    ) -> Result<usize> {
        let shared = Arc::clone(&self.shared);
        let mut state = shared.lock();
        loop {
            if let Some(request) = state.request.as_mut() {
                // SAFETY: the encoder thread published `dest` for `len`
                // bytes and stays blocked until the request is cleared
                // below or the creator is closed; nothing else writes it,
                // and the state lock is held for the whole access.
                let dest = unsafe {
                    std::slice::from_raw_parts_mut(
                        request.dest.0.add(request.filled),
                        request.len - request.filled,
                    )
                };
                let wrote = match write(dest) {
                    Ok(wrote) => wrote,
                    Err(error) => {
                        drop(state);
                        return self.poison(error);
                    }
                };
                request.filled += wrote;
                if request.filled == request.len {
                    state.request = None;
                    drop(state);
                    shared.changed.notify_all();
                }
                if let Some((_, fed)) = self.current.as_mut() {
                    *fed += wrote as u64;
                }
                return Ok(wrote);
            }
            if state.worker_done {
                drop(state);
                let error = self.worker_failure();
                return self.poison(error);
            }
            state = shared.wait(state);
        }
    }

    /// The encoder thread stopped without a request or packets: take its
    /// error.
    fn worker_failure(&mut self) -> Par2Error {
        self.poisoned = true;
        match self.join() {
            Err(error) => error,
            Ok(()) => invalid("the encoder stopped before the set was complete"),
        }
    }

    fn close(&mut self) {
        self.shared.lock().closed = true;
        self.shared.changed.notify_all();
    }

    fn join(&mut self) -> Result<()> {
        match self.worker.take() {
            Some(worker) => {
                // The encoder may still be inside parallel work; wait for it
                // the way every other wait here does before blocking in the
                // thread join, which cannot serve the pool.
                let mut state = self.shared.lock();
                while !state.worker_done {
                    state = self.shared.wait(state);
                }
                drop(state);
                worker
                    .join()
                    .unwrap_or_else(|_| Err(invalid("the encoder thread panicked")))
            }
            None => Ok(()),
        }
    }
}

impl Drop for Par2StreamCreator {
    fn drop(&mut self) {
        if self.worker.is_some() {
            self.close();
            let _ = self.join();
        }
    }
}

fn emit(packets: &Packets, sink: &mut dyn Par2PacketSink) -> Result<()> {
    for (kind, bytes) in &packets.critical {
        sink.packet(*kind, &[bytes])?;
    }
    for row in &packets.rows {
        let mut parts: Vec<&[u8]> = Vec::with_capacity(2 + row.chunks.len());
        parts.push(&row.header);
        parts.push(&row.exponent);
        for &(ptr, len) in &row.chunks {
            // SAFETY: see `RecoveryRow`: the encoder thread keeps the output
            // buffer alive and unmodified until `consumed` or `closed` is set,
            // which happens only after this function returns.
            parts.push(unsafe { std::slice::from_raw_parts(ptr.0, len) });
        }
        sink.packet(PacketKind::Recovery, &parts)?;
    }
    if let Some(index) = &packets.index {
        sink.packet(PacketKind::Blake3Index, &[index])?;
    }
    Ok(())
}

/// Marks the worker finished however it leaves, panics included, so a
/// waiting caller always wakes.
struct DoneGuard<'a>(&'a Shared);

impl Drop for DoneGuard<'_> {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        state.worker_done = true;
        state.request = None;
        drop(state);
        self.0.changed.notify_all();
    }
}

fn run_worker(shared: &Shared, job: Job) -> Result<()> {
    let _done = DoneGuard(shared);
    let Job {
        sources,
        slice_lens,
        global,
        constants,
        learn_prefixes,
        slice_size,
        exponents,
        options,
        #[cfg(feature = "blake3")]
        capture,
    } = job;
    let encoder = ForwardEncoder::new(slice_size as usize, exponents.clone())?;
    let mut provider = StreamProvider {
        shared,
        slice_lens: &slice_lens,
        constants,
    };
    #[cfg(feature = "blake3")]
    let ordered = capture.as_ref().map(|capture| InSetOrder {
        capture,
        global: &global,
    });
    #[cfg(not(feature = "blake3"))]
    let _ = &global;
    let mut hasher = FusedSourceHasher::new(&sources, slice_size)?;
    if learn_prefixes {
        hasher.learn_prefixes();
    }
    #[cfg(feature = "blake3")]
    hasher.observe_bytes(
        ordered
            .as_ref()
            .map(|observer| observer as &dyn CreateByteObserver),
    );
    let finished: FinishedPackets = RefCell::new(None);
    let mut before_rows = |hasher: &mut FusedSourceHasher<'_>| -> Result<()> {
        let (hashes, prefixes) = hasher.take_hashes()?;
        let mut set = sources.clone();
        hashes.apply(&mut set)?;
        for (source, prefix) in set.iter_mut().zip(prefixes) {
            source.hash_16k = prefix;
            source.refresh_file_id();
        }
        set.sort_by_key(|source| source.file_id);
        let mut main_body = Vec::with_capacity(12 + set.len() * 16);
        main_body.extend_from_slice(&slice_size.to_le_bytes());
        main_body.extend_from_slice(&(set.len() as u32).to_le_bytes());
        for source in &set {
            main_body.extend_from_slice(source.file_id.as_bytes());
        }
        let set_id = RecoverySetId::from_bytes(md5(&main_body));
        let critical = critical_and_creator(slice_size, set_id, &set)?;
        #[cfg(feature = "blake3")]
        if let Some(capture) = &capture {
            capture.set_recovery_set_id(set_id);
        }
        *finished.borrow_mut() = Some((set_id, critical));
        Ok(())
    };
    let mut sink = StreamSink {
        shared,
        finished: &finished,
        slice_size: slice_size as usize,
        #[cfg(feature = "blake3")]
        capture: capture.as_ref(),
    };
    match encoder.encode_attempt_hooked(
        &mut provider,
        &options,
        &mut sink,
        Some(&mut hasher),
        Some(&mut before_rows),
    )? {
        EncodeAttempt::Complete if sink_done(shared) => Ok(()),
        EncodeAttempt::Complete => Err(invalid("the encoder finished without recovery rows")),
        EncodeAttempt::TransformProbeMismatch => {
            Err(invalid("a streamed create never takes the transform arm"))
        }
    }
}

fn sink_done(shared: &Shared) -> bool {
    shared.lock().consumed
}

/// Hands the encoder each slice from the caller; see [`Request`].
struct StreamProvider<'a> {
    shared: &'a Shared,
    slice_lens: &'a [usize],
    constants: Option<Vec<u16>>,
}

impl ForwardSourceProvider for StreamProvider<'_> {
    fn source_count(&self) -> usize {
        self.slice_lens.len()
    }

    fn source_slice_len(&self, source_index: usize) -> Result<usize> {
        self.slice_lens
            .get(source_index)
            .copied()
            .ok_or_else(|| invalid("source slice index is out of range"))
    }

    fn read_source_chunk(
        &mut self,
        source_index: usize,
        offset: usize,
        destination: &mut [u8],
    ) -> Result<usize> {
        let len = self.source_slice_len(source_index)?;
        if offset != 0 || destination.len() < len {
            return Err(invalid("a streamed create reads each slice whole, once"));
        }
        let mut state = self.shared.lock();
        if state.closed {
            return Err(Par2Error::Cancelled);
        }
        state.request = Some(Request {
            dest: SendPtr(destination.as_mut_ptr()),
            len,
            filled: 0,
        });
        self.shared.changed.notify_all();
        while state.request.is_some() && !state.closed {
            state = self.shared.wait(state);
        }
        if state.request.take().is_some() || state.closed {
            return Err(Par2Error::Cancelled);
        }
        Ok(len)
    }

    fn input_constants(&self) -> Option<Vec<u16>> {
        self.constants.clone()
    }
}

/// The main, file description, slice checksum and creator packets of a set
/// whose `sources` are hashed and in file-identifier order.
pub(super) fn critical_and_creator(
    slice_size: u64,
    set_id: RecoverySetId,
    sources: &[CreationSource],
) -> Result<Vec<(PacketKind, Vec<u8>)>> {
    let mut packets: Vec<_> = critical_packets_for(slice_size, set_id, sources)?
        .into_iter()
        .map(|(expected, bytes)| {
            let kind = match expected {
                ExpectedPacket::Main => PacketKind::Main,
                ExpectedPacket::FileDescription => PacketKind::FileDescription,
                _ => PacketKind::SliceChecksums,
            };
            (kind, bytes)
        })
        .collect();
    packets.push((PacketKind::Creator, encode_creator_packet(set_id)?));
    Ok(packets)
}

/// Hash a band that holds every recovery row whole and build each row's packet
/// header, showing `observer` the rows and their digests.
pub(super) fn recovery_headers<'d>(
    set_id: RecoverySetId,
    slice_size: usize,
    rows: usize,
    chunks: usize,
    chunk: &(dyn Fn(usize, usize) -> (RecoveryExponent, u64, &'d [u8]) + Sync),
    observer: Option<&dyn CreateByteObserver>,
) -> Result<Vec<[u8; HEADER_SIZE]>> {
    let packet_length = (HEADER_SIZE + 4 + slice_size) as u64;
    let mut digests: Vec<Md5State> = (0..rows)
        .map(|row| {
            let mut hasher = start_streamed_hash(set_id, TYPE_RECOVERY);
            hasher.update(&chunk(row, 0).0.to_le_bytes());
            hasher
        })
        .collect();
    // Two neighbouring rows take equally long chunks at the same offsets,
    // which is what the paired MD5 kernel needs.
    let hash_pair = |pair: usize, states: &mut [Md5State]| -> Result<()> {
        let first = pair * 2;
        for at in 0..chunks {
            let (exponent, offset, left) = chunk(first, at);
            let covered = offset as usize + left.len();
            if covered > slice_size {
                return Err(invalid("encoder supplied a chunk outside the slice"));
            }
            if let Some(observer) = observer {
                observer.recovery_bytes(exponent, offset, left)?;
            }
            match states {
                [a, b] => {
                    let (exponent, offset, right) = chunk(first + 1, at);
                    if let Some(observer) = observer {
                        observer.recovery_bytes(exponent, offset, right)?;
                    }
                    a.update_two(b, left, right);
                }
                [a] => a.update(left),
                _ => {}
            }
        }
        Ok(())
    };
    if reedsolomon_rs::threading::parallel_enabled()
        && super::encode::configured_create_threads() > 1
    {
        use rayon::prelude::*;
        digests
            .par_chunks_mut(2)
            .enumerate()
            .try_for_each(|(pair, states)| hash_pair(pair, states))?;
    } else {
        for (pair, states) in digests.chunks_mut(2).enumerate() {
            hash_pair(pair, states)?;
        }
    }
    digests
        .into_iter()
        .enumerate()
        .map(|(row, digest)| {
            let md5 = digest.finalize();
            if let Some(observer) = observer {
                observer.recovery_header(chunk(row, 0).0, md5)?;
            }
            encode_header(TYPE_RECOVERY, set_id, packet_length, md5)
        })
        .collect()
}

/// Hashes the recovery rows, builds their headers and the BLAKE3 index, and
/// lends the rows to the caller's `finish`; see [`RecoveryRow`].
struct StreamSink<'a> {
    shared: &'a Shared,
    finished: &'a FinishedPackets,
    slice_size: usize,
    #[cfg(feature = "blake3")]
    capture: Option<&'a crate::blake3_extension::Capture>,
}

impl ForwardRecoverySink for StreamSink<'_> {
    fn write_recovery_chunk(
        &mut self,
        _: usize,
        _: RecoveryExponent,
        _: u64,
        _: &[u8],
    ) -> Result<()> {
        Err(invalid(
            "a streamed create takes its recovery rows as one band",
        ))
    }

    fn write_recovery_band<'d>(
        &mut self,
        rows: usize,
        chunks: usize,
        chunk: &(dyn Fn(usize, usize) -> (RecoveryExponent, u64, &'d [u8]) + Sync),
    ) -> Result<()> {
        let (set_id, critical) = self
            .finished
            .borrow_mut()
            .take()
            .ok_or_else(|| invalid("recovery rows arrived before the source hashes"))?;
        #[cfg(feature = "blake3")]
        let observer = self
            .capture
            .map(|capture| capture as &dyn CreateByteObserver);
        #[cfg(not(feature = "blake3"))]
        let observer = None;
        let recovery = recovery_headers(set_id, self.slice_size, rows, chunks, chunk, observer)?
            .into_iter()
            .enumerate()
            .map(|(row, header)| RecoveryRow {
                header,
                exponent: chunk(row, 0).0.to_le_bytes(),
                chunks: (0..chunks)
                    .map(|at| {
                        let data = chunk(row, at).2;
                        (SendPtr(data.as_ptr().cast_mut()), data.len())
                    })
                    .collect(),
            })
            .collect();
        #[cfg(feature = "blake3")]
        let (index, pin) = match self.capture {
            Some(capture) => {
                let packet = capture.finish_attempt(
                    &mut critical
                        .iter()
                        .filter(|(kind, _)| *kind != PacketKind::Creator)
                        .map(|(_, bytes)| bytes.as_slice()),
                )?;
                (Some(packet), Some(capture.pin()))
            }
            None => (None, None),
        };
        #[cfg(not(feature = "blake3"))]
        let index = None;
        let mut state = self.shared.lock();
        if state.closed {
            return Err(Par2Error::Cancelled);
        }
        state.packets = Some(Packets {
            set_id,
            critical,
            rows: recovery,
            index,
            #[cfg(feature = "blake3")]
            pin,
        });
        self.shared.changed.notify_all();
        while !state.consumed && !state.closed {
            state = self.shared.wait(state);
        }
        if state.consumed {
            Ok(())
        } else {
            Err(Par2Error::Cancelled)
        }
    }
}

/// The BLAKE3 capture addressed in the set's slice order while the encoder
/// feeds in the caller's file order.
#[cfg(feature = "blake3")]
struct InSetOrder<'a> {
    capture: &'a crate::blake3_extension::Capture,
    global: &'a [usize],
}

#[cfg(feature = "blake3")]
impl CreateByteObserver for InSetOrder<'_> {
    fn begin_attempt(&self) -> Result<()> {
        self.capture.begin_attempt()
    }

    fn source_bytes(&self, source: usize, offset: usize, bytes: &[u8]) -> Result<()> {
        let index = *self
            .global
            .get(source)
            .ok_or_else(|| invalid("source slice index is out of range"))?;
        self.capture.source_bytes(index, offset, bytes)
    }

    fn recovery_bytes(&self, exponent: u32, offset: u64, bytes: &[u8]) -> Result<()> {
        self.capture.recovery_bytes(exponent, offset, bytes)
    }

    fn recovery_header(&self, exponent: u32, md5: [u8; 16]) -> Result<()> {
        self.capture.recovery_header(exponent, md5)
    }

    fn finish_attempt(&self, metadata_packets: &mut dyn Iterator<Item = &[u8]>) -> Result<Vec<u8>> {
        self.capture.finish_attempt(metadata_packets)
    }
}

#[cfg(test)]
mod tests;
