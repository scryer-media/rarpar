//! Checking rebuilt slices in memory as a repair writes them.
//!
//! Every slice a repair rebuilds reaches its file through
//! [`FileAccess::write_file_range`], a piece at a time and in order. The
//! wrapper here copies each piece aside after the inner access accepted it and
//! hashes it on the worker pool with one of two checks. When the caller
//! supplies the BLAKE3 index, a slice is checked against its BLAKE3 slice
//! digest only; no MD5 or CRC32 is computed. Otherwise it is checked against
//! its IFSC entry, CRC32 and MD5 zero-padded to the slice size as PAR2 defines
//! them, with MD5 on the multi-buffer lane kernels, one rebuilt slice per
//! lane. A slice that fails stops the repair at its next write.
//!
//! This checks the bytes the repair computed and handed to the writer. It does
//! not read the file back, so it cannot see a write the storage stack lost or
//! changed on its way to disk; that durability is the caller's concern.

use std::collections::HashMap;
use std::io;
use std::sync::mpsc;

use crate::checksum::Crc32Hasher;
use crate::md5_simd::{Md5LaneStep, max_lanes, md5_lane_steps};
use crate::repair::RepairWriteTarget;
use crate::verify::{FileAccess, FileRangeReader};
use crate::{FileId, Par2Error, Par2FileSet, RebuiltSliceCheck};

/// Bytes copied aside and not yet hashed, across all groups in flight.
const MAX_IN_FLIGHT_BYTES: usize = 64 << 20;
/// A group goes to a worker once it holds this many bytes.
const GROUP_BYTES: usize = 8 << 20;
const BLOCK: usize = 64;
static ZEROS: [u8; 64 * 1024] = [0u8; 64 * 1024];

/// The BLAKE3 digest each rebuilt slice must match, keyed by file and slice. A
/// slice listed here is checked against it in place of its IFSC entry.
#[derive(Default)]
pub(crate) struct Blake3Expected {
    #[cfg_attr(not(feature = "blake3"), allow(dead_code))]
    pub(crate) slices: HashMap<(FileId, u32), Blake3SliceExpected>,
}

#[cfg_attr(not(feature = "blake3"), allow(dead_code))]
pub(crate) struct Blake3SliceExpected {
    pub(crate) digest: [u8; 32],
    /// The described length of the slice's file.
    pub(crate) file_length: u64,
}

/// A rebuilt slice that failed its check.
#[derive(Debug, Clone)]
pub(crate) struct RebuiltSliceMismatch {
    pub(crate) filename: String,
    pub(crate) slice: u32,
    pub(crate) check: RebuiltSliceCheck,
}

impl RebuiltSliceMismatch {
    pub(crate) fn reason(&self) -> String {
        self.clone().into_error().to_string()
    }

    /// The public error a repair returns for this failure.
    pub(crate) fn into_error(self) -> Par2Error {
        Par2Error::RebuiltSliceCheckFailed {
            filename: self.filename,
            slice: self.slice,
            check: self.check,
        }
    }
}

/// The slices a finished repair rebuilt and checked: per file, a mask over the
/// file's slices.
#[derive(Debug, Default, Clone)]
pub(crate) struct RebuiltSlices {
    pub(crate) checked: HashMap<FileId, Vec<bool>>,
}

/// What a rebuilt slice is checked against: one or the other, never both.
#[derive(Clone, Copy)]
enum Expect {
    /// The slice's IFSC entry.
    Ifsc { crc: u32, md5: [u8; 16] },
    /// The slice's BLAKE3 digest, and its file's described length.
    #[cfg(feature = "blake3")]
    Blake3 { digest: [u8; 32], file_length: u64 },
}

/// Running hash of one rebuilt slice.
// A fresh lane is made per slice; boxing the BLAKE3 hasher would allocate each time.
#[allow(clippy::large_enum_variant)]
enum Lane {
    Ifsc {
        md5: [u8; 16],
        /// Bytes compressed into `md5`, a whole number of blocks.
        fed: u64,
        crc: Crc32Hasher,
    },
    #[cfg(feature = "blake3")]
    Blake3(crate::blake3_extension::SliceHasher),
}

struct Slot {
    filename: String,
    file_id: FileId,
    slice: u32,
    /// Real bytes in the slice (a file's last slice is shorter).
    len: u64,
    expect: Expect,
    /// Bytes accepted from writes, in order.
    received: u64,
    /// Accepted bytes not yet handed to a worker, fewer than one block.
    carry: Vec<u8>,
    /// `None` while a worker holds it.
    lane: Option<Lane>,
    /// Set once the last piece was hashed and matched.
    done: bool,
}

impl Slot {
    #[cfg_attr(not(feature = "blake3"), allow(unused_variables))]
    fn fresh_lane(&self, slice_size: u64) -> Lane {
        match self.expect {
            Expect::Ifsc { .. } => Lane::Ifsc {
                md5: [0u8; 16],
                fed: 0,
                crc: Crc32Hasher::new(),
            },
            #[cfg(feature = "blake3")]
            Expect::Blake3 { file_length, .. } => {
                Lane::Blake3(crate::blake3_extension::SliceHasher::new(
                    file_length,
                    slice_size,
                    u64::from(self.slice) * slice_size,
                ))
            }
        }
    }
}

struct Job {
    slot: usize,
    lane: Lane,
    bytes: Vec<u8>,
    last: bool,
    expect: Expect,
}

struct JobDone {
    slot: usize,
    lane: Lane,
    bytes: Vec<u8>,
    last: bool,
    failed: Option<RebuiltSliceCheck>,
}

/// Hash one group: the IFSC pieces' MD5 together on the lane kernels and their
/// CRC32 per piece, the BLAKE3 pieces per piece, then compare each slice that
/// finished.
fn run_group(jobs: Vec<Job>, slice_size: u64) -> Vec<JobDone> {
    let mut chains: Vec<[u8; 16]> = Vec::new();
    {
        // Without `blake3` every lane is IFSC, but the BLAKE3 arm filters.
        #[cfg_attr(not(feature = "blake3"), allow(clippy::unnecessary_filter_map))]
        let steps: Vec<Md5LaneStep<'_>> = jobs
            .iter()
            .filter_map(|job| match &job.lane {
                Lane::Ifsc { md5, fed, .. } => {
                    chains.push(*md5);
                    Some(Md5LaneStep {
                        piece: &job.bytes,
                        fed: *fed,
                        last: job.last,
                    })
                }
                #[cfg(feature = "blake3")]
                Lane::Blake3(_) => None,
            })
            .collect();
        if !steps.is_empty() {
            md5_lane_steps(&steps, &mut chains, Some(slice_size));
        }
    }
    let mut chains = chains.into_iter();
    jobs.into_iter()
        .map(|job| {
            let Job {
                slot,
                mut lane,
                bytes,
                last,
                expect,
            } = job;
            let mut failed = None;
            match (&mut lane, expect) {
                (
                    Lane::Ifsc { md5, fed, crc },
                    Expect::Ifsc {
                        crc: want_crc,
                        md5: want_md5,
                    },
                ) => {
                    *md5 = chains.next().expect("one chain per IFSC job");
                    *fed += bytes.len() as u64;
                    crc.update(&bytes);
                    if last {
                        let mut crc = crc.clone();
                        let mut zeros = slice_size.saturating_sub(*fed);
                        while zeros > 0 {
                            let take = zeros.min(ZEROS.len() as u64) as usize;
                            crc.update(&ZEROS[..take]);
                            zeros -= take as u64;
                        }
                        if crc.finalize() != want_crc {
                            failed = Some(RebuiltSliceCheck::Crc32);
                        } else if *md5 != want_md5 {
                            failed = Some(RebuiltSliceCheck::Md5);
                        }
                    }
                }
                #[cfg(feature = "blake3")]
                (Lane::Blake3(hasher), Expect::Blake3 { digest, .. }) => {
                    hasher.update(&bytes);
                    if last && hasher.finalize() != digest {
                        failed = Some(RebuiltSliceCheck::Blake3);
                    }
                }
                #[cfg(feature = "blake3")]
                _ => unreachable!("a slot's lane follows its expectation"),
            }
            JobDone {
                slot,
                lane,
                bytes,
                last,
                failed,
            }
        })
        .collect()
}

/// Checks rebuilt slices as they pass through a [`FileAccess`].
pub(crate) struct RebuiltSliceChecker {
    slice_size: u64,
    slots: Vec<Slot>,
    by_slice: HashMap<(FileId, u32), usize>,
    group: Vec<Job>,
    group_bytes: usize,
    in_flight: usize,
    in_flight_bytes: usize,
    max_in_flight: usize,
    group_cap: usize,
    parallel: bool,
    tx: mpsc::Sender<Vec<JobDone>>,
    rx: mpsc::Receiver<Vec<JobDone>>,
    spare: Vec<Vec<u8>>,
    failure: Option<RebuiltSliceMismatch>,
}

impl RebuiltSliceChecker {
    /// A checker for `targets`, the slices a repair plan rebuilds. A slice
    /// with a digest in `blake3` is checked against that digest alone; any
    /// other against its IFSC entry. Slices with neither pass through
    /// unchecked.
    pub(crate) fn new(
        targets: &[RepairWriteTarget],
        set: &Par2FileSet,
        blake3: Option<&Blake3Expected>,
        memory_limit: usize,
    ) -> Self {
        let slice_size = set.slice_size;
        // Copies waiting to be hashed, bounded by the repair's memory limit;
        // they sit beside the repair controller's own buffers.
        let max_in_flight = (memory_limit / 8).clamp(1 << 20, MAX_IN_FLIGHT_BYTES);
        let group_cap = (max_in_flight / 8).clamp(256 << 10, GROUP_BYTES);
        let mut slots = Vec::with_capacity(targets.len());
        let mut by_slice = HashMap::with_capacity(targets.len());
        for target in targets {
            let Ok(slice) = u32::try_from(target.offset / slice_size) else {
                continue;
            };
            #[cfg(feature = "blake3")]
            let by_blake3 = blake3
                .and_then(|expected| expected.slices.get(&(target.file_id, slice)))
                .map(|expected| Expect::Blake3 {
                    digest: expected.digest,
                    file_length: expected.file_length,
                });
            #[cfg(not(feature = "blake3"))]
            let by_blake3 = {
                let _ = blake3;
                None
            };
            let Some(expect) = by_blake3.or_else(|| {
                set.file_checksums(&target.file_id)
                    .and_then(|checksums| checksums.get(slice as usize))
                    .map(|entry| Expect::Ifsc {
                        crc: entry.crc32,
                        md5: entry.md5,
                    })
            }) else {
                continue;
            };
            let len = target
                .file_end
                .saturating_sub(target.offset)
                .min(slice_size);
            if len == 0 || by_slice.contains_key(&(target.file_id, slice)) {
                continue;
            }
            let mut slot = Slot {
                filename: target.filename.clone(),
                file_id: target.file_id,
                slice,
                len,
                expect,
                received: 0,
                carry: Vec::new(),
                lane: None,
                done: false,
            };
            slot.lane = Some(slot.fresh_lane(slice_size));
            by_slice.insert((target.file_id, slice), slots.len());
            slots.push(slot);
        }
        let (tx, rx) = mpsc::channel();
        Self {
            slice_size,
            slots,
            by_slice,
            group: Vec::new(),
            group_bytes: 0,
            in_flight: 0,
            in_flight_bytes: 0,
            max_in_flight,
            group_cap,
            parallel: rayon::current_num_threads() > 1,
            tx,
            rx,
            spare: Vec::new(),
            failure: None,
        }
    }

    /// Slots checked by BLAKE3 and by IFSC.
    #[cfg(all(test, feature = "blake3"))]
    pub(crate) fn slots_by_check(&self) -> (usize, usize) {
        let ifsc = self
            .slots
            .iter()
            .filter(|slot| matches!(slot.expect, Expect::Ifsc { .. }))
            .count();
        (self.slots.len() - ifsc, ifsc)
    }

    fn failure_error(&self) -> io::Error {
        io::Error::other(
            self.failure
                .as_ref()
                .map_or_else(String::new, RebuiltSliceMismatch::reason),
        )
    }

    /// Feed the bytes of one write. Errors once any slice failed.
    fn accept(&mut self, file_id: &FileId, offset: u64, data: &[u8]) -> io::Result<()> {
        let mut offset = offset;
        let mut data = data;
        while !data.is_empty() {
            let within = offset % self.slice_size;
            let take = ((self.slice_size - within) as usize).min(data.len());
            let (piece, rest) = data.split_at(take);
            if let Ok(slice) = u32::try_from(offset / self.slice_size)
                && let Some(&slot) = self.by_slice.get(&(*file_id, slice))
            {
                self.accept_piece(slot, within, piece);
            }
            offset += take as u64;
            data = rest;
        }
        match self.failure {
            Some(_) => Err(self.failure_error()),
            None => Ok(()),
        }
    }

    fn accept_piece(&mut self, slot: usize, within: u64, piece: &[u8]) {
        if self.failure.is_some() || within >= self.slots[slot].len {
            return;
        }
        if within != self.slots[slot].received {
            if within != 0 {
                let state = &self.slots[slot];
                self.failure = Some(RebuiltSliceMismatch {
                    filename: state.filename.clone(),
                    slice: state.slice,
                    check: RebuiltSliceCheck::WriteOrder,
                });
                return;
            }
            // The slice written again from its start, as a rerun of the plan
            // does: start its hashes over.
            self.wait_for(slot);
            let lane = self.slots[slot].fresh_lane(self.slice_size);
            let state = &mut self.slots[slot];
            state.received = 0;
            state.carry.clear();
            state.done = false;
            state.lane = Some(lane);
        }
        let room = (self.slots[slot].len - within) as usize;
        let piece = &piece[..piece.len().min(room)];
        if piece.is_empty() {
            return;
        }
        self.wait_for(slot);
        let mut bytes = self.spare.pop().unwrap_or_default();
        let state = &mut self.slots[slot];
        state.received += piece.len() as u64;
        let last = state.received == state.len;
        let available = state.carry.len() + piece.len();
        let send = if last {
            available
        } else {
            available - available % BLOCK
        };
        if send == 0 {
            state.carry.extend_from_slice(piece);
            self.spare.push(bytes);
            return;
        }
        bytes.clear();
        bytes.extend_from_slice(&state.carry);
        let from_piece = send - state.carry.len();
        bytes.extend_from_slice(&piece[..from_piece]);
        state.carry.clear();
        state.carry.extend_from_slice(&piece[from_piece..]);
        let lane = state
            .lane
            .take()
            .expect("the slot's lane is home after wait_for");
        let job = Job {
            slot,
            lane,
            bytes,
            last,
            expect: state.expect,
        };
        self.group_bytes += job.bytes.len();
        self.group.push(job);
        if self.group.len() >= max_lanes() || self.group_bytes >= self.group_cap {
            self.dispatch();
        }
    }

    /// Bring a slot's lane home: send the group holding it, then take
    /// results until it is back.
    fn wait_for(&mut self, slot: usize) {
        if self.slots[slot].lane.is_some() {
            return;
        }
        if self.group.iter().any(|job| job.slot == slot) {
            self.dispatch();
        }
        while self.slots[slot].lane.is_none() {
            self.receive_one();
        }
    }

    fn dispatch(&mut self) {
        if self.group.is_empty() {
            return;
        }
        let group = std::mem::take(&mut self.group);
        let bytes = std::mem::take(&mut self.group_bytes);
        let slice_size = self.slice_size;
        if !self.parallel {
            let done = run_group(group, slice_size);
            self.apply(done);
            return;
        }
        while self.in_flight > 0 && self.in_flight_bytes + bytes > self.max_in_flight {
            self.receive_one();
        }
        self.in_flight += 1;
        self.in_flight_bytes += bytes;
        let tx = self.tx.clone();
        rayon::spawn(move || {
            let _ = tx.send(run_group(group, slice_size));
        });
    }

    fn receive_one(&mut self) {
        let done =
            receive(&self.rx).expect("the checker holds a sender, so the channel stays open");
        self.in_flight -= 1;
        let bytes: usize = done.iter().map(|job| job.bytes.len()).sum();
        self.in_flight_bytes = self.in_flight_bytes.saturating_sub(bytes);
        self.apply(done);
    }

    fn apply(&mut self, done: Vec<JobDone>) {
        for job in done {
            let slot = &mut self.slots[job.slot];
            slot.lane = Some(job.lane);
            if job.last {
                match job.failed {
                    Some(check) => {
                        self.failure.get_or_insert_with(|| RebuiltSliceMismatch {
                            filename: slot.filename.clone(),
                            slice: slot.slice,
                            check,
                        });
                    }
                    None => slot.done = true,
                }
            }
            self.spare.push(job.bytes);
        }
    }

    fn drain(&mut self) {
        self.dispatch();
        while self.in_flight > 0 {
            self.receive_one();
        }
    }

    /// After a repair failed: the slice that failed its check, if one did.
    pub(crate) fn take_failure(&mut self) -> Option<RebuiltSliceMismatch> {
        self.drain();
        self.failure.take()
    }

    /// Finish after the repair wrote everything: every checked slice must
    /// have been written in full and matched.
    pub(crate) fn finish(mut self) -> Result<RebuiltSlices, RebuiltSliceMismatch> {
        self.drain();
        if let Some(failure) = self.failure.take() {
            return Err(failure);
        }
        let mut checked: HashMap<FileId, Vec<bool>> = HashMap::new();
        for slot in &self.slots {
            if !slot.done {
                return Err(RebuiltSliceMismatch {
                    filename: slot.filename.clone(),
                    slice: slot.slice,
                    check: RebuiltSliceCheck::CompleteWrite,
                });
            }
            let mask = checked.entry(slot.file_id).or_default();
            let index = slot.slice as usize;
            if mask.len() <= index {
                mask.resize(index + 1, false);
            }
            mask[index] = true;
        }
        Ok(RebuiltSlices { checked })
    }
}

impl Drop for RebuiltSliceChecker {
    fn drop(&mut self) {
        // Let no worker outlive the repair that fed it.
        while self.in_flight > 0 && receive(&self.rx).is_some() {
            self.in_flight -= 1;
        }
    }
}

/// Take the next finished group. On a pool worker the wait runs queued pool
/// work meanwhile: checked repairs on every worker of a small pool would
/// otherwise all block while the jobs that unblock them stay queued.
fn receive(rx: &mpsc::Receiver<Vec<JobDone>>) -> Option<Vec<JobDone>> {
    if rayon::current_thread_index().is_none() {
        return rx.recv().ok();
    }
    loop {
        match rx.try_recv() {
            Ok(done) => return Some(done),
            Err(mpsc::TryRecvError::Disconnected) => return None,
            Err(mpsc::TryRecvError::Empty) => {}
        }
        if rayon::yield_now() == Some(rayon::Yield::Executed) {
            continue;
        }
        // Nothing queued here: every job is running. Wait briefly, then
        // look for queued work again.
        match rx.recv_timeout(std::time::Duration::from_millis(1)) {
            Ok(done) => return Some(done),
            Err(mpsc::RecvTimeoutError::Disconnected) => return None,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
}

/// A [`FileAccess`] that passes every write to the wrapped access and then to
/// a [`RebuiltSliceChecker`]. Reads pass straight through.
pub(crate) struct CheckingAccess<'a> {
    pub(crate) inner: &'a mut dyn FileAccess,
    pub(crate) checker: &'a mut RebuiltSliceChecker,
}

impl FileAccess for CheckingAccess<'_> {
    fn read_file_range(&self, file_id: &FileId, offset: u64, len: u64) -> io::Result<Vec<u8>> {
        self.inner.read_file_range(file_id, offset, len)
    }

    fn read_file_range_into(
        &self,
        file_id: &FileId,
        offset: u64,
        dst: &mut [u8],
    ) -> io::Result<usize> {
        self.inner.read_file_range_into(file_id, offset, dst)
    }

    fn open_sequential_reader(&self, file_id: &FileId) -> io::Result<Option<Box<dyn io::Read>>> {
        self.inner.open_sequential_reader(file_id)
    }

    fn open_range_reader(&self, file_id: &FileId) -> io::Result<Option<Box<dyn FileRangeReader>>> {
        self.inner.open_range_reader(file_id)
    }

    fn positioned_reads(&self, file_id: &FileId) -> bool {
        self.inner.positioned_reads(file_id)
    }

    fn advise(&self, file_id: &FileId, offset: u64, len: u64) -> io::Result<bool> {
        self.inner.advise(file_id, offset, len)
    }

    fn file_exists(&self, file_id: &FileId) -> bool {
        self.inner.file_exists(file_id)
    }

    fn file_length(&self, file_id: &FileId) -> Option<u64> {
        self.inner.file_length(file_id)
    }

    fn read_file(&self, file_id: &FileId) -> io::Result<Vec<u8>> {
        self.inner.read_file(file_id)
    }

    fn write_file_range(&mut self, file_id: &FileId, offset: u64, data: &[u8]) -> io::Result<()> {
        if self.checker.failure.is_some() {
            return Err(self.checker.failure_error());
        }
        self.inner.write_file_range(file_id, offset, data)?;
        self.checker.accept(file_id, offset, data)
    }

    fn read_recovery_range_into(
        &self,
        exponent: u32,
        offset: u64,
        dst: &mut [u8],
    ) -> io::Result<()> {
        self.inner.read_recovery_range_into(exponent, offset, dst)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::fs;
    use std::path::{Path, PathBuf};

    use bytes::Bytes;

    use super::*;
    use crate::repair::{RepairOptions, execute_repair_checked, plan_repair};
    use crate::repair_transform::{TransformArm, set_transform_arm_override};
    use crate::verify::verify_all;
    use crate::{
        BlockSizing, DiskFileAccess, Par2Creator, Par2CreatorOptions, Par2Error, RecoveryAmount,
        execute_repair_with_options,
    };

    const SLICE: u64 = 65536;

    fn source(len: usize, seed: u32) -> Vec<u8> {
        let mut state = seed | 1;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect()
    }

    /// A set over two sources of five and a half slices each, made by the
    /// creator, and the sources' bytes.
    fn make_set(directory: &Path) -> (Vec<PathBuf>, Vec<(PathBuf, Vec<u8>)>) {
        let sources: Vec<(PathBuf, Vec<u8>)> = (0..2u32)
            .map(|index| {
                let path = directory.join(format!("source{index}.bin"));
                let bytes = source(SLICE as usize * 5 + 4321, 0x9e37_79b9 + index);
                fs::write(&path, &bytes).unwrap();
                (path, bytes)
            })
            .collect();
        let mut options = Par2CreatorOptions::with_output(
            directory.join("set.par2"),
            Some(directory.to_path_buf()),
            sources.iter().map(|(path, _)| path.clone()).collect(),
        );
        options.block_sizing = BlockSizing::Bytes(SLICE);
        options.recovery_amount = RecoveryAmount::Count(10);
        let creator = Par2Creator::new(options);
        let outcome = creator.create(&creator.plan().unwrap()).unwrap();
        (outcome.output_paths, sources)
    }

    /// Damage slices 1 and 5 of the first source and delete the second.
    fn damage(sources: &[(PathBuf, Vec<u8>)]) {
        let mut bytes = sources[0].1.clone();
        bytes[SLICE as usize + 17] ^= 0x40;
        let last = bytes.len() - 3;
        bytes[last] ^= 0x01;
        fs::write(&sources[0].0, bytes).unwrap();
        fs::remove_file(&sources[1].0).unwrap();
    }

    /// Disk access that serves recovery payloads the caller holds, with the
    /// bytes of one payload flipped.
    struct FlippedRecovery<'a> {
        disk: DiskFileAccess,
        payloads: &'a HashMap<u32, Bytes>,
    }

    impl FileAccess for FlippedRecovery<'_> {
        fn read_file_range(&self, id: &FileId, offset: u64, len: u64) -> io::Result<Vec<u8>> {
            self.disk.read_file_range(id, offset, len)
        }
        fn read_file_range_into(
            &self,
            id: &FileId,
            offset: u64,
            dst: &mut [u8],
        ) -> io::Result<usize> {
            self.disk.read_file_range_into(id, offset, dst)
        }
        fn file_exists(&self, id: &FileId) -> bool {
            self.disk.file_exists(id)
        }
        fn file_length(&self, id: &FileId) -> Option<u64> {
            self.disk.file_length(id)
        }
        fn read_file(&self, id: &FileId) -> io::Result<Vec<u8>> {
            self.disk.read_file(id)
        }
        fn write_file_range(&mut self, id: &FileId, offset: u64, data: &[u8]) -> io::Result<()> {
            self.disk.write_file_range(id, offset, data)
        }
        fn read_recovery_range_into(
            &self,
            exponent: u32,
            offset: u64,
            dst: &mut [u8],
        ) -> io::Result<()> {
            let payload = &self.payloads[&exponent];
            let start = offset as usize;
            dst.copy_from_slice(&payload[start..start + dst.len()]);
            Ok(())
        }
    }

    fn standard_options() -> RepairOptions {
        RepairOptions {
            rebuilt_check: crate::RebuiltCheckMode::Standard,
            ..RepairOptions::default()
        }
    }

    /// A set, its repair plan, the flipped recovery payloads and the sources.
    type FlippedSet = (
        Par2FileSet,
        crate::repair::RepairPlan,
        HashMap<u32, Bytes>,
        Vec<(PathBuf, Vec<u8>)>,
    );

    /// The set with every recovery payload's byte 1000 flipped in memory,
    /// served through [`FlippedRecovery`], and the plan for the damage.
    fn flipped_recovery_set(directory: &Path) -> FlippedSet {
        let (paths, sources) = make_set(directory);
        damage(&sources);
        let mut set = Par2FileSet::from_paths(&paths).unwrap();
        let verification = verify_all(&set, &DiskFileAccess::new(directory.into(), &set));
        let plan = plan_repair(&set, &verification).unwrap();
        let mut payloads = HashMap::new();
        for (&exponent, slice) in &mut set.recovery_slices {
            let mut bytes = slice.data.to_vec().unwrap();
            bytes[1000] ^= 0x10;
            slice.data = crate::packet::RecoverySliceData::provided(bytes.len());
            payloads.insert(exponent, Bytes::from(bytes));
        }
        (set, plan, payloads, sources)
    }

    /// With the default `RebuiltCheckMode::Off` nothing is checked: wrong
    /// recovery data rebuilds wrong slices, and the repair writes them and
    /// returns without error, on either repair arm.
    #[test]
    fn the_default_options_check_nothing() {
        assert!(matches!(
            RepairOptions::default().rebuilt_check,
            crate::RebuiltCheckMode::Off
        ));
        for arm in [TransformArm::Off, TransformArm::On] {
            let directory = tempfile::tempdir().unwrap();
            let (set, plan, payloads, sources) = flipped_recovery_set(directory.path());
            let mut access = FlippedRecovery {
                disk: DiskFileAccess::new(directory.path().into(), &set),
                payloads: &payloads,
            };
            set_transform_arm_override(Some(arm));
            let result =
                execute_repair_with_options(&plan, &set, &mut access, &RepairOptions::default());
            set_transform_arm_override(None);
            result.unwrap_or_else(|error| panic!("{arm:?}: {error}"));
            drop(access);
            // The deleted source was rebuilt in full, from the wrong rows.
            let rebuilt = fs::read(&sources[1].0).unwrap();
            assert_eq!(rebuilt.len(), sources[1].1.len(), "{arm:?}");
            assert_ne!(rebuilt, sources[1].1, "{arm:?}");
        }
    }

    /// `Par2Repairer` selects the standard check itself, so wrong recovery
    /// data fails its repair with the typed error and installs nothing.
    #[test]
    fn the_repairer_checks_rebuilt_slices() {
        let directory = tempfile::tempdir().unwrap();
        let (paths, sources) = make_set(directory.path());
        damage(&sources);
        let mut set = Par2FileSet::from_paths(&paths).unwrap();
        for slice in set.recovery_slices.values_mut() {
            let mut bytes = slice.data.to_vec().unwrap();
            bytes[1000] ^= 0x10;
            slice.data = bytes.into();
        }
        let damaged = fs::read(&sources[0].0).unwrap();
        let mut options =
            crate::Par2RepairerOptions::new(directory.path().to_path_buf(), Vec::new());
        options.file_set = Some(set);
        let error = crate::Par2Repairer::new(options)
            .verify_or_repair()
            .unwrap_err();
        assert!(
            matches!(
                error,
                Par2Error::RebuiltSliceCheckFailed {
                    check: RebuiltSliceCheck::Crc32 | RebuiltSliceCheck::Md5,
                    ..
                }
            ),
            "{error}"
        );
        assert_eq!(fs::read(&sources[0].0).unwrap(), damaged);
        assert!(!sources[1].0.exists());
    }

    /// Wrong recovery data rebuilds wrong slices: the check catches the
    /// first one and the repair fails with the same error a failed
    /// post-repair verification gives, on either repair arm.
    #[test]
    fn a_rebuilt_slice_that_fails_its_check_fails_the_repair() {
        for arm in [TransformArm::Off, TransformArm::On] {
            let directory = tempfile::tempdir().unwrap();
            let (paths, sources) = make_set(directory.path());
            damage(&sources);
            let mut set = Par2FileSet::from_paths(&paths).unwrap();
            let verification =
                verify_all(&set, &DiskFileAccess::new(directory.path().into(), &set));
            let plan = plan_repair(&set, &verification).unwrap();
            let mut payloads = HashMap::new();
            for (&exponent, slice) in &mut set.recovery_slices {
                let mut bytes = slice.data.to_vec().unwrap();
                if payloads.is_empty() {
                    bytes[1000] ^= 0x10;
                }
                slice.data = crate::packet::RecoverySliceData::provided(bytes.len());
                payloads.insert(exponent, Bytes::from(bytes));
            }
            let mut access = FlippedRecovery {
                disk: DiskFileAccess::new(directory.path().into(), &set),
                payloads: &payloads,
            };
            set_transform_arm_override(Some(arm));
            let result = execute_repair_with_options(&plan, &set, &mut access, &standard_options());
            set_transform_arm_override(None);
            match result {
                Err(Par2Error::RebuiltSliceCheckFailed { check, .. }) => assert!(
                    matches!(check, RebuiltSliceCheck::Crc32 | RebuiltSliceCheck::Md5),
                    "{arm:?}: {check}"
                ),
                other => panic!("{arm:?}: expected a failed check, got {other:?}"),
            }
        }
    }

    /// With good recovery data every planned slice is checked and the files
    /// come back byte for byte, on one worker and on many.
    #[test]
    fn every_rebuilt_slice_is_checked_and_reported() {
        for threads in [1, 8] {
            let directory = tempfile::tempdir().unwrap();
            let (paths, sources) = make_set(directory.path());
            damage(&sources);
            let set = Par2FileSet::from_paths(&paths).unwrap();
            let mut disk = DiskFileAccess::new(directory.path().into(), &set);
            let verification = verify_all(&set, &disk);
            let plan = plan_repair(&set, &verification).unwrap();
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .unwrap();
            let checked = pool
                .install(|| {
                    execute_repair_checked(&plan, &set, &mut disk, &RepairOptions::default(), None)
                })
                .unwrap()
                .unwrap()
                .checked;
            drop(disk);
            for (path, bytes) in &sources {
                assert_eq!(&fs::read(path).unwrap(), bytes, "{threads}");
            }
            let mut planned: HashMap<FileId, Vec<bool>> = HashMap::new();
            for (file_id, slice) in &plan.missing_slices {
                let mask = planned.entry(*file_id).or_default();
                if mask.len() <= *slice as usize {
                    mask.resize(*slice as usize + 1, false);
                }
                mask[*slice as usize] = true;
            }
            assert_eq!(checked, planned, "{threads}");
        }
    }

    fn checker_for(set: &Par2FileSet, file_id: FileId, len: u64) -> RebuiltSliceChecker {
        let targets = [RepairWriteTarget {
            file_id,
            filename: "source0.bin".into(),
            offset: 0,
            file_end: len,
        }];
        RebuiltSliceChecker::new(&targets, set, None, 64 << 20)
    }

    /// A slice written out of order fails; one written again from its start,
    /// as a rerun does, is checked afresh; one left short fails at the end.
    #[test]
    fn writes_must_arrive_in_order_and_complete() {
        let directory = tempfile::tempdir().unwrap();
        let (paths, sources) = make_set(directory.path());
        let set = Par2FileSet::from_paths(&paths).unwrap();
        let file_id = set
            .recovery_file_ids
            .iter()
            .copied()
            .find(|id| set.file_description(id).unwrap().filename == "source0.bin")
            .unwrap();
        let good = &sources[0].1[..SLICE as usize];
        let len = sources[0].1.len() as u64;

        let mut checker = checker_for(&set, file_id, len);
        checker.accept(&file_id, 0, &good[..1000]).unwrap();
        assert!(checker.accept(&file_id, 2000, &good[2000..3000]).is_err());

        let mut checker = checker_for(&set, file_id, len);
        let mut wrong = good.to_vec();
        wrong[5] ^= 1;
        checker.accept(&file_id, 0, &wrong[..40_000]).unwrap();
        checker.accept(&file_id, 0, &good[..30_000]).unwrap();
        checker.accept(&file_id, 30_000, &good[30_000..]).unwrap();
        assert_eq!(checker.finish().unwrap().checked[&file_id], [true]);

        let mut checker = checker_for(&set, file_id, len);
        checker
            .accept(&file_id, 0, &good[..SLICE as usize - 1])
            .unwrap();
        let failure = checker.finish().unwrap_err();
        assert_eq!(failure.check, RebuiltSliceCheck::CompleteWrite);
    }

    /// Checked repairs running at once on every worker of a pool finish:
    /// a checker waiting for its jobs runs queued pool work meanwhile, so the
    /// jobs that would unblock it are not left behind blocked workers.
    #[test]
    fn concurrent_checks_on_every_worker_finish() {
        let directory = tempfile::tempdir().unwrap();
        let (paths, sources) = make_set(directory.path());
        let set = Par2FileSet::from_paths(&paths).unwrap();
        let file_id = set
            .recovery_file_ids
            .iter()
            .copied()
            .find(|id| set.file_description(id).unwrap().filename == "source0.bin")
            .unwrap();
        let data = sources[0].1.clone();
        let (done_tx, done_rx) = mpsc::channel();
        std::thread::spawn(move || {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(2)
                .build()
                .unwrap();
            let barrier = std::sync::Barrier::new(2);
            let check = || {
                barrier.wait();
                let mut checker = checker_for(&set, file_id, data.len() as u64);
                checker.accept(&file_id, 0, &data).unwrap();
                checker.finish().unwrap().checked[&file_id].clone()
            };
            let (a, b) = pool.install(|| rayon::join(check, check));
            let _ = done_tx.send((a, b));
        });
        let (a, b) = done_rx
            .recv_timeout(std::time::Duration::from_secs(60))
            .expect("concurrent checked repairs deadlocked");
        assert!(a.iter().all(|&ok| ok) && b.iter().all(|&ok| ok));
    }
}
