//! FFT encoding of blocks that arrive once, in the order their files are
//! read, beside [`FftCodec::encode_rows`](super::FftCodec), which reads each
//! block a stripe at a time.

use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::Arc;

use reedsolomon_rs::fft::{RowBank, TransformField};

use super::{BANK_SLACK, FftCodec, FftGeometry, Lane, ROW_BYTES, transform_error};
use crate::runtime::{
    EngineError, EngineResult, ExecutionOptions, MemoryCategory, Reservation, WorkerPool,
};

/// Bytes of one block, as a forward read delivered them.
#[derive(Clone, Copy)]
pub(crate) struct BlockPiece<'a> {
    pub(crate) block: u64,
    /// Where in the block `bytes` go.
    pub(crate) offset: usize,
    pub(crate) bytes: &'a [u8],
}

/// Whole blocks held side by side, a row each, in one page-aligned
/// allocation.
pub(crate) struct BlockBank<L: Lane> {
    /// A bank of a single row, which this cuts into rows of its own.
    bank: RowBank<L>,
    rows: usize,
    /// Symbols of a row, and from the start of one row to the next.
    width: usize,
    pitch: usize,
    unit: usize,
}

/// A copy worth handing to the pool, and the most one task of it copies.
const SHARED_COPY: usize = 1 << 20;
const COPY_PART: usize = 256 << 10;

impl<L: Lane> BlockBank<L> {
    /// Rows a multiple of the cache's set spacing apart would share its sets,
    /// so such rows are padded, as [`RowBank`] pads its own.
    fn pitch(width: usize) -> usize {
        if (width * size_of::<L>()).is_multiple_of(512) {
            width + RowBank::<L>::ROW_PAD / size_of::<L>()
        } else {
            width
        }
    }

    /// What `rows` rows of `block` bytes allocate.
    pub(crate) fn charge(rows: usize, block: usize, unit: usize) -> EngineResult<usize> {
        rows.checked_mul(Self::pitch(block / unit))
            .and_then(|symbols| RowBank::<L>::allocation_bytes(1, symbols))
            .ok_or(EngineError::resource_limit("forward block rows"))
    }

    pub(crate) fn new(rows: usize, block: usize, unit: usize) -> EngineResult<Self> {
        let width = block / unit;
        let pitch = Self::pitch(width);
        let bank = rows
            .checked_mul(pitch)
            .and_then(|symbols| RowBank::zeroed(1, symbols))
            .ok_or(EngineError::resource_limit("forward block rows"))?;
        Ok(Self {
            bank,
            rows,
            width,
            pitch,
            unit,
        })
    }

    pub(crate) fn rows(&self) -> usize {
        self.rows
    }

    fn cells(&mut self) -> &mut [L] {
        self.bank.rows_mut().pop().expect("a bank of one row")
    }

    pub(crate) fn row(&self, row: usize) -> &[L] {
        &self.bank.row(0)[row * self.pitch..][..self.width]
    }

    /// Clear `bytes` of `row`.
    pub(crate) fn zero(&mut self, row: usize, mut bytes: Range<usize>) {
        let (unit, width) = (self.unit, self.width);
        let at = row * self.pitch;
        let row = &mut self.cells()[at..at + width];
        if let Some(image) = L::direct(unit, row) {
            image[bytes].fill(0);
            return;
        }
        while !bytes.is_empty() {
            let take = bytes.len().min(64);
            L::put(row, bytes.start, &[0; 64][..take]);
            bytes.start += take;
        }
    }

    /// The columns `columns`, in symbols, of each of `rows`.
    fn stripe(&mut self, rows: Range<usize>, columns: &Range<usize>) -> Vec<&mut [L]> {
        let pitch = self.pitch;
        self.cells()[rows.start * pitch..rows.end * pitch]
            .chunks_exact_mut(pitch)
            .map(|row| &mut row[columns.clone()])
            .collect()
    }

    /// Copy `pieces` in, each as `(row, byte offset, bytes)` and none over
    /// another.
    pub(crate) fn store(
        &mut self,
        pieces: &mut Vec<(usize, usize, &[u8])>,
        pool: Option<&WorkerPool>,
    ) {
        let (unit, pitch, width) = (self.unit, self.pitch, self.width);
        let cells = self.cells();
        let Some(mut image) = L::direct(unit, cells) else {
            for (row, offset, bytes) in pieces.drain(..) {
                L::put(&mut cells[row * pitch..][..width], offset, bytes);
            }
            return;
        };
        let shared = pool.filter(|_| {
            pieces
                .iter()
                .map(|(_, _, bytes)| bytes.len())
                .sum::<usize>()
                >= SHARED_COPY
        });
        let Some(pool) = shared else {
            for (row, offset, bytes) in pieces.drain(..) {
                image[row * pitch * unit + offset..][..bytes.len()].copy_from_slice(bytes);
            }
            return;
        };
        pieces.sort_unstable_by_key(|&(row, offset, _)| (row, offset));
        let mut parts = Vec::new();
        let mut at = 0;
        for (row, offset, bytes) in pieces.drain(..) {
            let start = row * pitch * unit + offset;
            let (_, rest) = image.split_at_mut(start - at);
            let (to, rest) = rest.split_at_mut(bytes.len());
            image = rest;
            at = start + bytes.len();
            parts.extend(to.chunks_mut(COPY_PART).zip(bytes.chunks(COPY_PART)));
        }
        pool.pool().install(|| {
            use rayon::prelude::*;
            parts
                .into_par_iter()
                .for_each(|(to, from)| to.copy_from_slice(from));
        });
    }
}

/// Bytes written so far to each row of a bank, from its start: 0 for a row
/// whose contents are left over and stand for zeros.
struct Filled(Vec<usize>);

impl Filled {
    fn new(rows: usize) -> Self {
        Self(vec![0; rows])
    }

    /// Note a piece about to be stored, clearing what a row has not been
    /// given before it.
    fn take<L: Lane>(&mut self, bank: &mut BlockBank<L>, row: usize, offset: usize, length: usize) {
        if self.0[row] < offset {
            bank.zero(row, self.0[row]..offset);
        }
        self.0[row] = offset + length;
    }

    /// Clear the rest of `row`, and forget it. Whether it held anything.
    fn close<L: Lane>(&mut self, bank: &mut BlockBank<L>, row: usize, block: usize) -> bool {
        let filled = std::mem::take(&mut self.0[row]);
        if filled < block {
            bank.zero(row, filled..block);
        }
        filled != 0
    }
}

/// Pieces of blocks whose chunk has already been transformed: a packed block
/// stays open until its last tail arrives.
struct Late<L: Lane> {
    bank: BlockBank<L>,
    filled: Filled,
    rows: BTreeMap<u64, usize>,
}

/// An FFT encode of every cohort at once from blocks that arrive in file
/// order.
///
/// A chunk is `capacity` inputs of one cohort, so `capacity * cohorts`
/// consecutive blocks hold one chunk of every cohort: the window. Blocks are
/// collected until one past the window arrives; the window's chunks are then
/// transformed and added into the sums, exactly as
/// [`FftCodec::encode_rows`](super::FftCodec) adds a chunk it has read. The
/// first window is transformed in the sums' own rows.
///
/// The transform is linear, so a block may arrive in parts on either side of
/// its window's transform: each part is transformed where the block goes, the
/// rest of the row zero. The parts that come after are held until the end, or
/// until the rows for holding them run out.
pub(crate) struct FftStream<L: Lane> {
    codec: FftCodec,
    cohorts: usize,
    block: usize,
    /// Symbols of a row transformed at a time.
    stripe: usize,
    sum: BlockBank<L>,
    /// The window being collected, once the first has left the sums.
    work: Option<BlockBank<L>>,
    filled: Filled,
    window: u64,
    in_sum: bool,
    late: Option<Late<L>>,
    _memory: Reservation,
}

/// What an [`FftStream`] encodes.
#[derive(Clone, Copy)]
pub(crate) struct FftStreamShape {
    pub(crate) geometry: FftGeometry,
    pub(crate) cohorts: usize,
    /// Bytes of a block.
    pub(crate) block: usize,
    /// Bytes the caller has reserved for the encoded rows and leaves untouched
    /// until [`FftStream::finish`].
    pub(crate) rows: usize,
    /// Blocks that get a piece after their window has been left.
    pub(crate) late: usize,
    /// Bytes the caller would rather have than more rows for late blocks.
    pub(crate) spare: usize,
}

impl<L: Lane> FftStream<L> {
    /// Admit the rows, the tables and a pool, or refuse before any block
    /// arrives. Returns the least the budget must have free for this to
    /// succeed.
    pub(crate) fn new(
        shape: FftStreamShape,
        options: &ExecutionOptions,
    ) -> EngineResult<(Self, usize)> {
        const WHAT: &str = "forward FFT rows";
        let overflow = || EngineError::resource_limit(WHAT);
        let g = shape.geometry;
        let unit = g.field_bytes();
        if shape.block == 0 || !shape.block.is_multiple_of(unit) {
            return Err(EngineError::InvalidState("FFT block alignment"));
        }
        let rows = g.capacity.checked_mul(shape.cohorts).ok_or_else(overflow)?;
        let sum = BlockBank::<L>::charge(rows, shape.block, unit)?;
        let windows = g.inputs.div_ceil(g.capacity);
        // The encoded rows are written once the window is dropped, so the two
        // share the room the caller reserved for the first of them.
        let work = if windows > 1 { sum } else { 0 };
        let late_row = BlockBank::<L>::charge(1, shape.block, unit)?
            .checked_add(64 + size_of::<usize>())
            .ok_or_else(overflow)?;
        let held = sum
            .checked_add(work.saturating_sub(shape.rows))
            .and_then(|n| n.checked_add(if shape.late == 0 { 0 } else { late_row }))
            .and_then(|n| n.checked_add(g.capacity.checked_mul(2 * ROW_BYTES)?))
            .and_then(|n| n.checked_add(rows.checked_mul(size_of::<usize>())?))
            .and_then(|n| n.checked_add(BANK_SLACK))
            .ok_or_else(overflow)?;
        let tables = TransformField::allocation_bytes(g.bits).map_err(transform_error)?;
        let memory = &options.memory;
        let refused = |need: usize, available: usize| {
            EngineError::budget_limit(WHAT, need, memory.limit(), available)
        };
        let available = memory.available();
        let need = held.checked_add(tables).ok_or_else(overflow)?;
        if need > available {
            return Err(refused(need, available));
        }
        let mut reservation = memory.reserve_as(MemoryCategory::CodecScratch, held)?;
        let mut codec = FftCodec::new(g, options.clone())?;
        let stripe = options.stripe_bytes.min(shape.block) / unit * unit;
        if stripe == 0 {
            return Err(overflow());
        }
        // What a transform keeps beside its rows depends on its threads.
        let units =
            |codec: &FftCodec| codec.walk_units_bytes(g.capacity * 2, stripe, size_of::<L>());
        let threaded = units(&codec);
        let pool = codec.workers.take();
        let serial = units(&codec);
        let need = need.checked_add(serial).ok_or_else(overflow)?;
        if need > available {
            return Err(refused(need, available));
        }
        match reservation.grow_by(threaded) {
            Ok(()) => codec.workers = pool,
            Err(EngineError::ResourceLimit(_)) => {
                drop(pool);
                options.diagnostics.note_workers(1, options.workers);
                reservation.grow_by(serial)?;
            }
            Err(error) => return Err(error),
        }
        let late = if shape.late == 0 {
            None
        } else {
            let more =
                (shape.late - 1).min(memory.available().saturating_sub(shape.spare) / late_row);
            reservation.grow_by(more * late_row)?;
            Some(Late {
                bank: BlockBank::new(1 + more, shape.block, unit)?,
                filled: Filled::new(1 + more),
                rows: BTreeMap::new(),
            })
        };
        tracing::debug!(
            rows,
            windows,
            late = late.as_ref().map_or(0, |late| late.bank.rows()),
            "PAR3 forward FFT encode admitted"
        );
        Ok((
            Self {
                codec,
                cohorts: shape.cohorts,
                block: shape.block,
                stripe: stripe / unit,
                sum: BlockBank::new(rows, shape.block, unit)?,
                work: if windows > 1 {
                    Some(BlockBank::new(rows, shape.block, unit)?)
                } else {
                    None
                },
                filled: Filled::new(rows),
                window: 0,
                in_sum: true,
                late,
                _memory: reservation,
            },
            need,
        ))
    }

    pub(crate) fn pool(&self) -> Option<Arc<WorkerPool>> {
        self.codec.workers.clone()
    }

    /// Consecutive blocks holding one chunk of every cohort.
    fn window_blocks(&self) -> u64 {
        (self.sum.rows()) as u64
    }

    /// The row of `block` in its window: a chunk's rows are adjacent.
    fn row_of(&self, block: u64) -> usize {
        let at = (block % self.window_blocks()) as usize;
        at % self.cohorts * self.codec.geometry.capacity + at / self.cohorts
    }

    /// Take pieces in the order they were read.
    pub(crate) fn write(&mut self, pieces: &[BlockPiece<'_>]) -> EngineResult<()> {
        let mut ready = Vec::with_capacity(pieces.len());
        for piece in pieces {
            let window = piece.block / self.window_blocks();
            if window < self.window {
                self.write_late(piece, &mut ready)?;
                continue;
            }
            if window > self.window {
                self.store(&mut ready);
                self.close_window()?;
                self.window = window;
            }
            let row = self.row_of(piece.block);
            let bank = if self.in_sum {
                &mut self.sum
            } else {
                self.work
                    .as_mut()
                    .ok_or(EngineError::InvalidState("forward FFT window"))?
            };
            self.filled.take(bank, row, piece.offset, piece.bytes.len());
            ready.push((row, piece.offset, piece.bytes));
        }
        self.store(&mut ready);
        Ok(())
    }

    fn store(&mut self, ready: &mut Vec<(usize, usize, &[u8])>) {
        let bank = match &mut self.work {
            Some(work) if !self.in_sum => work,
            _ => &mut self.sum,
        };
        bank.store(ready, self.codec.workers.as_deref());
    }

    /// Hold a piece of a block whose window has been left. When no row is
    /// free for it, what is held is added into the sums first.
    fn write_late(
        &mut self,
        piece: &BlockPiece<'_>,
        ready: &mut Vec<(usize, usize, &[u8])>,
    ) -> EngineResult<()> {
        let full = self.late.as_ref().is_none_or(|late| {
            !late.rows.contains_key(&piece.block) && late.rows.len() == late.bank.rows()
        });
        if full {
            self.store(ready);
            self.close_window()?;
            self.close_late()?;
        }
        let late = self
            .late
            .as_mut()
            .ok_or(EngineError::InvalidState("forward FFT window"))?;
        let free = late.rows.len();
        let row = *late.rows.entry(piece.block).or_insert(free);
        late.filled
            .take(&mut late.bank, row, piece.offset, piece.bytes.len());
        late.bank
            .store(&mut vec![(row, piece.offset, piece.bytes)], None);
        Ok(())
    }

    /// Transform what the window holds into the sums, leaving its rows free.
    fn close_window(&mut self) -> EngineResult<()> {
        let capacity = self.codec.geometry.capacity;
        let window = usize::try_from(self.window)
            .map_err(|_| EngineError::InvalidState("forward FFT window"))?;
        for cohort in 0..self.cohorts {
            let rows = cohort * capacity..(cohort + 1) * capacity;
            let empty = self.filled.0[rows.clone()]
                .iter()
                .all(|&filled| filled == 0);
            if empty && !self.in_sum {
                continue;
            }
            let bank = match &mut self.work {
                Some(work) if !self.in_sum => work,
                _ => &mut self.sum,
            };
            let zero: Vec<bool> = rows
                .clone()
                .map(|row| !self.filled.close(bank, row, self.block))
                .collect();
            if empty {
                continue;
            }
            let zero = zero.contains(&true).then_some(zero.as_slice());
            let origin = capacity + window * capacity;
            for start in (0..self.sum.width).step_by(self.stripe) {
                self.codec.options.cancel.check()?;
                let columns = start..(start + self.stripe).min(self.sum.width);
                let mut sum = self.sum.stripe(rows.clone(), &columns);
                match &mut self.work {
                    Some(work) if !self.in_sum => self.codec.transform_counted(
                        &mut work.stripe(rows.clone(), &columns),
                        zero,
                        origin,
                        true,
                        Some(&mut sum),
                        0,
                    )?,
                    _ => self.codec.transform(&mut sum, zero, origin, true)?,
                }
            }
        }
        self.in_sum = false;
        Ok(())
    }

    /// Transform the held parts of earlier windows into the sums. The window
    /// has been closed, so its rows are free.
    fn close_late(&mut self) -> EngineResult<()> {
        let Some(mut late) = self.late.take() else {
            return Ok(());
        };
        let current = self.window;
        let mut held = std::mem::take(&mut late.rows).into_iter().peekable();
        while let Some((block, from)) = held.next() {
            self.window = block / self.window_blocks();
            let row = self.row_of(block);
            let work = self
                .work
                .as_mut()
                .ok_or(EngineError::InvalidState("forward FFT window"))?;
            late.filled.close(&mut late.bank, from, self.block);
            let at = row * work.pitch;
            let width = work.width;
            work.cells()[at..at + width].copy_from_slice(late.bank.row(from));
            self.filled.0[row] = self.block;
            if held
                .peek()
                .is_none_or(|(next, _)| next / self.window_blocks() != self.window)
            {
                self.close_window()?;
            }
        }
        self.window = current;
        self.late = Some(late);
        Ok(())
    }

    /// Transform the last of it and return `bytes` of encoded rows, the
    /// recovery indices from `first` on, across cohorts.
    pub(crate) fn finish(mut self, first: u64, bytes: usize) -> EngineResult<Vec<u8>> {
        self.close_window()?;
        self.close_late()?;
        (self.work, self.late) = (None, None);
        let capacity = self.codec.geometry.capacity;
        for cohort in 0..self.cohorts {
            for start in (0..self.sum.width).step_by(self.stripe) {
                self.codec.options.cancel.check()?;
                let columns = start..(start + self.stripe).min(self.sum.width);
                let mut rows = self
                    .sum
                    .stripe(cohort * capacity..(cohort + 1) * capacity, &columns);
                self.codec.transform(&mut rows, None, 0, false)?;
            }
        }
        let (sum, unit, cohorts) = (&self.sum, self.sum.unit, self.cohorts);
        let first = usize::try_from(first / cohorts as u64)
            .map_err(|_| EngineError::InvalidState("FFT recovery range exceeds capacity"))?;
        let mut out = vec![0; bytes];
        let write = |(index, out): (usize, &mut [u8])| {
            let row = sum.row(index % cohorts * capacity + first + index / cohorts);
            match L::direct_ref(unit, row) {
                Some(row) => out.copy_from_slice(row),
                None => L::pack(unit, row, out),
            }
        };
        match &self.codec.workers {
            Some(workers) => workers.pool().install(|| {
                use rayon::prelude::*;
                out.par_chunks_exact_mut(self.block)
                    .enumerate()
                    .for_each(write);
            }),
            None => out.chunks_exact_mut(self.block).enumerate().for_each(write),
        }
        Ok(out)
    }
}
