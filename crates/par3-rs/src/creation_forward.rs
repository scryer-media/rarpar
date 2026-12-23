//! Creation in one pass: the recovery rows of a set with a forward source,
//! encoded while its files are hashed.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};
use std::sync::Arc;

use crate::creation::CreationCodec;
use crate::fft::FftGeometry;
use crate::fft::stream::{BlockBank, BlockPiece, FftStream, FftStreamShape};
use crate::gf::{AnyField, BATCH_SOURCES, Gf8, Gf16, MulAccBatch};
use crate::packet::GaloisField;
use crate::runtime::{
    EngineError, EngineResult, ExecutionOptions, MemoryCategory, Reservation, Stage, WorkerPool,
};
use crate::source::{SourceId, SourceSnapshot};

/// A stream that can be read once, and the bytes it was said to hold.
pub(crate) struct ForwardReader {
    source: SourceId,
    declared: u64,
    reader: Box<dyn Read + Send>,
}

impl ForwardReader {
    pub(crate) fn new(source: SourceId, declared: u64, reader: Box<dyn Read + Send>) -> Self {
        Self {
            source,
            declared,
            reader,
        }
    }

    /// One read, again when it was interrupted.
    fn read(&mut self, options: &ExecutionOptions, out: &mut [u8]) -> EngineResult<usize> {
        loop {
            options.cancel.check()?;
            match options.diagnostics.read(self.reader.as_mut(), out) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                read => return Ok(read?),
            }
        }
    }

    /// Fill `out`, which starts at byte `at` of the stream.
    pub(crate) fn fill(
        &mut self,
        options: &ExecutionOptions,
        at: u64,
        out: &mut [u8],
    ) -> EngineResult<()> {
        let mut done = 0;
        while done < out.len() {
            match self.read(options, &mut out[done..])? {
                0 => {
                    return Err(EngineError::ForwardSourceEnded {
                        source_id: self.source,
                        declared: self.declared,
                        read: at + done as u64,
                    });
                }
                read => done += read,
            }
        }
        Ok(())
    }

    /// Ask for one byte past the declared length: a stream that has one is
    /// not the file that was described.
    pub(crate) fn finish(mut self, options: &ExecutionOptions) -> EngineResult<()> {
        if self.read(options, &mut [0])? != 0 {
            return Err(EngineError::ForwardSourceRanLong {
                source_id: self.source,
                declared: self.declared,
            });
        }
        Ok(())
    }
}

/// Where a file's bytes go: its full blocks are consecutive, and its tail,
/// unless the File packet holds it, is part of one more block.
#[derive(Clone, Copy)]
pub(crate) struct FileSpan {
    pub(crate) source: SourceId,
    pub(crate) snapshot: SourceSnapshot,
    /// The first full block; unused by a file without one.
    pub(crate) first: u64,
    /// The block the tail is packed into and where in it.
    pub(crate) tail: Option<(u64, u64)>,
}

/// A set settled from its lengths alone, before any byte is read.
pub(crate) struct ForwardLayout {
    /// In the order the files are read.
    pub(crate) files: Vec<FileSpan>,
    pub(crate) blocks: u64,
    pub(crate) block_size: u64,
    /// The codec with its geometry chosen, and the count completed to rows.
    pub(crate) codec: CreationCodec,
    pub(crate) first_recovery: u64,
    pub(crate) recovery_count: u64,
    pub(crate) cohorts: u64,
    pub(crate) field: GaloisField,
    /// What execution takes beside the plan and the rows.
    pub(crate) writing: usize,
}

impl ForwardLayout {
    /// Blocks that get a tail after a block of a later window, windows being
    /// `window` consecutive blocks.
    fn late_blocks(&self, window: u64) -> usize {
        let mut frontier = 0;
        let mut late = BTreeSet::new();
        for file in &self.files {
            let full = file.snapshot.len / self.block_size;
            if full != 0 {
                frontier = frontier.max((file.first + full - 1) / window);
            }
            if let Some((block, _)) = file.tail {
                if block / window < frontier {
                    late.insert(block);
                }
                frontier = frontier.max(block / window);
            }
        }
        late.len()
    }
}

/// What a forward build reads and how it is laid out.
pub(crate) struct ForwardWalk {
    pub(crate) streams: BTreeMap<SourceId, ForwardReader>,
    pub(crate) layout: ForwardLayout,
}

/// Recovery rows encoded while the plan was built, by which it can be
/// executed any number of times without a source.
pub(crate) struct HeldRows {
    pub(crate) rows: Vec<u8>,
    _reservation: Reservation,
    /// The least budget the build succeeds in.
    pub(crate) build_floor: usize,
}

/// Every recovery row, accumulating as blocks arrive.
pub(crate) struct ForwardEncoder {
    rows: Vec<u8>,
    /// For the rows, whether or not they are allocated yet.
    reservation: Reservation,
    codec: Codec,
    block: usize,
    first: u64,
    floor: usize,
    options: ExecutionOptions,
}

enum Codec {
    /// Every row of a cohort is the exclusive-or of its blocks.
    Xor {
        cohorts: usize,
    },
    Fft8(FftStream<u8>),
    Fft16(FftStream<u16>),
    Cauchy8(CauchyStream<Gf8>),
    Cauchy16(CauchyStream<Gf16>),
}

impl ForwardEncoder {
    /// Admit the rows and everything the encode needs, or refuse with nothing
    /// read. `returned` bytes the caller holds go back before the set is
    /// written; `spare` are better left free than taken for optional buffers.
    /// `None` for a set without recovery.
    pub(crate) fn new(
        layout: &ForwardLayout,
        options: &ExecutionOptions,
        returned: usize,
        spare: usize,
    ) -> EngineResult<Option<Self>> {
        const ROWS: &str = "forward recovery rows";
        if layout.recovery_count == 0 {
            return Ok(None);
        }
        let wide =
            |value: u64| usize::try_from(value).map_err(|_| EngineError::resource_limit(ROWS));
        let (block, count) = (wide(layout.block_size)?, wide(layout.recovery_count)?);
        let cohorts = wide(layout.cohorts)?;
        let bytes = block
            .checked_mul(count)
            .ok_or(EngineError::resource_limit(ROWS))?;
        let memory = &options.memory;
        // The rows stay with the plan, so they must also fit beside what
        // writing the set takes once the encode has given back its buffers.
        let written = bytes
            .saturating_add(layout.writing)
            .saturating_sub(returned);
        let available = memory.available();
        if written > available {
            return Err(EngineError::budget_limit(
                ROWS,
                written,
                memory.limit(),
                available,
            ));
        }
        let reservation = memory.reserve_as(MemoryCategory::OutputStaging, bytes)?;
        let (codec, encode) = match layout.codec {
            CreationCodec::FftAuto => {
                return Err(EngineError::InvalidState("unresolved FFT geometry"));
            }
            CreationCodec::Fft { capacity_log2, .. } => {
                let geometry =
                    FftGeometry::new(layout.blocks.div_ceil(layout.cohorts), capacity_log2)?;
                if geometry.is_trivial() {
                    (Codec::Xor { cohorts }, 0)
                } else {
                    let window = layout.cohorts * geometry.capacity() as u64;
                    let shape = FftStreamShape {
                        geometry,
                        cohorts,
                        block,
                        rows: bytes,
                        late: layout.late_blocks(window),
                        spare,
                    };
                    if geometry.field_bytes() == 1 {
                        let (stream, floor) = FftStream::new(shape, options)?;
                        (Codec::Fft8(stream), floor)
                    } else {
                        let (stream, floor) = FftStream::new(shape, options)?;
                        (Codec::Fft16(stream), floor)
                    }
                }
            }
            CreationCodec::Cauchy => {
                let tables = memory.reserve_as(
                    MemoryCategory::CodecTables,
                    crate::gf::construction_cost(&layout.field),
                )?;
                match crate::gf::for_set(&layout.field)? {
                    AnyField::Gf8(field) => {
                        let (stream, floor) =
                            CauchyStream::new(field, tables, layout, bytes, options, spare)?;
                        (Codec::Cauchy8(stream), floor)
                    }
                    AnyField::Gf16(field) => {
                        let (stream, floor) =
                            CauchyStream::new(field, tables, layout, bytes, options, spare)?;
                        (Codec::Cauchy16(stream), floor)
                    }
                }
            }
        };
        let rows = match &codec {
            // Written last, into room the encode has by then given back.
            Codec::Fft8(_) | Codec::Fft16(_) => Vec::new(),
            _ => vec![0; bytes],
        };
        Ok(Some(Self {
            rows,
            reservation,
            codec,
            block,
            first: layout.first_recovery,
            floor: written.max(bytes.saturating_add(encode)),
            options: options.clone(),
        }))
    }

    /// The least [`Self::new`] needs free.
    pub(crate) fn floor(&self) -> usize {
        self.floor
    }

    /// The encode's workers, which the hash pass may use while it waits.
    pub(crate) fn pool(&self) -> Option<Arc<WorkerPool>> {
        match &self.codec {
            Codec::Xor { .. } => None,
            Codec::Fft8(stream) => stream.pool(),
            Codec::Fft16(stream) => stream.pool(),
            Codec::Cauchy8(stream) => stream.pool.clone(),
            Codec::Cauchy16(stream) => stream.pool.clone(),
        }
    }

    /// Take pieces in the order they were read.
    fn write(&mut self, pieces: &[BlockPiece<'_>]) -> EngineResult<()> {
        self.options.cancel.check()?;
        match &mut self.codec {
            Codec::Xor { cohorts } => {
                for piece in pieces {
                    let row = (piece.block % *cohorts as u64) as usize;
                    let row = &mut self.rows[row * self.block + piece.offset..];
                    for (to, from) in row.iter_mut().zip(piece.bytes) {
                        *to ^= from;
                    }
                }
                Ok(())
            }
            Codec::Fft8(stream) => stream.write(pieces),
            Codec::Fft16(stream) => stream.write(pieces),
            Codec::Cauchy8(stream) => stream.write(&mut self.rows, pieces),
            Codec::Cauchy16(stream) => stream.write(&mut self.rows, pieces),
        }
    }

    /// The finished rows, everything else given back.
    pub(crate) fn finish(self) -> EngineResult<HeldRows> {
        let mut progress = self.options.stage(Stage::Encode)?;
        let mut rows = self.rows;
        match self.codec {
            Codec::Xor { cohorts } => {
                let (sums, rest) = rows.split_at_mut(cohorts * self.block);
                for copy in rest.chunks_exact_mut(cohorts * self.block) {
                    copy.copy_from_slice(sums);
                }
            }
            Codec::Fft8(stream) => rows = stream.finish(self.first, self.reservation.bytes())?,
            Codec::Fft16(stream) => rows = stream.finish(self.first, self.reservation.bytes())?,
            Codec::Cauchy8(mut stream) => stream.fold(&mut rows)?,
            Codec::Cauchy16(mut stream) => stream.fold(&mut rows)?,
        }
        progress.advance(rows.len() as u64);
        Ok(HeldRows {
            rows,
            _reservation: self.reservation,
            build_floor: 0,
        })
    }
}

/// Hands one file's bytes, as they are hashed, to the encoder.
pub(crate) struct Tap<'a> {
    pub(crate) encoder: &'a mut ForwardEncoder,
    pub(crate) span: FileSpan,
}

impl Tap<'_> {
    /// The file's bytes from `at`.
    pub(crate) fn write(&mut self, at: u64, bytes: &[u8]) -> EngineResult<()> {
        /// Pieces listed at a time: small blocks make many of a buffer.
        const PIECES: usize = 1024;
        let size = self.encoder.block as u64;
        let full = self.span.snapshot.len / size;
        let end = at + bytes.len() as u64;
        let mut start = at;
        let mut pieces = Vec::with_capacity(
            PIECES.min(usize::try_from(bytes.len() as u64 / size).unwrap_or(PIECES) + 2),
        );
        while start < end {
            let chunk = start / size;
            let stop = end.min((chunk + 1) * size);
            let within = start - chunk * size;
            let place = if chunk < full {
                Some((self.span.first + chunk, within))
            } else {
                // An inline tail is in no block.
                self.span
                    .tail
                    .map(|(block, offset)| (block, offset + within))
            };
            if let Some((block, offset)) = place {
                pieces.push(BlockPiece {
                    block,
                    offset: offset as usize,
                    bytes: &bytes[(start - at) as usize..(stop - at) as usize],
                });
            }
            start = stop;
            if pieces.len() == PIECES || start == end {
                self.encoder.write(&pieces)?;
                pieces.clear();
            }
        }
        Ok(())
    }
}

/// Most bytes of a row folded at a time. A batch's worth of columns this wide
/// stays in the cache while every row takes them.
const TILE: usize = 16 << 10;

/// One tile of one row in a fold.
struct RowTile<'a> {
    row: usize,
    at: usize,
    out: &'a mut [u8],
}

/// Budget for one [`RowTile`], with the iterator it is cut by.
const TILE_BYTES: usize = 64;

/// A block being collected: which, and the bytes of it held.
struct Collected {
    block: u64,
    start: usize,
    end: usize,
}

/// A Cauchy encode from blocks that arrive in file order. Blocks are
/// collected into a batch, and a full batch is folded into every row by the
/// grouped kernel the encode that reads blocks uses. A row is a
/// sum over blocks and a block a sum of its parts, so the parts of a packed
/// block fold wherever they fall and nothing is held for them.
struct CauchyStream<F: MulAccBatch> {
    field: F,
    /// A row for each tile, with the tile's columns of every slot side by
    /// side. Whole blocks side by side would put one tile's columns a block
    /// apart, a power of two mostly, and more of them than the cache has ways.
    batch: BlockBank<u8>,
    slots: usize,
    /// Bytes of a block in one tile; its last may be shorter.
    tile: usize,
    held: Vec<Collected>,
    pool: Option<Arc<WorkerPool>>,
    block: usize,
    first: u64,
    options: ExecutionOptions,
    _memory: (Reservation, Reservation),
}

impl<F: MulAccBatch + Sync> CauchyStream<F> {
    /// Returns the least the budget must have free, tables included, beside
    /// the rows.
    fn new(
        field: F,
        tables: Reservation,
        layout: &ForwardLayout,
        rows: usize,
        options: &ExecutionOptions,
        spare: usize,
    ) -> EngineResult<(Self, usize)> {
        const WHAT: &str = "forward Cauchy batch";
        /// Rows and workers meet once per batch: see `encode_cauchy`.
        const MIN_WORKER_BYTES: usize = 1 << 20;
        /// The most memory a batch takes when the rows take less.
        const BATCH_BYTES: usize = 64 << 20;
        let memory = &options.memory;
        let block =
            usize::try_from(layout.block_size).map_err(|_| EngineError::resource_limit(WHAT))?;
        let count = rows / block;
        let cuts = block.div_ceil(TILE);
        let tile = if cuts == 1 {
            block
        } else {
            block.div_ceil(cuts).next_multiple_of(64)
        };
        let tiles = (cuts + 1)
            .checked_mul(count)
            .and_then(|tiles| tiles.checked_mul(TILE_BYTES))
            .ok_or(EngineError::resource_limit(WHAT))?;
        let charge = |slots: usize| {
            BlockBank::<u8>::charge(cuts, slots * tile, 1).map(|bytes| {
                bytes
                    .saturating_add(slots * size_of::<Collected>())
                    .saturating_add(tiles)
            })
        };
        let least = charge(1)?;
        let available = memory.available();
        if least > available {
            return Err(EngineError::budget_limit(
                WHAT,
                least,
                memory.limit(),
                available,
            ));
        }
        // Each batch walks every row once, so two groups save memory traffic
        // over one; small blocks take more of them to make a fold worth its
        // workers.
        let most = (2 * BATCH_SOURCES)
            .max((1 << 20) / block)
            .min(1024)
            .min(usize::try_from(layout.blocks).unwrap_or(usize::MAX))
            .min(rows.max(BATCH_BYTES) / block)
            .max(1);
        let work = usize::try_from(layout.blocks)
            .unwrap_or(usize::MAX)
            .saturating_mul(rows)
            / MIN_WORKER_BYTES;
        let stacks = WorkerPool::unnarrowed_bytes(options, work);
        let fitting = |room: usize, most: usize| -> EngineResult<usize> {
            let (mut low, mut high) = (0, most);
            while low < high {
                let middle = low + (high - low).div_ceil(2);
                if charge(middle)? <= room {
                    low = middle;
                } else {
                    high = middle - 1;
                }
            }
            Ok(low)
        };
        // One whole group comes before the hash pass's wider buffers, and the
        // workers before a second block of a group.
        let group = most.min(BATCH_SOURCES);
        let roomy = fitting(available.saturating_sub(stacks).saturating_sub(spare), most)?;
        let slots = if roomy >= group {
            roomy
        } else {
            match fitting(available.saturating_sub(stacks), group)? {
                0 => 1,
                slots => slots,
            }
        };
        let scratch = memory.reserve_as(MemoryCategory::CodecScratch, charge(slots)?)?;
        let pool = WorkerPool::for_work(options, work, 0)?.map(Arc::new);
        tracing::debug!(slots, count, "PAR3 forward Cauchy encode admitted");
        let floor = least + tables.bytes();
        Ok((
            Self {
                field,
                batch: BlockBank::new(cuts, slots * tile, 1)?,
                slots,
                tile,
                held: Vec::with_capacity(slots),
                pool,
                block,
                first: layout.first_recovery,
                options: options.clone(),
                _memory: (tables, scratch),
            },
            floor,
        ))
    }

    fn write(&mut self, rows: &mut [u8], pieces: &[BlockPiece<'_>]) -> EngineResult<()> {
        let mut ready = Vec::with_capacity(pieces.len());
        for piece in pieces {
            let end = piece.offset + piece.bytes.len();
            // A piece mostly continues the last block; a tail may continue
            // any that is still held.
            let known = if piece.offset == 0 {
                None
            } else {
                self.held
                    .iter()
                    .rposition(|held| held.block == piece.block && held.end == piece.offset)
            };
            let slot = match known {
                Some(slot) => {
                    self.held[slot].end = end;
                    slot
                }
                None => {
                    if self.held.len() == self.slots {
                        self.batch.store(&mut ready, self.pool.as_deref());
                        self.fold(rows)?;
                    }
                    self.held.push(Collected {
                        block: piece.block,
                        start: piece.offset,
                        end,
                    });
                    self.held.len() - 1
                }
            };
            let mut offset = piece.offset;
            let mut bytes = piece.bytes;
            while !bytes.is_empty() {
                let within = offset % self.tile;
                let (part, rest) = bytes.split_at(bytes.len().min(self.tile - within));
                ready.push((offset / self.tile, slot * self.tile + within, part));
                offset += part.len();
                bytes = rest;
            }
        }
        self.batch.store(&mut ready, self.pool.as_deref());
        Ok(())
    }

    /// Add the batch into every row and empty it.
    fn fold(&mut self, rows: &mut [u8]) -> EngineResult<()> {
        use rayon::prelude::*;
        if self.held.is_empty() {
            return Ok(());
        }
        // Whole symbols: a part that starts or ends inside one is that symbol
        // with the rest of it zero.
        let unit = F::SYMBOL_BYTES;
        for (slot, held) in self.held.iter_mut().enumerate() {
            let start = held.start / unit * unit;
            let end = held.end.next_multiple_of(unit);
            // Neither gap leaves its symbol, nor so its tile.
            for (from, to) in [(start, held.start), (held.end, end)] {
                if from < to {
                    let at = slot * self.tile + from % self.tile;
                    self.batch.zero(from / self.tile, at..at + to - from);
                }
            }
            (held.start, held.end) = (start, end);
        }
        let mut cuts: Vec<_> = rows
            .chunks_exact_mut(self.block)
            .map(|row| row.chunks_mut(self.tile))
            .collect();
        let mut tiles = Vec::with_capacity(cuts.len() * self.block.div_ceil(self.tile));
        for at in (0..self.block).step_by(self.tile) {
            for (row, cut) in cuts.iter_mut().enumerate() {
                let out = cut.next().expect("a tile of every row");
                tiles.push(RowTile { row, at, out });
            }
        }
        let bytes: usize = self.held.iter().map(|held| held.end - held.start).sum();
        let work = bytes.saturating_mul(cuts.len());
        drop(cuts);
        let shared = &*self;
        let add = |tile: &mut RowTile<'_>| shared.add(tile);
        match self.pool.as_deref().filter(|_| work >= 2 << 20) {
            Some(pool) => pool
                .pool()
                .install(|| tiles.par_iter_mut().try_for_each(add))?,
            None => tiles.iter_mut().try_for_each(add)?,
        }
        self.held.clear();
        Ok(())
    }

    /// Add what the batch holds of one tile's columns into that tile.
    fn add(&self, tile: &mut RowTile<'_>) -> EngineResult<()> {
        self.options.cancel.check()?;
        let recovery = self.first + tile.row as u64;
        let (from, to) = (tile.at, tile.at + tile.out.len());
        let batch = self.batch.row(from / self.tile);
        let mut inputs: [&[u8]; BATCH_SOURCES] = [&[]; BATCH_SOURCES];
        let mut factors = [F::Symbol::default(); BATCH_SOURCES];
        let mut grouped = 0;
        for (slot, held) in self.held.iter().enumerate() {
            let (start, end) = (held.start.max(from), held.end.min(to));
            if start >= end {
                continue;
            }
            let factor = crate::cauchy::element(&self.field, held.block, recovery)?;
            let source = &batch[slot * self.tile + start - from..][..end - start];
            if end - start < to - from {
                self.field
                    .mul_acc(&mut tile.out[start - from..end - from], source, factor);
                continue;
            }
            (inputs[grouped], factors[grouped]) = (source, factor);
            grouped += 1;
            if grouped == BATCH_SOURCES {
                self.field.mul_acc_batch(tile.out, &inputs, &factors);
                grouped = 0;
            }
        }
        match grouped {
            0 => {}
            // The single-source kernel itself: see `encode_cauchy`.
            1 => self.field.mul_acc(tile.out, inputs[0], factors[0]),
            _ => self
                .field
                .mul_acc_batch(tile.out, &inputs[..grouped], &factors[..grouped]),
        }
        Ok(())
    }
}
