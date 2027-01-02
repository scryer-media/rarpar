//! Block-level parallel Huffman decode for RAR5 LZ decompression.
//!
//! Scans block headers sequentially to resolve Huffman table dependencies,
//! dispatches per-block symbol decoding to rayon worker threads, then applies
//! decoded items to the window serially.
//!
//! The parallelism is in the Huffman decode phase only — window writes,
//! distance cache updates, and filter application remain sequential because
//! they depend on running output state.
//!
//! Those two phases are, however, *software pipelined*: workers claim blocks
//! in stream order from a bounded [`BlockRing`] while the controller thread
//! applies the blocks already decoded, so the serial apply hides under decode
//! instead of adding to it and no worker stops at a batch border. The only
//! cross-block dependency in the decode direction is Huffman-table state, and
//! a worker resolves that from the staged input alone — see
//! [`LzDecoder::run_block_controller`] for the full argument.

use rayon::ThreadPool;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use super::batch_plan::{self, Batch};
use super::bitstream::{BitRead, BitReader, LzSpan, SpanCursor};
use super::block_reader::{self, BitCursor, BlockReader, LOOKAHEAD_BYTES};
use super::filter::{FilterType, PendingFilter};
use super::huffman::{self, DcTable, HuffmanTable, NcTable, WideEntry, WideTable};
use super::phase_diagnostics::{self, Phase, SymbolKind, WorkerCounters};
use super::{GROUP_LEAD_BITS, LzDecoder, NUM_LENGTH_SLOTS, SpanTables, span_distance, span_length};
use crate::error::{RarError, RarResult};

struct ScannedBlocks {
    blocks: Vec<BlockInfo>,
    consumed_bytes: usize,
    saw_last_block: bool,
}

/// A single block stays inline; two or more normal blocks use the worker pool.
const MIN_PARALLEL_BLOCKS: usize = 2;

/// Rounds of decoded blocks the pipelined controller can hold at once.
///
/// The ring owns `PIPELINE_DEPTH * batch_plan::capacity(workers)` item buffers
/// and a block cannot be claimed without one, so this bounds decoded-item
/// memory whatever the member's size.
const PIPELINE_DEPTH: usize = 2;

/// Blocks a worker claims at once. A contiguous pair keeps its table scratch
/// warm and its input reads sequential.
const MAX_RUN_BLOCKS: usize = 2;

/// How long a worker waits for ring space before it gives its pool thread back.
///
/// Short of that the worker keeps its table state, and a wake costs no new
/// job. The bound keeps a member whose writer is stalled from holding the
/// shared pool; past it the thread waits in [`PoolIdle`] like any idle one.
const RING_PARK: Duration = Duration::from_millis(2);

/// Runs a worker decodes before it requeues when another ring wants the pool.
const SHARED_POOL_RUNS: usize = 4;

/// Per-block decoded item buffer size.
const DECODED_ITEMS_CAPACITY: usize = 256;

/// Literals the wide loop writes at once.
const LITERAL_ROOM: usize = 4;

/// Items one symbol can add: a literal run too long to fuse, and its own.
const ITEM_ROOM: usize = 2;

/// Maximum worker count to consider when sizing parallel decode batches.
const MAX_PARALLEL_THREADS: usize = 8;

/// Maximum compressed block size (in bits) for parallel decode.
/// Blocks exceeding this fall back to single-threaded inline decode.
const LARGE_BLOCK_BITS: i64 = 0x20000 * 8;

/// Upper bound on a block payload copied into the padded-decode scratch.
/// Matches the non-large block ceiling, so the copy stays bounded.
const MAX_PADDED_BLOCK_BYTES: usize = (LARGE_BLOCK_BITS as usize) / 8;

/// Maximum accepted filter block size.
const MAX_FILTER_BLOCK_SIZE: u32 = 0x400000;

// ─── Types ───────────────────────────────────────────────────────────────────

/// A decoded Huffman item — one logical operation extracted from the bitstream.
///
/// Everything needed from the bitstream is fully resolved; only sequential
/// state (window, dist_cache, last_length) is deferred to the apply phase.
#[derive(Clone, Copy)]
pub enum DecodedItem {
    /// Byte range in this block's packed literal storage.
    LiteralRun { start: u32, len: u32 },
    /// Compact fixtures for apply-only tests; production emits LiteralRun.
    #[cfg(test)]
    Literals { bytes: [u8; 8], count: u8 },
    /// Inline match (sym >= 262): length and distance fully resolved.
    /// Distance is 1-based. Length includes distance-based adjustment.
    /// Distance must be u64: RAR7 (`extra_dist`) match distances exceed 4 GiB.
    ///
    /// `literals` is the length of the literal run in front of the match, the
    /// next bytes of the block's literal storage. Carried here, a run and its
    /// match are one item, and replaying them needs no branch on whether there
    /// was a run at all.
    Match {
        literals: u16,
        length: u32,
        distance: u64,
    },
    /// Repeat previous match (sym 257), using `last_length` and `dist_cache[0]`.
    RepeatPrev,
    /// Cache reference (sym 258–261). Distance resolved from cache during apply.
    /// `literals` as in [`Self::Match`].
    CacheRef {
        cache_idx: u8,
        literals: u16,
        length: u32,
    },
    /// Filter marker (sym 256). `block_start_delta` is relative to output_size
    /// at the point this item is applied (NOT an absolute offset).
    Filter {
        filter_type: u8,
        block_start_delta: u64,
        block_length: u32,
        channels: u8,
    },
}

/// Recycled operation tape with byte-native literal runs. A worker only
/// accepts blocks up to LARGE_BLOCK_BITS, and each symbol consumes at least
/// one bit, bounding both vectors even for hostile Huffman tables. Two batches
/// retain at most the existing bounded worker/block count.
#[derive(Default)]
pub(super) struct DecodedItems {
    /// Storage that stays initialised across blocks, as [`LiteralTape`]'s does
    /// and for the same reason; `len` marks what the current block wrote.
    ops: Vec<DecodedItem>,
    len: usize,
    literals: LiteralTape,
}

/// Literal bytes in storage that stays initialised across blocks.
///
/// `bytes` is as long as the widest block this tape has held and `len` marks
/// what the current block wrote, so the decode loop fills a plain `&mut [u8]`
/// and publishes one count per run instead of going through `Vec::push` per
/// byte.
#[derive(Default)]
struct LiteralTape {
    bytes: Vec<u8>,
    len: usize,
}

impl LiteralTape {
    const MIN_GROWTH: usize = 4096;

    /// Writable storage after the current contents; never empty.
    #[inline(always)]
    fn space(&mut self) -> &mut [u8] {
        if self.len == self.bytes.len() {
            self.grow();
        }
        &mut self.bytes[self.len..]
    }

    #[cold]
    #[inline(never)]
    fn grow(&mut self) {
        let grown = self.bytes.len().saturating_mul(2).max(Self::MIN_GROWTH);
        self.bytes.resize(grown, 0);
    }

    /// Append the first `count` bytes written to [`Self::space`].
    #[inline(always)]
    fn commit(&mut self, count: usize) {
        debug_assert!(count <= self.bytes.len() - self.len);
        self.len += count;
    }

    #[inline(always)]
    fn push(&mut self, byte: u8) {
        self.space()[0] = byte;
        self.commit(1);
    }

    fn len(&self) -> usize {
        self.len
    }

    fn clear(&mut self) {
        self.len = 0;
    }
}

impl std::ops::Deref for LiteralTape {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl DecodedItems {
    fn new() -> Self {
        Self::default()
    }
    fn with_capacity(capacity: usize) -> Self {
        Self {
            ops: vec![DecodedItem::RepeatPrev; capacity],
            len: 0,
            literals: LiteralTape::default(),
        }
    }
    fn capacity(&self) -> usize {
        self.ops.len()
    }
    /// Make room for `additional` more items.
    fn reserve(&mut self, additional: usize) {
        if self.ops.len() - self.len < additional {
            self.ops
                .resize(self.len + additional, DecodedItem::RepeatPrev);
        }
    }
    fn clear(&mut self) {
        self.len = 0;
        self.literals.clear();
    }

    #[inline(always)]
    fn push(&mut self, item: DecodedItem) {
        if self.len == self.ops.len() {
            self.grow();
        }
        self.ops[self.len] = item;
        self.len += 1;
    }

    /// Lengthen the item storage. Its allocation doubles as a pushed-to
    /// vector's does, but only a quarter more of it is touched at a time.
    #[cold]
    #[inline(never)]
    fn grow(&mut self) {
        let grown = self.ops.len() + (self.ops.len() / 4).max(DECODED_ITEMS_CAPACITY);
        self.ops.resize(grown, DecodedItem::RepeatPrev);
    }

    /// Writable storage after the current contents, for at least
    /// [`LITERAL_ROOM`] literals and [`ITEM_ROOM`] items.
    fn space(&mut self) -> (&mut [u8], &mut [DecodedItem]) {
        if self.literals.bytes.len() - self.literals.len < LITERAL_ROOM {
            self.literals.grow();
        }
        if self.ops.len() - self.len < ITEM_ROOM {
            self.grow();
        }
        (
            &mut self.literals.bytes[self.literals.len..],
            &mut self.ops[self.len..],
        )
    }

    /// Append what was written to [`Self::space`], given how much of each half
    /// is still unused.
    fn commit(&mut self, literals_left: usize, items_left: usize) {
        debug_assert!(literals_left <= self.literals.bytes.len() - self.literals.len);
        debug_assert!(items_left <= self.ops.len() - self.len);
        self.literals.len = self.literals.bytes.len() - literals_left;
        self.len = self.ops.len() - items_left;
    }

    fn finish_literals(&mut self, start: &mut usize) {
        let len = self.literals.len() - *start;
        if len != 0 {
            self.push(DecodedItem::LiteralRun {
                start: *start as u32,
                len: len as u32,
            });
            *start = self.literals.len();
        }
    }

    /// Close the literal run in front of a match or cache reference and return
    /// the length to store in that item; a run too long for its field is pushed
    /// as an item of its own.
    #[inline(always)]
    fn fuse_literals(&mut self, start: &mut usize) -> u16 {
        let end = self.literals.len();
        if let Ok(count) = u16::try_from(end - *start) {
            *start = end;
            return count;
        }
        self.finish_literals(start);
        0
    }
}

impl std::ops::Deref for DecodedItems {
    type Target = [DecodedItem];
    fn deref(&self) -> &Self::Target {
        &self.ops[..self.len]
    }
}
impl<'a> IntoIterator for &'a DecodedItems {
    type Item = &'a DecodedItem;
    type IntoIter = std::slice::Iter<'a, DecodedItem>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}
#[cfg(test)]
impl From<Vec<DecodedItem>> for DecodedItems {
    fn from(ops: Vec<DecodedItem>) -> Self {
        Self {
            len: ops.len(),
            ops,
            literals: LiteralTape::default(),
        }
    }
}

/// Metadata for one LZ block, parsed during the sequential header scan.
#[derive(Clone)]
struct BlockInfo {
    /// Bit offset at the start of the complete block payload.
    payload_bit_offset: usize,
    /// Number of bits in the complete payload, including optional tables.
    payload_bits: usize,
    /// A table-present block starts a new dependency span.
    table_present: bool,
    /// Whether this block exceeds the large-block threshold.
    is_large: bool,
}

/// A set of Huffman tables shared by one or more blocks.
///
/// Tables are reference-counted: a batch shares one build with every worker
/// that inherits it, and installing a worker's final state back on the decoder
/// moves the handles instead of rebuilding four tables.
#[derive(Clone)]
struct TableSet {
    nc: Arc<NcTable>,
    dc: Arc<DcTable>,
    ldc: Arc<HuffmanTable>,
    rc: Arc<HuffmanTable>,
}

impl TableSet {
    /// Build the set a block's code lengths describe, in the storage of `old`
    /// where nothing else holds any of it.
    ///
    /// Building fails only for an alphabet larger than any RAR5 has.
    fn build(
        old: Option<Self>,
        code_lengths: &[u8],
        extra_dist: bool,
        payload_bits: usize,
    ) -> RarResult<Self> {
        if let Some(mut set) = old
            && let (Some(nc), Some(dc), Some(ldc), Some(rc)) = (
                Arc::get_mut(&mut set.nc),
                Arc::get_mut(&mut set.dc),
                Arc::get_mut(&mut set.ldc),
                Arc::get_mut(&mut set.rc),
            )
        {
            let lengths = huffman::split_code_lengths(code_lengths, extra_dist);
            nc.rebuild(lengths[0])?;
            dc.rebuild(lengths[1])?;
            ldc.rebuild(lengths[2])?;
            rc.rebuild(lengths[3])?;
            // The size `SpanTables::for_block` builds the wide lookups at.
            if payload_bits >= huffman::WIDE_MIN_BLOCK_BITS {
                nc.refill_wide();
                dc.refill_wide();
            }
            return Ok(set);
        }
        let (nc, dc, ldc, rc) = huffman::build_tables(code_lengths, extra_dist)?;
        Ok(Self {
            nc: Arc::new(nc.into()),
            dc: Arc::new(dc.into()),
            ldc: Arc::new(ldc),
            rc: Arc::new(rc),
        })
    }
}

struct WorkerState {
    tables: Option<TableSet>,
    code_lengths: Vec<u8>,
    diagnostics: WorkerCounters,
}

type BlockAssignment = Batch;

struct DecodeFailure {
    block_index: usize,
    error: RarError,
}

struct AssignmentResult {
    final_state: WorkerState,
    failure: Option<DecodeFailure>,
}

/// Per-batch controller bookkeeping, owned by the decoder and recycled.
#[derive(Default)]
pub(super) struct BatchScratch {
    assignments: Vec<BlockAssignment>,
    results: Vec<Option<AssignmentResult>>,
}

impl BatchScratch {
    /// Move the table state of one completed assignment out of the scratch.
    fn take_final_state(&mut self, index: Option<usize>) -> Option<WorkerState> {
        let result = self.results.get_mut(index?)?.take()?;
        Some(result.final_state)
    }
}

struct ParallelDecodeOutcome {
    /// Assignment whose state may be installed, or `None` when the batch
    /// failed at its first block and no state is safe to keep.
    final_state_index: Option<usize>,
    first_failure: Option<DecodeFailure>,
}

#[derive(Clone, Copy)]
struct WorkerOptions {
    extra_dist: bool,
    diagnostics_enabled: bool,
}

/// Whether block-parallel decode is available for this process.
///
/// Deliberately *not* memoized in a `OnceLock`: the public differential suite
/// flips `UNRAR_RS_DISABLE_PARALLEL` between extractions inside one process
/// to prove the two engines agree, and a cached value would silently run both
/// halves in the same mode. The lookup is instead hoisted to once per member —
/// every per-round caller is already inside a `parallel_enabled()` branch.
pub(super) fn parallel_enabled() -> bool {
    // `!cfg!(target_family = "wasm")` const-folds to `true` on native (the
    // native branch below is preserved verbatim) and to `false` on wasm, so
    // every LZ decode takes the single-thread path there and the rayon
    // `rar_decode_pool` is never built (wasip1 has no thread spawn).
    !crate::decompress::policy::serial()
        && !cfg!(target_family = "wasm")
        && parallel_enabled_from_disable_env(
            std::env::var_os("UNRAR_RS_DISABLE_PARALLEL").as_deref(),
        )
}

fn parallel_enabled_from_disable_env(disable_env: Option<&std::ffi::OsStr>) -> bool {
    disable_env.is_none()
}

pub(super) fn is_truncated_input_error(error: &RarError) -> bool {
    match error {
        RarError::InvalidHuffmanTable => true,
        RarError::CorruptArchive { detail } => {
            detail.contains("unexpected end of data")
                || detail.contains("truncated")
                || detail.contains("no bits remaining")
                || detail.contains("need ")
                || detail.contains("cannot skip")
        }
        _ => false,
    }
}

fn scan_next_block(
    reader: &mut BitReader<'_>,
    has_inherited_tables: bool,
) -> RarResult<Option<(BlockInfo, bool)>> {
    if !reader.has_bits() {
        return Ok(None);
    }

    reader.align_byte();

    if reader.bits_remaining() < 16 {
        return Ok(None);
    }

    let flags = reader.read_bits(8)? as u8;
    let checksum = reader.read_bits(8)? as u8;

    let extra_bits = (flags & 0x07) as i64 + 1;
    let num_size_bytes = ((flags >> 3) & 0x03) + 1;
    if num_size_bytes > 3 {
        return Err(RarError::CorruptArchive {
            detail: "RAR5 block header: invalid size byte count".into(),
        });
    }

    let is_last = (flags & 0x40) != 0;
    let table_present = (flags & 0x80) != 0;

    let mut block_bytes: i64 = 0;
    let mut xor_sum = 0x5Au8 ^ flags;
    for i in 0..num_size_bytes {
        let b = reader.read_bits(8)? as u8;
        xor_sum ^= b;
        block_bytes |= (b as i64) << (i * 8);
    }

    if xor_sum != checksum {
        return Err(RarError::BlockHeaderChecksumMismatch {
            expected: checksum,
            actual: xor_sum,
        });
    }

    let block_bits_remaining = if block_bytes == 0 {
        0
    } else {
        extra_bits + (block_bytes - 1) * 8
    };

    if !table_present && !has_inherited_tables {
        return Err(RarError::CorruptArchive {
            detail: "RAR5 first block is missing Huffman tables".into(),
        });
    }

    let payload_bit_offset = reader.position();
    let payload_bits =
        usize::try_from(block_bits_remaining).map_err(|_| RarError::CorruptArchive {
            detail: "RAR5 block payload is too large".into(),
        })?;
    if payload_bits > u32::MAX as usize {
        return Err(RarError::CorruptArchive {
            detail: "RAR5 block payload is too large".into(),
        });
    }
    let is_large = block_bits_remaining > LARGE_BLOCK_BITS;

    if payload_bits > 0 {
        reader.skip_bits(payload_bits as u32)?;
    }

    Ok(Some((
        BlockInfo {
            payload_bit_offset,
            payload_bits,
            table_present,
            is_large,
        },
        is_last,
    )))
}

fn scan_block_headers(
    input: &[u8],
    header_limit: usize,
    has_inherited_tables: bool,
    allow_incomplete_tail: bool,
) -> RarResult<ScannedBlocks> {
    let mut reader = BitReader::new(input);
    let estimated_blocks = (input.len() / 0x4000).clamp(8, 512);
    let mut blocks: Vec<BlockInfo> = Vec::with_capacity(estimated_blocks);
    let mut consumed_bytes = 0usize;
    let mut saw_last_block = false;
    let mut have_tables = has_inherited_tables;

    loop {
        // Stop accepting blocks whose header would start at or beyond the
        // caller's limit (volume boundary or unreliable staging tail).
        if reader.position().div_ceil(8) >= header_limit {
            break;
        }

        match scan_next_block(&mut reader, have_tables) {
            Ok(Some((block, is_last))) => {
                have_tables |= block.table_present;
                blocks.push(block);
                consumed_bytes = reader.position().div_ceil(8);
                if is_last {
                    saw_last_block = true;
                    break;
                }
            }
            Ok(None) => {
                break;
            }
            Err(error) if allow_incomplete_tail && is_truncated_input_error(&error) => {
                break;
            }
            Err(error) => return Err(error),
        }
    }

    Ok(ScannedBlocks {
        blocks,
        consumed_bytes,
        saw_last_block,
    })
}

fn scan_complete_blocks(
    input: &[u8],
    header_limit: usize,
    has_inherited_tables: bool,
) -> RarResult<ScannedBlocks> {
    scan_block_headers(input, header_limit, has_inherited_tables, true)
}

// ─── Phase 1: Sequential generic-header scan ─────────────────────────────────

/// Scan complete generic block headers without parsing Huffman tables.
fn scan_blocks(input: &[u8], has_inherited_tables: bool) -> RarResult<ScannedBlocks> {
    scan_block_headers(input, input.len(), has_inherited_tables, false)
}

// ─── Phase 2: Per-block Huffman decode (pure, parallelizable) ────────────────

trait DecodeBits {
    fn position(&self) -> usize;
    fn has_bits(&self) -> bool;
    fn read_bits(&mut self, count: u8) -> RarResult<u32>;
    fn read_bits64(&mut self, count: u8) -> RarResult<u64>;
    fn decode_symbol<const DIAGNOSTICS: bool>(
        &mut self,
        table: &HuffmanTable,
    ) -> RarResult<(u16, bool)>;
    fn validate_end(&self, end_bit: usize) -> RarResult<()>;
}

impl DecodeBits for BitReader<'_> {
    #[inline(always)]
    fn position(&self) -> usize {
        BitReader::position(self)
    }

    #[inline(always)]
    fn has_bits(&self) -> bool {
        BitReader::has_bits(self)
    }

    #[inline(always)]
    fn read_bits(&mut self, count: u8) -> RarResult<u32> {
        BitReader::read_bits(self, count)
    }

    #[inline(always)]
    fn read_bits64(&mut self, count: u8) -> RarResult<u64> {
        BitRead::read_bits64(self, count)
    }

    #[inline(always)]
    fn decode_symbol<const DIAGNOSTICS: bool>(
        &mut self,
        table: &HuffmanTable,
    ) -> RarResult<(u16, bool)> {
        let quick = if DIAGNOSTICS {
            table.is_quick_code(self.getbits()?)
        } else {
            false
        };
        Ok((table.decode_bitreader(self)?, quick))
    }

    fn validate_end(&self, end_bit: usize) -> RarResult<()> {
        if self.position() > end_bit {
            return Err(RarError::CorruptArchive {
                detail: "RAR5 block decode exceeded its logical boundary".into(),
            });
        }
        Ok(())
    }
}

/// Bounded-reader view of the checked bit interface.
///
/// `decode_block` is generic over [`BitRead`], so giving [`BlockReader`] the
/// same interface lets the inline kernel run the ordinary serial decode over
/// the branch-free reader. Every accessor reads the same MSB-first bits from
/// the same slice as [`BitReader`] would — `peek_16_left_aligned` even applies
/// the identical `0xfffe` mask — so the two paths decode to the same symbols.
/// Past-the-end reads are prevented by the constructor's lookahead contract,
/// which is why this is only ever installed for a fully staged block.
impl BitRead for BlockReader<'_> {
    #[inline(always)]
    fn bits_remaining(&mut self) -> usize {
        self.end().saturating_sub(BlockReader::position(self))
    }

    #[inline(always)]
    fn has_bits(&mut self) -> bool {
        BlockReader::position(self) < self.end()
    }

    /// The whole rest of the block: the constructor's [`LOOKAHEAD_BYTES`] past
    /// its end are the slack a span has to carry.
    fn lease_lz_span<T>(
        &mut self,
        f: impl FnOnce(&LzSpan<'_>) -> (usize, T),
    ) -> RarResult<Option<T>> {
        const {
            assert!(LOOKAHEAD_BYTES >= super::bitstream::LZ_SPAN_SLACK_BYTES);
        }
        #[cfg(test)]
        if super::bitstream::span_leases_disabled() {
            return Ok(None);
        }
        let start_bit = BlockReader::position(self);
        if start_bit >= self.end() {
            return Ok(None);
        }
        let (end_bit, value) = f(&LzSpan {
            data: self.data(),
            start_bit,
            border_bit: self.end(),
        });
        self.advance(end_bit - start_bit);
        Ok(Some(value))
    }

    #[inline(always)]
    fn has_exact_bits(&mut self, bits: usize) -> RarResult<bool> {
        Ok(BlockReader::position(self).saturating_add(bits) <= self.end())
    }

    #[inline(always)]
    fn position(&self) -> usize {
        BlockReader::position(self)
    }

    #[inline(always)]
    fn read_bits(&mut self, count: u8) -> RarResult<u32> {
        Ok(BlockReader::read_bits(self, count) as u32)
    }

    #[inline(always)]
    fn read_bits64(&mut self, count: u8) -> RarResult<u64> {
        Ok(BlockReader::read_bits(self, count))
    }

    #[inline(always)]
    fn peek_16_raw(&mut self) -> RarResult<u32> {
        Ok(u32::from(self.peek_u16()))
    }

    #[inline(always)]
    fn peek_16_left_aligned(&mut self) -> RarResult<u32> {
        Ok(u32::from(self.peek_u16()) & 0xfffe)
    }

    #[inline(always)]
    fn consume_bits(&mut self, count: u8) -> RarResult<()> {
        self.advance(count as usize);
        Ok(())
    }

    #[inline(always)]
    fn skip_bits(&mut self, count: u32) -> RarResult<()> {
        self.advance(count as usize);
        Ok(())
    }

    #[inline(always)]
    fn align_byte(&mut self) -> RarResult<()> {
        let padding = (8 - (BlockReader::position(self) & 7)) & 7;
        self.advance(padding);
        Ok(())
    }
}

impl DecodeBits for BlockReader<'_> {
    #[inline(always)]
    fn position(&self) -> usize {
        BlockReader::position(self)
    }

    #[inline(always)]
    fn has_bits(&self) -> bool {
        self.position() < self.end()
    }

    #[inline(always)]
    fn read_bits(&mut self, count: u8) -> RarResult<u32> {
        Ok(BlockReader::read_bits(self, count) as u32)
    }

    #[inline(always)]
    fn read_bits64(&mut self, count: u8) -> RarResult<u64> {
        Ok(BlockReader::read_bits(self, count))
    }

    #[inline(always)]
    fn decode_symbol<const DIAGNOSTICS: bool>(
        &mut self,
        table: &HuffmanTable,
    ) -> RarResult<(u16, bool)> {
        Ok(table.decode_block_reader(self))
    }

    fn validate_end(&self, _end_bit: usize) -> RarResult<()> {
        BlockReader::validate_end(self).map_err(|error| RarError::CorruptArchive {
            detail: format!("RAR5 block reader: {error}"),
        })
    }
}

/// Decode Huffman symbols from one block into a DecodedItem buffer.
#[cfg(test)]
fn decode_block_symbols(
    input: &[u8],
    block: &BlockInfo,
    tables: &TableSet,
    extra_dist: bool,
    items: &mut DecodedItems,
) -> RarResult<()> {
    let mut counters = WorkerCounters::new();
    let mut padded = Vec::new();
    decode_block_symbols_counted(
        input,
        block,
        tables,
        extra_dist,
        false,
        items,
        &mut counters,
        &mut padded,
    )
}

/// Copy a tail block into `padded` with a zeroed lookahead guard.
///
/// The fast reader needs [`LOOKAHEAD_BYTES`] readable bytes past the logical
/// block end. In-memory members hand the controller an unpadded slice, so the
/// final blocks would otherwise fall to the checked reader for the rest of the
/// member. The copy is bounded by the non-large block ceiling.
fn stage_padded_block<'a>(
    padded: &'a mut Vec<u8>,
    slice: &[u8],
    block_end_bits: usize,
) -> Option<&'a [u8]> {
    let payload_bytes = block_end_bits.div_ceil(8);
    if payload_bytes > MAX_PADDED_BLOCK_BYTES || payload_bytes > slice.len() {
        return None;
    }
    padded.clear();
    padded.extend_from_slice(&slice[..payload_bytes]);
    padded.resize(payload_bytes + LOOKAHEAD_BYTES, 0);
    Some(padded.as_slice())
}

#[allow(clippy::too_many_arguments)]
fn decode_block_symbols_counted(
    input: &[u8],
    block: &BlockInfo,
    tables: &TableSet,
    extra_dist: bool,
    diagnostics: bool,
    items: &mut DecodedItems,
    counters: &mut WorkerCounters,
    padded: &mut Vec<u8>,
) -> RarResult<()> {
    let byte_offset = block.payload_bit_offset / 8;
    let bit_remainder = block.payload_bit_offset % 8;
    let slice = input
        .get(byte_offset..)
        .ok_or_else(|| RarError::CorruptArchive {
            detail: "RAR5 block data starts beyond the staged input".into(),
        })?;
    let block_end_bits = bit_remainder + block.payload_bits;

    let mut fast_reader = BlockReader::new(slice, bit_remainder, block_end_bits).ok();
    if fast_reader.is_none() && !block.is_large {
        // Only the lookahead guard is missing: stage a padded copy rather than
        // dropping the rest of the member onto the checked reader.
        if let Some(guarded) = stage_padded_block(padded, slice, block_end_bits) {
            #[cfg(test)]
            note_padded_reader_selection();
            fast_reader = BlockReader::new(guarded, bit_remainder, block_end_bits).ok();
        }
    }

    if let Some(mut reader) = fast_reader {
        #[cfg(test)]
        note_fast_reader_selection();
        if diagnostics {
            decode_block_symbols_fast::<true>(
                &mut reader,
                block_end_bits,
                tables,
                extra_dist,
                items,
                counters,
            )
        } else {
            decode_block_symbols_fast::<false>(
                &mut reader,
                block_end_bits,
                tables,
                extra_dist,
                items,
                counters,
            )
        }
    } else {
        let mut reader = BitReader::new(slice);
        if bit_remainder > 0 {
            reader.skip_bits(bit_remainder as u32)?;
        }
        if diagnostics {
            decode_block_symbols_inner::<_, true>(
                &mut reader,
                block_end_bits,
                tables,
                extra_dist,
                items,
                counters,
            )
        } else {
            decode_block_symbols_inner::<_, false>(
                &mut reader,
                block_end_bits,
                tables,
                extra_dist,
                items,
                counters,
            )
        }
    }
}

fn decode_block_symbols_inner<R: DecodeBits, const DIAGNOSTICS: bool>(
    reader: &mut R,
    block_end_bits: usize,
    tables: &TableSet,
    extra_dist: bool,
    items: &mut DecodedItems,
    counters: &mut WorkerCounters,
) -> RarResult<()> {
    let mut literal_start = items.literals.len();

    while reader.position() < block_end_bits && reader.has_bits() {
        let (sym, quick) = reader.decode_symbol::<DIAGNOSTICS>(&tables.nc)?;
        let sym = u32::from(sym);
        if DIAGNOSTICS {
            if quick {
                counters.record_quick_huffman_hit();
            } else {
                counters.record_slow_huffman_hit();
            }
        }

        if sym < 256 {
            if DIAGNOSTICS {
                counters.record_symbol(SymbolKind::Literal);
            }
            items.literals.push(sym as u8);
            continue;
        }

        if sym >= 262 {
            let literals = items.fuse_literals(&mut literal_start);
            if DIAGNOSTICS {
                counters.record_symbol(SymbolKind::Match);
            }
            let length_idx = (sym - 262) as usize;
            let length = slot_to_length(reader, length_idx)?;
            let distance = decode_distance::<_, DIAGNOSTICS>(
                reader,
                &tables.dc,
                &tables.ldc,
                extra_dist,
                counters,
            )?;
            let length = adjust_length_for_distance(length, distance);
            items.push(DecodedItem::Match {
                literals,
                length: length as u32,
                distance: distance as u64,
            });
            continue;
        }

        if sym == 256 {
            items.finish_literals(&mut literal_start);
            if DIAGNOSTICS {
                counters.record_symbol(SymbolKind::Filter);
            }
            let (filter_type, block_start_delta, block_length, channels) =
                read_filter_descriptor(reader)?;
            items.push(DecodedItem::Filter {
                filter_type,
                block_start_delta,
                block_length,
                channels,
            });
            continue;
        }

        if DIAGNOSTICS {
            counters.record_symbol(SymbolKind::Repeat);
        }
        if sym == 257 {
            items.finish_literals(&mut literal_start);
            items.push(DecodedItem::RepeatPrev);
            continue;
        }

        let literals = items.fuse_literals(&mut literal_start);
        let cache_idx = (sym - 258) as u8;
        let (slot, quick) = reader.decode_symbol::<DIAGNOSTICS>(&tables.rc)?;
        if DIAGNOSTICS {
            if quick {
                counters.record_quick_huffman_hit();
            } else {
                counters.record_slow_huffman_hit();
            }
        }
        let length = slot_to_length(reader, slot as usize)?;
        items.push(DecodedItem::CacheRef {
            cache_idx,
            literals,
            length: length as u32,
        });
    }

    items.finish_literals(&mut literal_start);

    reader.validate_end(block_end_bits)
}

/// [`BlockReader`] specialization of [`decode_block_symbols_inner`].
///
/// Same symbols, same items, same exit conditions — what differs is where the
/// bit cursor lives. The generic loop reaches its reader through a `&mut` the
/// caller owns, so `acc`/`acc_bits`/`position` are memory: every symbol stores
/// the shifted accumulator back and reloads it (and on x86-64 reloads
/// `acc_bits` narrowly out of the middle of that same 8-byte slot, adding a
/// store-forwarding stall). Measured on the RAR5 worker loop, that round-trip
/// was 42.6% of loop samples against the reference decoder's 4.9%.
///
/// Here the cursor is a local [`BitCursor`] the loop owns outright, so it stays
/// in registers, and the reader is touched exactly twice: once to export it and
/// once — on every exit path — to import it back before [`DecodeBits`]'s
/// `validate_end` judges the final position. Two further shapes fall out of
/// owning the loop:
///
/// * the guard is a single `pos < end` compare, because for a [`BlockReader`]
///   built over this block `has_bits()` *is* that compare;
/// * literals append to a byte-native tape; only run boundaries emit operations,
///   avoiding packed-item expansion and a replay dispatch per eight bytes.
///
/// On x86 the loop body is compiled twice from the same source: once at the
/// crate's shipped baseline and once as the [`x86_v3`] clone, selected here on
/// a cached CPU probe. The body is bit-field extraction over a register-resident
/// cursor, which is what `shrx`/`bzhi`/`lzcnt` exist for, and the baseline
/// build cannot emit them.
fn decode_block_symbols_fast<'a, const DIAGNOSTICS: bool>(
    reader: &mut BlockReader<'a>,
    block_end_bits: usize,
    tables: &TableSet,
    extra_dist: bool,
    items: &mut DecodedItems,
    counters: &mut WorkerCounters,
) -> RarResult<()> {
    // The diagnostics count hits in the quick tables, so they keep the loop
    // that uses them.
    if !DIAGNOSTICS {
        let block_bits = block_end_bits.saturating_sub(reader.position());
        let span_tables =
            SpanTables::for_block(&tables.nc, &tables.dc, &tables.ldc, &tables.rc, block_bits);
        if let Some(tables) = &span_tables {
            #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
            if x86_v3::available() {
                // SAFETY: `available` proved every feature the clone is
                // compiled with.
                return unsafe { x86_v3::decode_block_symbols_wide(reader, tables, items) };
            }
            return decode_block_symbols_wide_body(reader, tables, items);
        }
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    if x86_v3::available() {
        // SAFETY: `available` proved every feature the clone is compiled with.
        return unsafe {
            x86_v3::decode_block_symbols_fast::<DIAGNOSTICS>(
                reader,
                block_end_bits,
                tables,
                extra_dist,
                items,
                counters,
            )
        };
    }
    decode_block_symbols_fast_body::<DIAGNOSTICS>(
        reader,
        block_end_bits,
        tables,
        extra_dist,
        items,
        counters,
    )
}

/// x86-64-v3 clone of the fast symbol loop.
///
/// Nothing here is a new algorithm: the clone is [`decode_block_symbols_fast_body`]
/// compiled under the v3 feature set, so the differential question against the
/// baseline is answered by the source being the same. What changes is
/// instruction selection inside the bit reader — `shrx`/`bzhi` for the
/// variable-width extracts — which the shipped baseline cannot use because it
/// must run on any x86-64. (`lzcnt` is in the set for completeness; the
/// Huffman fast path is table-driven and the built loop emits none.)
///
/// Measured interleaved against the baseline on an Alder Lake-P host, medians
/// of six rounds: 3.85% faster on the solid LZ extraction whose profile is
/// 80% this loop, 2.7% on the streaming shape, and no bench slower. The PPMd
/// decode loop was cloned the same way and *regressed* 3.2% on one workload,
/// so it deliberately is not.
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
mod x86_v3 {
    use super::{BlockReader, DecodedItems, RarResult, SpanTables, TableSet, WorkerCounters};
    use std::sync::OnceLock;

    /// Set to `0` to pin the baseline loop on a capable CPU, so the two can be
    /// A/B'd on one binary without a rebuild. There is no `1`: the clone has
    /// no policy above the capability probe, and forcing it onto a CPU that
    /// lacks the features would execute an undefined opcode.
    const FORCE_ENV: &str = "RARPAR_LZ_DECODE_V3";

    pub(super) fn available() -> bool {
        static AVAILABLE: OnceLock<bool> = OnceLock::new();
        *AVAILABLE.get_or_init(|| {
            if std::env::var_os(FORCE_ENV).is_some_and(|value| value == "0") {
                return false;
            }
            is_x86_feature_detected!("avx2")
                && is_x86_feature_detected!("bmi1")
                && is_x86_feature_detected!("bmi2")
                && is_x86_feature_detected!("lzcnt")
                && is_x86_feature_detected!("popcnt")
        })
    }

    /// # Safety
    ///
    /// The CPU must support every feature named in the attribute; [`available`]
    /// is the only caller and proves exactly that set.
    #[target_feature(enable = "avx2,bmi1,bmi2,lzcnt,popcnt")]
    pub(super) unsafe fn decode_block_symbols_fast<'a, const DIAGNOSTICS: bool>(
        reader: &mut BlockReader<'a>,
        block_end_bits: usize,
        tables: &TableSet,
        extra_dist: bool,
        items: &mut DecodedItems,
        counters: &mut WorkerCounters,
    ) -> RarResult<()> {
        super::decode_block_symbols_fast_body::<DIAGNOSTICS>(
            reader,
            block_end_bits,
            tables,
            extra_dist,
            items,
            counters,
        )
    }

    /// # Safety
    ///
    /// As [`decode_block_symbols_fast`].
    #[target_feature(enable = "avx2,bmi1,bmi2,lzcnt,popcnt")]
    pub(super) unsafe fn decode_block_symbols_wide(
        reader: &mut BlockReader<'_>,
        tables: &SpanTables<'_>,
        items: &mut DecodedItems,
    ) -> RarResult<()> {
        super::decode_block_symbols_wide_body(reader, tables, items)
    }
}

/// [`decode_block_symbols_fast_body`] for a block large enough to have the wide
/// lookups built: the same symbols, items, final position and end check.
///
/// Every symbol starts before the block end, so [`SpanCursor`]'s bound keeps
/// each load inside the reader's [`LOOKAHEAD_BYTES`]. `inline(always)` for the
/// reason given on [`decode_block_symbols_fast_body`].
#[inline(always)]
fn decode_block_symbols_wide_body(
    reader: &mut BlockReader<'_>,
    tables: &SpanTables<'_>,
    items: &mut DecodedItems,
) -> RarResult<()> {
    let start = reader.position();
    let end = reader.end();
    let mut bits = SpanCursor::new(reader.data(), start);
    let mut literal_start = items.literals.len();

    loop {
        let committed = items.literals.len();
        let (text, ops) = items.space();
        let (done, text_left, ops_left) = decode_wide_items(
            tables.nc,
            tables.nc_wide,
            tables.dc,
            tables.dc_wide,
            tables.ldc,
            tables.rc,
            &mut bits,
            end,
            committed + text.len(),
            &mut literal_start,
            text,
            ops,
        );
        items.commit(text_left, ops_left);
        if done {
            break;
        }
    }

    items.finish_literals(&mut literal_start);

    reader.advance(bits.position() - start);
    DecodeBits::validate_end(reader, end)
}

/// Decode symbols into `text` and `ops` up to the one that starts at or past
/// `end`, or until either slice is too full for the next symbol.
///
/// Returns whether the end was reached and how much of each slice is unused.
/// `text` is the end of a literal storage of `tape_len` bytes, in which the
/// literals no item has taken yet start at `*literal_start`.
///
/// Literals come out of [`decode_literal_groups`]; near the end of the block or
/// of `text`, and for a literal code past the lookup's width, they are taken one
/// at a time. Room is tested before a symbol is consumed, which leaves it to be
/// decoded again once there is some.
///
/// The arguments are separate references for the reason given on
/// [`decode_literal_run`]. What is left of the two slices is the only output
/// state, so it stays in registers with the bit cursor.
#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn decode_wide_items(
    nc: &HuffmanTable,
    nc_wide: &WideTable<4096>,
    dc: &HuffmanTable,
    dc_wide: &WideTable<1024>,
    ldc: &HuffmanTable,
    rc: &HuffmanTable,
    cursor: &mut SpanCursor<'_>,
    end: usize,
    tape_len: usize,
    literal_start: &mut usize,
    mut text: &mut [u8],
    mut ops: &mut [DecodedItem],
) -> (bool, usize, usize) {
    let tables = &SpanTables {
        nc,
        nc_wide,
        dc,
        dc_wide,
        ldc,
        rc,
    };
    let group_end = end.saturating_sub(GROUP_LEAD_BITS);
    let mut bits = *cursor;
    // What was left of `text` where the open literal run starts.
    let mut run_left = tape_len - *literal_start;

    let done = loop {
        bits.refill();
        let mut entry = nc_wide.entry(bits.window());

        if entry.is_literal() {
            let written;
            (written, entry) = decode_literal_groups(nc_wide, &mut bits, entry, group_end, text);
            text = &mut std::mem::take(&mut text)[written..];
        }
        if bits.position() >= end {
            break true;
        }

        // One symbol from at least 44 bits: 15 for its code and at most 24 for
        // a cached match's length, or 9 for a length and 18 before a distance
        // refills.
        let (symbol, code_bits) = nc_wide.resolve(entry, bits.window(), nc);
        let symbol = usize::from(symbol);
        if symbol >= 262 {
            if ops.len() < ITEM_ROOM {
                break false;
            }
            bits.consume(code_bits);
            let length = span_length(&mut bits, symbol - 262);
            let (distance, length_step) = span_distance(&mut bits, tables);
            push_fused(&mut ops, tape_len, run_left, text.len(), |literals| {
                DecodedItem::Match {
                    literals,
                    length: (length + length_step) as u32,
                    distance: distance as u64,
                }
            });
        } else if symbol < 256 {
            // Close to the end or to a full `text`, or a code past the lookup's
            // width.
            let Some((slot, rest)) = std::mem::take(&mut text).split_first_mut() else {
                break false;
            };
            bits.consume(code_bits);
            *slot = symbol as u8;
            text = rest;
            continue;
        } else {
            if ops.len() < ITEM_ROOM {
                break false;
            }
            bits.consume(code_bits);
            if symbol >= 258 {
                let (slot, code_bits) = rc.lookup(bits.bit_field());
                bits.consume(code_bits);
                let length = span_length(&mut bits, usize::from(slot));
                push_fused(&mut ops, tape_len, run_left, text.len(), |literals| {
                    DecodedItem::CacheRef {
                        cache_idx: (symbol - 258) as u8,
                        literals,
                        length: length as u32,
                    }
                });
            } else {
                push_run(&mut ops, tape_len, run_left, text.len());
                let item = if symbol == 257 {
                    DecodedItem::RepeatPrev
                } else {
                    // A copy, because this one is a call: lending it `bits`
                    // would keep the cursor in memory for the whole loop.
                    let mut lent = bits;
                    let item = span_filter_descriptor(&mut lent);
                    bits = lent;
                    item
                };
                push_item(&mut ops, item);
            }
        }
        // Whatever the item was, it took or closed the open run.
        run_left = text.len();
    };

    *cursor = bits;
    *literal_start = tape_len - run_left;
    (done, text.len(), ops.len())
}

/// Write the literals at the cursor into `out`, up to four per refill.
///
/// `entry` is the lookup slot at the cursor, which was just refilled. Returns
/// how many bytes were written and the slot of the code the cursor stopped at,
/// with at least 44 valid bits. It stops at the first code that is not a
/// literal of the lookup's width, at `group_end`, or with fewer than four bytes
/// of `out` left. `group_end` is far enough ahead of the block end that a fourth
/// code still starts inside the block; the caller has to test the end itself.
///
/// This is a loop of its own inside the symbol loop so that a run of literals
/// keeps only its own state in registers, not that of the matches. The
/// arguments are separate references for the reason given on
/// [`decode_literal_run`].
#[inline(always)]
fn decode_literal_groups(
    nc: &WideTable<4096>,
    bits: &mut SpanCursor<'_>,
    mut entry: WideEntry,
    group_end: usize,
    out: &mut [u8],
) -> (usize, WideEntry) {
    let mut written = 0usize;
    for group in out.as_chunks_mut::<LITERAL_ROOM>().0 {
        if !entry.is_literal() || bits.position() >= group_end {
            break;
        }
        // The bytes past the last literal of a group are overwritten by
        // whatever comes next.
        bits.consume(entry.length());
        let mut packed = u32::from(entry.literal());
        entry = nc.entry(bits.window());
        if !entry.is_literal() {
            *group = packed.to_le_bytes();
            written += 1;
            // One code of at most 12 bits leaves enough for the symbol.
            break;
        }
        bits.consume(entry.length());
        packed |= u32::from(entry.literal()) << 8;
        entry = nc.entry(bits.window());
        if entry.is_literal() {
            bits.consume(entry.length());
            packed |= u32::from(entry.literal()) << 16;
            entry = nc.entry(bits.window());
            if entry.is_literal() {
                bits.consume(entry.length());
                packed |= u32::from(entry.literal()) << 24;
                *group = packed.to_le_bytes();
                written += 4;
                bits.refill();
                entry = nc.entry(bits.window());
                continue;
            }
            *group = packed.to_le_bytes();
            written += 3;
        } else {
            *group = packed.to_le_bytes();
            written += 2;
        }
        bits.refill();
        break;
    }
    (written, entry)
}

#[inline(always)]
fn push_item(ops: &mut &mut [DecodedItem], item: DecodedItem) {
    let (slot, rest) = std::mem::take(ops)
        .split_first_mut()
        .expect("room was tested before the symbol was consumed");
    *slot = item;
    *ops = rest;
}

/// Push the literals between `run_left` and `text_left`, both counted from the
/// end of a storage of `tape_len` bytes, as an item of their own, if any.
#[inline(always)]
fn push_run(ops: &mut &mut [DecodedItem], tape_len: usize, run_left: usize, text_left: usize) {
    let len = run_left - text_left;
    if len != 0 {
        push_item(
            ops,
            DecodedItem::LiteralRun {
                start: (tape_len - run_left) as u32,
                len: len as u32,
            },
        );
    }
}

/// Push `item` with the literals in front of it, or after them when they are
/// too many for its field. Arguments as for [`push_run`].
#[inline(always)]
fn push_fused(
    ops: &mut &mut [DecodedItem],
    tape_len: usize,
    run_left: usize,
    text_left: usize,
    item: impl FnOnce(u16) -> DecodedItem,
) {
    if let Ok(literals) = u16::try_from(run_left - text_left) {
        push_item(ops, item(literals));
    } else {
        push_run(ops, tape_len, run_left, text_left);
        push_item(ops, item(0));
    }
}

/// [`read_filter_descriptor`] driven off a [`SpanCursor`].
fn span_filter_descriptor(bits: &mut SpanCursor<'_>) -> DecodedItem {
    // At most 34 bits each, and 8 after them.
    bits.refill();
    let block_start_delta = u64::from(span_filter_data(bits));
    bits.refill();
    let block_length = span_filter_data(bits);
    bits.refill();
    let filter_type = bits.take(3) as u8;
    DecodedItem::Filter {
        filter_type,
        block_start_delta,
        block_length: if block_length > MAX_FILTER_BLOCK_SIZE {
            0
        } else {
            block_length
        },
        channels: if filter_type == 0 {
            bits.take(5) as u8 + 1
        } else {
            0
        },
    }
}

/// [`read_filter_data`] driven off a [`SpanCursor`]. Takes at most 34 bits.
fn span_filter_data(bits: &mut SpanCursor<'_>) -> u32 {
    let byte_count = bits.take(2) as u32 + 1;
    let value = bits.take(byte_count * 8) as u32;
    // Read as one big-endian field, but the first byte is the lowest.
    value.swap_bytes() >> (32 - byte_count * 8)
}

/// The fast symbol loop itself; see [`decode_block_symbols_fast`].
///
/// `inline(always)` is load-bearing: each entry point above must absorb this
/// body so the loop is compiled under that entry point's feature set. Left to
/// the inliner's size heuristics, the clone would call one baseline copy and
/// the tier would exist in name only.
#[inline(always)]
fn decode_block_symbols_fast_body<'a, const DIAGNOSTICS: bool>(
    reader: &mut BlockReader<'a>,
    block_end_bits: usize,
    tables: &TableSet,
    extra_dist: bool,
    items: &mut DecodedItems,
    counters: &mut WorkerCounters,
) -> RarResult<()> {
    let data: &'a [u8] = reader.data();
    let end = block_end_bits;
    // The reader was constructed with this exact logical end, so the generic
    // loop's `position() < block_end_bits && has_bits()` is one compare twice.
    debug_assert_eq!(reader.end(), block_end_bits);
    let mut cur = reader.export_cursor();

    let mut literal_start = items.literals.len();

    while cur.pos < end {
        let (sym, quick) = tables.nc.decode_cursor(&mut cur, data, end);
        let mut sym = u32::from(sym);
        if DIAGNOSTICS {
            if quick {
                counters.record_quick_huffman_hit();
            } else {
                counters.record_slow_huffman_hit();
            }
        }

        if sym < 256 {
            while sym < 256 {
                let (written, next) = decode_literal_run::<DIAGNOSTICS>(
                    &tables.nc,
                    &mut cur,
                    data,
                    end,
                    sym as u8,
                    items.literals.space(),
                    counters,
                );
                items.literals.commit(written);
                sym = next;
            }
            if sym == RUN_ENDS_BLOCK {
                break;
            }
        }

        if sym >= 262 {
            let literals = items.fuse_literals(&mut literal_start);
            if DIAGNOSTICS {
                counters.record_symbol(SymbolKind::Match);
            }
            let length_idx = (sym - 262) as usize;
            let length = slot_to_length_cursor(&mut cur, data, end, length_idx);
            let distance = decode_distance_cursor::<DIAGNOSTICS>(
                &mut cur,
                data,
                end,
                &tables.dc,
                &tables.ldc,
                extra_dist,
                counters,
            );
            let length = adjust_length_for_distance(length, distance);
            items.push(DecodedItem::Match {
                literals,
                length: length as u32,
                distance: distance as u64,
            });
            continue;
        }

        if sym == 256 {
            items.finish_literals(&mut literal_start);
            if DIAGNOSTICS {
                counters.record_symbol(SymbolKind::Filter);
            }
            let (filter_type, block_start_delta, block_length, channels) =
                read_filter_descriptor_cursor(&mut cur, data, end);
            items.push(DecodedItem::Filter {
                filter_type,
                block_start_delta,
                block_length,
                channels,
            });
            continue;
        }

        if DIAGNOSTICS {
            counters.record_symbol(SymbolKind::Repeat);
        }
        if sym == 257 {
            items.finish_literals(&mut literal_start);
            items.push(DecodedItem::RepeatPrev);
            continue;
        }

        let literals = items.fuse_literals(&mut literal_start);
        let cache_idx = (sym - 258) as u8;
        let (slot, quick) = tables.rc.decode_cursor(&mut cur, data, end);
        if DIAGNOSTICS {
            if quick {
                counters.record_quick_huffman_hit();
            } else {
                counters.record_slow_huffman_hit();
            }
        }
        let length = slot_to_length_cursor(&mut cur, data, end, slot as usize);
        items.push(DecodedItem::CacheRef {
            cache_idx,
            literals,
            length: length as u32,
        });
    }

    items.finish_literals(&mut literal_start);

    reader.import_cursor(cur);
    DecodeBits::validate_end(reader, block_end_bits)
}

/// [`decode_literal_run`]'s "no symbol follows": the run reached the block end.
const RUN_ENDS_BLOCK: u32 = u32::MAX;

/// Write `literal` and the literals that follow it into `out`.
///
/// Returns how many bytes were written and the symbol that stopped the run:
/// a non-literal, [`RUN_ENDS_BLOCK`], or — when `out` filled first — the next
/// literal, decoded but not yet written.
///
/// The arguments are separate references on purpose. As parameters they carry
/// no-alias facts into the caller this is inlined into, so a byte stored to
/// `out` cannot be taken to change the table, and its lookup parameters need
/// not be reloaded per literal. The checks per symbol are those of the loop
/// this serves: the block end before every decode, and the slice bound.
#[inline(always)]
fn decode_literal_run<const DIAGNOSTICS: bool>(
    nc: &HuffmanTable,
    cur: &mut BitCursor,
    data: &[u8],
    end: usize,
    mut literal: u8,
    out: &mut [u8],
    counters: &mut WorkerCounters,
) -> (usize, u32) {
    let mut written = 0usize;
    for slot in out.iter_mut() {
        *slot = literal;
        written += 1;
        if DIAGNOSTICS {
            counters.record_symbol(SymbolKind::Literal);
        }
        if cur.pos >= end {
            return (written, RUN_ENDS_BLOCK);
        }
        let (sym, quick) = nc.decode_cursor(cur, data, end);
        if DIAGNOSTICS {
            if quick {
                counters.record_quick_huffman_hit();
            } else {
                counters.record_slow_huffman_hit();
            }
        }
        if sym >= 256 {
            return (written, u32::from(sym));
        }
        literal = sym as u8;
    }
    (written, u32::from(literal))
}

// ─── Cursor forms of the decode helpers ──────────────────────────────────────
//
// One per `R: DecodeBits` helper the fast loop needs, `#[inline(always)]` so
// the cursor never has to take an address the compiler must respect. Each is
// the generic body verbatim with `reader.read_bits(n)?` replaced by the
// infallible `block_reader::cursor_read_bits` — a bounded reader's reads cannot
// fail, so none of them returns a result.
// Keep each in lockstep with the generic function it names.

/// Cursor form of [`slot_to_length`].
#[inline(always)]
fn slot_to_length_cursor(cur: &mut BitCursor, data: &[u8], end: usize, slot: usize) -> usize {
    debug_assert!(slot < NUM_LENGTH_SLOTS, "length slot out of range: {slot}");
    let (base, extra_bits) = if slot < 8 {
        (2 + slot, 0)
    } else {
        let lbits = slot / 4 - 1;
        (2 + ((4 | (slot & 3)) << lbits), lbits)
    };
    let extra_val = if extra_bits > 0 {
        // `slot < NUM_LENGTH_SLOTS` bounds `extra_bits` at 9, so the generic
        // helper's `as u32` narrowing of the read is a no-op here.
        block_reader::cursor_read_bits(cur, data, end, extra_bits as u8) as usize
    } else {
        0
    };
    base + extra_val
}

/// Cursor form of [`decode_distance`].
#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn decode_distance_cursor<const DIAGNOSTICS: bool>(
    cur: &mut BitCursor,
    data: &[u8],
    end: usize,
    dc: &HuffmanTable,
    ldc: &HuffmanTable,
    extra_dist: bool,
    counters: &mut WorkerCounters,
) -> usize {
    let (dist_code, quick) = dc.decode_cursor(cur, data, end);
    if DIAGNOSTICS {
        if quick {
            counters.record_quick_huffman_hit();
        } else {
            counters.record_slow_huffman_hit();
        }
    }
    let dist_code = dist_code as usize;
    debug_assert!(
        dist_code <= if extra_dist { 79 } else { 63 },
        "distance code out of range: {dist_code}"
    );

    if dist_code < 4 {
        return dist_code + 1;
    }

    let num_bits = (dist_code >> 1) - 1;
    if num_bits >= 4 {
        let high = if num_bits > 4 {
            block_reader::cursor_read_bits(cur, data, end, (num_bits - 4) as u8) << 4
        } else {
            0
        };
        let (low, quick) = ldc.decode_cursor(cur, data, end);
        if DIAGNOSTICS {
            if quick {
                counters.record_quick_huffman_hit();
            } else {
                counters.record_slow_huffman_hit();
            }
        }
        let low = u64::from(low);
        super::LzDecoder::distance_from_slot_parts(dist_code, num_bits, high, low)
    } else {
        let extra = block_reader::cursor_read_bits(cur, data, end, num_bits as u8);
        super::LzDecoder::distance_from_slot_parts(dist_code, num_bits, extra, 0)
    }
}

/// Cursor form of [`read_filter_descriptor`].
#[inline(always)]
fn read_filter_descriptor_cursor(
    cur: &mut BitCursor,
    data: &[u8],
    end: usize,
) -> (u8, u64, u32, u8) {
    let block_start_delta = read_filter_data_cursor(cur, data, end) as u64;
    let mut block_length = read_filter_data_cursor(cur, data, end);
    let filter_code = block_reader::cursor_read_bits(cur, data, end, 3) as u8;

    if block_length > MAX_FILTER_BLOCK_SIZE {
        block_length = 0;
    }

    let channels = if filter_code == 0 {
        (block_reader::cursor_read_bits(cur, data, end, 5) as u32 + 1) as u8
    } else {
        0
    };

    (filter_code, block_start_delta, block_length, channels)
}

/// Cursor form of [`read_filter_data`].
#[inline(always)]
fn read_filter_data_cursor(cur: &mut BitCursor, data: &[u8], end: usize) -> u32 {
    let byte_count = block_reader::cursor_read_bits(cur, data, end, 2) as usize + 1;
    let mut value = 0u32;
    for index in 0..byte_count {
        value |= (block_reader::cursor_read_bits(cur, data, end, 8) as u32) << (index * 8);
    }
    value
}

/// Read a filter descriptor from the bitstream (sym 256 handler).
/// Returns (filter_type_code, block_start_delta, block_length, channels).
fn read_filter_descriptor<R: DecodeBits>(reader: &mut R) -> RarResult<(u8, u64, u32, u8)> {
    let block_start_delta = read_filter_data(reader)? as u64;
    let mut block_length = read_filter_data(reader)?;
    let filter_code = reader.read_bits(3)? as u8;

    if block_length > MAX_FILTER_BLOCK_SIZE {
        block_length = 0;
    }

    let channels = if filter_code == 0 {
        (reader.read_bits(5)? + 1) as u8
    } else {
        0
    };

    Ok((filter_code, block_start_delta, block_length, channels))
}

fn read_filter_data<R: DecodeBits>(reader: &mut R) -> RarResult<u32> {
    let byte_count = reader.read_bits(2)? as usize + 1;
    let mut data = 0u32;
    for index in 0..byte_count {
        data |= reader.read_bits(8)? << (index * 8);
    }
    Ok(data)
}

// ─── Standalone decode helpers (no &self, usable from parallel context) ──────

fn slot_to_length<R: DecodeBits>(reader: &mut R, slot: usize) -> RarResult<usize> {
    // Provable from the table sizes: sym-262 over the 306-symbol NC table is at
    // most 43, the RC table is built from exactly NUM_LENGTH_SLOTS lengths, and
    // `HuffmanTable` never decodes a symbol at or past `num_symbols`.
    debug_assert!(slot < NUM_LENGTH_SLOTS, "length slot out of range: {slot}");
    let (base, extra_bits) = if slot < 8 {
        (2 + slot, 0)
    } else {
        let lbits = slot / 4 - 1;
        (2 + ((4 | (slot & 3)) << lbits), lbits)
    };
    let extra_val = if extra_bits > 0 {
        reader.read_bits(extra_bits as u8)? as usize
    } else {
        0
    };
    Ok(base + extra_val)
}

fn decode_distance<R: DecodeBits, const DIAGNOSTICS: bool>(
    reader: &mut R,
    dc: &HuffmanTable,
    ldc: &HuffmanTable,
    extra_dist: bool,
    counters: &mut WorkerCounters,
) -> RarResult<usize> {
    let (dist_code, quick) = reader.decode_symbol::<DIAGNOSTICS>(dc)?;
    if DIAGNOSTICS {
        if quick {
            counters.record_quick_huffman_hit();
        } else {
            counters.record_slow_huffman_hit();
        }
    }
    let dist_code = dist_code as usize;
    // The DC table is built from exactly 64 (RAR5) or 80 (RAR7) code lengths,
    // and `HuffmanTable` never decodes a symbol at or past `num_symbols`.
    debug_assert!(
        dist_code <= if extra_dist { 79 } else { 63 },
        "distance code out of range: {dist_code}"
    );

    if dist_code < 4 {
        return Ok(dist_code + 1);
    }

    let num_bits = (dist_code >> 1) - 1;
    let distance = if num_bits >= 4 {
        let high = if num_bits > 4 {
            reader.read_bits64((num_bits - 4) as u8)? << 4
        } else {
            0
        };
        let (low, quick) = reader.decode_symbol::<DIAGNOSTICS>(ldc)?;
        if DIAGNOSTICS {
            if quick {
                counters.record_quick_huffman_hit();
            } else {
                counters.record_slow_huffman_hit();
            }
        }
        let low = u64::from(low);
        super::LzDecoder::distance_from_slot_parts(dist_code, num_bits, high, low)
    } else {
        let extra = reader.read_bits64(num_bits as u8)?;
        super::LzDecoder::distance_from_slot_parts(dist_code, num_bits, extra, 0)
    };

    Ok(distance)
}

fn adjust_length_for_distance(length: usize, distance: usize) -> usize {
    let mut len = length;
    if distance > 0x100 {
        len += 1;
    }
    if distance > 0x2000 {
        len += 1;
    }
    if distance > 0x40000 {
        len += 1;
    }
    len
}

/// Locate a block's symbols, first replacing `tables` by the set the block
/// carries, if it carries one.
///
/// The storage of the old set is reused unless something else holds it. A
/// rejected block leaves `tables` as it was; `code_lengths` may then be partly
/// overwritten.
fn prepare_block(
    input: &[u8],
    source: &BlockInfo,
    tables: &mut Option<TableSet>,
    code_lengths: &mut [u8],
    extra_dist: bool,
) -> RarResult<BlockInfo> {
    let byte_offset = source.payload_bit_offset / 8;
    let bit_remainder = source.payload_bit_offset % 8;
    let slice = input
        .get(byte_offset..)
        .ok_or_else(|| RarError::CorruptArchive {
            detail: "RAR5 block payload starts beyond the staged input".into(),
        })?;
    let mut reader = BitReader::new(slice);
    if bit_remainder > 0 {
        reader.skip_bits(bit_remainder as u32)?;
    }

    // Everything that can reject the block comes before the tables are touched:
    // a rejected block must leave the set as it was, which is what lets the
    // worker loop go without per-block state snapshots.
    if source.table_present {
        huffman::read_code_lengths_bitreader(&mut reader, code_lengths, extra_dist)?;
    } else if tables.is_none() {
        return Err(RarError::CorruptArchive {
            detail: "RAR5 block has no Huffman tables".into(),
        });
    }
    let table_bits = reader.position().saturating_sub(bit_remainder);
    if table_bits > source.payload_bits {
        return Err(RarError::CorruptArchive {
            detail: "RAR5 Huffman tables exceed block payload".into(),
        });
    }

    if source.table_present {
        let payload_bits = source.payload_bits - table_bits;
        *tables = Some(TableSet::build(
            tables.take(),
            code_lengths,
            extra_dist,
            payload_bits,
        )?);
    }

    Ok(BlockInfo {
        payload_bit_offset: byte_offset * 8 + reader.position(),
        payload_bits: source.payload_bits - table_bits,
        table_present: false,
        is_large: source.is_large,
    })
}

/// Whether `blocks` opens with enough normal blocks to use the worker pool.
///
/// A large block switches the rest of the member to inline decoding, so no
/// later block can change the answer.
fn can_dispatch(blocks: &[BlockInfo]) -> bool {
    blocks
        .get(..MIN_PARALLEL_BLOCKS)
        .is_some_and(|first| first.iter().all(|block| !block.is_large))
}

fn next_span_end(blocks: &[BlockInfo], start: usize, limit: usize) -> usize {
    let mut end = start.saturating_add(1).min(limit);
    while end < limit && !blocks[end].table_present {
        end += 1;
    }
    end
}

fn next_controller_batch_end(
    blocks: &[BlockInfo],
    start: usize,
    limit: usize,
    worker_count: usize,
) -> usize {
    if worker_count <= 1 || start >= limit {
        return start;
    }

    let block_capacity = batch_plan::capacity(worker_count);

    if !blocks[start].table_present {
        let mut available = 0usize;
        let mut cursor = start;
        while cursor < limit
            && available < block_capacity
            && !blocks[cursor].table_present
            && !blocks[cursor].is_large
        {
            available += 1;
            cursor += 1;
        }
        return start + batch_plan::planned_block_count(available, worker_count);
    }

    if next_span_end(blocks, start, limit) == start + 1 {
        let independent_count = blocks[start..limit]
            .iter()
            .take(block_capacity)
            .take_while(|block| block.table_present && !block.is_large)
            .count();
        if independent_count > 0 {
            return start + batch_plan::planned_block_count(independent_count, worker_count);
        }
    }

    let mut cursor = start;
    let mut workers = 0usize;
    while cursor < limit && workers < worker_count && cursor - start < block_capacity {
        let first_end = next_span_end(blocks, cursor, limit);
        let first_len = first_end - cursor;
        if first_len > 2 || blocks[cursor..first_end].iter().any(|block| block.is_large) {
            break;
        }

        let mut assignment_end = first_end;
        if first_len == 1 && assignment_end < limit {
            let second_end = next_span_end(blocks, assignment_end, limit);
            if second_end - assignment_end == 1 && !blocks[assignment_end].is_large {
                assignment_end = second_end;
            }
        }
        if assignment_end - start > block_capacity {
            break;
        }
        cursor = assignment_end;
        workers += 1;
    }
    cursor
}

/// Ends of the batches one ring decodes from block `start` on: every block up
/// to the first large one.
///
/// Where [`next_controller_batch_end`] has no batch to offer, the next block is
/// a batch of its own. That is the block the per-batch controller decodes
/// inline before it plans again, so both controllers test the declared size
/// between the same blocks.
fn ring_batch_ends(blocks: &[BlockInfo], start: usize, worker_count: usize) -> Vec<usize> {
    let mut batch_ends = Vec::new();
    let mut end = start;
    while end < blocks.len() && !blocks[end].is_large {
        let next = next_controller_batch_end(blocks, end, blocks.len(), worker_count);
        end = if next - end < MIN_PARALLEL_BLOCKS {
            end + 1
        } else {
            next
        };
        batch_ends.push(end);
    }
    batch_ends
}

/// Split `blocks[start..end]` into worker assignments, appending to `assignments`.
///
/// The caller owns the destination so the controller can recycle it across
/// batches instead of allocating one plan per dispatch.
///
/// A span in which every block is independent — all table-present, or all
/// table-less and therefore all inheriting the same already-installed set — is
/// spawned one job per block, so rayon can steal the tail of the round onto
/// whichever core finishes first. Mixed spans keep their grouped assignments:
/// a table-less block has to decode in the same assignment, after its table
/// root, because that root is what produces the tables it reads.
fn build_assignments(
    blocks: &[BlockInfo],
    start: usize,
    end: usize,
    worker_count: usize,
    assignments: &mut Vec<BlockAssignment>,
) -> RarResult<()> {
    if worker_count <= 1 || end - start > batch_plan::capacity(worker_count) {
        return Err(RarError::CorruptArchive {
            detail: "RAR5 parallel controller received an oversized batch".into(),
        });
    }

    let uniform_span = blocks[start..end]
        .iter()
        .all(|block| block.table_present && !block.is_large)
        || blocks[start..end]
            .iter()
            .all(|block| !block.table_present && !block.is_large);
    if uniform_span {
        batch_plan::plan_batches_into(start, end - start, worker_count, assignments);
        return Ok(());
    }

    let mut cursor = start;
    while cursor < end {
        if !blocks[cursor].table_present {
            let assignment_end = cursor.saturating_add(2).min(end);
            if blocks[cursor..assignment_end]
                .iter()
                .any(|block| block.table_present || block.is_large)
            {
                return Err(RarError::CorruptArchive {
                    detail: "RAR5 parallel controller received a mixed inherited-table batch"
                        .into(),
                });
            }
            assignments.push(BlockAssignment {
                start: cursor,
                end: assignment_end,
            });
            cursor = assignment_end;
            continue;
        }

        let span_end = next_span_end(blocks, cursor, end);
        if span_end - cursor > 2 {
            return Err(RarError::CorruptArchive {
                detail: "RAR5 parallel controller received an unbounded table span".into(),
            });
        }
        let mut assignment_end = span_end;
        if span_end - cursor == 1 && assignment_end < end {
            let next_end = next_span_end(blocks, assignment_end, end);
            if next_end - assignment_end == 1 {
                assignment_end = next_end;
            }
        }
        assignments.push(BlockAssignment {
            start: cursor,
            end: assignment_end,
        });
        cursor = assignment_end;
    }
    // Every path chunks contiguous runs, at most one assignment per worker.
    if assignments.len() > worker_count {
        return Err(RarError::CorruptArchive {
            detail: "RAR5 parallel controller exceeded its worker pool".into(),
        });
    }
    Ok(())
}

/// Decode one block into `items`, publishing the tables it carries.
///
/// On failure `items` is empty, and `tables` is what it was on entry unless the
/// block's own tables were good and its symbols were not.
#[allow(clippy::too_many_arguments)]
fn decode_worker_block(
    input: &[u8],
    source: &BlockInfo,
    tables: &mut Option<TableSet>,
    code_lengths: &mut [u8],
    padded: &mut Vec<u8>,
    options: WorkerOptions,
    diagnostics: &mut WorkerCounters,
    items: &mut DecodedItems,
) -> RarResult<()> {
    items.clear();
    let table_started = options.diagnostics_enabled.then(Instant::now);
    let prepared = prepare_block(input, source, tables, code_lengths, options.extra_dist)?;
    if let Some(started) = table_started {
        diagnostics
            .add_table_prepare_nanos(started.elapsed().as_nanos().min(u64::MAX as u128) as u64);
        diagnostics.record_block(source.table_present);
    }
    let previous_capacity = items.capacity();
    if items.capacity() < DECODED_ITEMS_CAPACITY {
        // `items` is empty here, so this is all it holds.
        items.reserve(DECODED_ITEMS_CAPACITY);
    }
    if options.diagnostics_enabled {
        diagnostics.record_decoded_buffer_growth(previous_capacity, items.capacity());
    }
    let decode_started = options.diagnostics_enabled.then(Instant::now);
    if let Err(error) = decode_block_symbols_counted(
        input,
        &prepared,
        tables.as_ref().expect("prepared block has tables"),
        options.extra_dist,
        options.diagnostics_enabled,
        items,
        diagnostics,
        padded,
    ) {
        items.clear();
        return Err(error);
    }
    if let Some(started) = decode_started {
        diagnostics
            .add_symbol_decode_nanos(started.elapsed().as_nanos().min(u64::MAX as u128) as u64);
    }
    Ok(())
}

fn decode_worker_assignment(
    input: &[u8],
    blocks: &[BlockInfo],
    assignment: BlockAssignment,
    inherited_tables: Option<TableSet>,
    initial_code_lengths: &[u8],
    options: WorkerOptions,
    items: &mut [DecodedItems],
) -> AssignmentResult {
    let mut tables = inherited_tables;
    let mut code_lengths = initial_code_lengths.to_vec();
    let mut diagnostics = WorkerCounters::new();
    let mut failure = None;
    let mut padded = Vec::new();
    if options.diagnostics_enabled {
        diagnostics.record_assignment();
    }

    // `prepare_block` validates before publishing, so a failed block cannot
    // leave partial table state behind and no per-block snapshot is needed.
    // The controller applies nothing at or past the first failure and never
    // installs this assignment's state, so decoding on would be wasted work.
    for (offset, (source, items)) in blocks[assignment.start..assignment.end]
        .iter()
        .zip(items.iter_mut())
        .enumerate()
    {
        if let Err(error) = decode_worker_block(
            input,
            source,
            &mut tables,
            &mut code_lengths,
            &mut padded,
            options,
            &mut diagnostics,
            items,
        ) {
            failure = Some(DecodeFailure {
                block_index: assignment.start + offset,
                error,
            });
            break;
        }
    }

    AssignmentResult {
        final_state: WorkerState {
            tables,
            code_lengths,
            diagnostics,
        },
        failure,
    }
}

/// Aggregate-diagnostics bookkeeping for one dispatched batch.
///
/// Shared by [`parallel_decode_static`] and the pipelined controller, whose
/// "batch" is one ring and whose scope also runs the serial apply on the
/// calling thread.
struct BatchDiagnostics {
    aggregate: phase_diagnostics::AggregateDiagnostics,
    started: Option<Instant>,
    dispatch_nanos: u64,
}

impl BatchDiagnostics {
    fn start(assignment_count: usize, worker_count: usize) -> Self {
        let mut aggregate = phase_diagnostics::AggregateDiagnostics::new();
        let started = aggregate.is_enabled().then(Instant::now);
        if aggregate.is_enabled() {
            // Jobs, not workers: an independent round spawns one per block, so
            // it can hand the pool more jobs than it has threads. Slot counts
            // stay a statement about the pool — every thread has work and none
            // is idle — while the job count is reported by the per-assignment
            // `assignments` counter each worker records.
            let busy = assignment_count.min(worker_count);
            aggregate.record_worker_slots(busy, worker_count - busy);
        }
        Self {
            aggregate,
            started,
            dispatch_nanos: 0,
        }
    }

    fn is_enabled(&self) -> bool {
        self.aggregate.is_enabled()
    }

    fn record_dispatch(&mut self, nanos: u64) {
        self.dispatch_nanos = self.dispatch_nanos.saturating_add(nanos);
    }

    /// Absorb the joined workers' counters and emit the batch marker.
    ///
    /// In the pipelined controller the "wait" span also covers this thread's
    /// serial apply, because the two deliberately overlap; see
    /// [`LzDecoder::stream_batches`].
    fn finish(mut self, workers: impl IntoIterator<Item = WorkerCounters>) {
        let Some(started) = self.started else {
            return;
        };
        let total_nanos = started.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        self.aggregate.add_pool_dispatch_nanos(self.dispatch_nanos);
        self.aggregate
            .add_pool_wait_nanos(total_nanos.saturating_sub(self.dispatch_nanos));
        for worker in workers {
            self.aggregate.absorb_worker(worker);
        }
        self.aggregate.emit();
    }
}

/// Validate one batch and fill `scratch` with its assignments and result slots.
fn plan_batch_dispatch(
    blocks: &[BlockInfo],
    range: std::ops::Range<usize>,
    item_slots: usize,
    worker_count: usize,
    scratch: &mut BatchScratch,
) -> RarResult<()> {
    scratch.assignments.clear();
    build_assignments(
        blocks,
        range.start,
        range.end,
        worker_count,
        &mut scratch.assignments,
    )?;
    if item_slots != range.end - range.start {
        return Err(RarError::CorruptArchive {
            detail: "RAR5 parallel controller received mismatched output slots".into(),
        });
    }
    let assignment_count = scratch.assignments.len();
    scratch.results.clear();
    scratch.results.resize_with(assignment_count, || None);
    Ok(())
}

/// Spawn one batch's worker assignments into an already-open rayon scope.
///
/// A round spawns at most one job per worker, each covering a contiguous
/// ≤2-block run. Chunked runs keep per-worker table scratch warm and staged
/// input reads sequential; the finer one-job-per-block plan was measured to
/// inflate per-block decode time ~35-42% for identical work with no idle-slot
/// benefit.
///
/// Returns the nanoseconds spent issuing the spawns (zero unless diagnostics
/// are enabled).
#[allow(clippy::too_many_arguments)]
fn spawn_batch_assignments<'scope>(
    scope: &rayon::Scope<'scope>,
    input: &'scope [u8],
    blocks: &'scope [BlockInfo],
    assignments: &[BlockAssignment],
    inherited_tables: Option<&TableSet>,
    initial_code_lengths: &'scope [u8],
    options: WorkerOptions,
    items: &'scope mut [DecodedItems],
    results: &'scope mut [Option<AssignmentResult>],
) -> u64 {
    let dispatch_started = options.diagnostics_enabled.then(Instant::now);
    let mut item_tail = items;
    let mut result_tail = results;
    for assignment in assignments.iter().copied() {
        let count = assignment.end - assignment.start;
        let (worker_items, remaining_items) = item_tail.split_at_mut(count);
        let (worker_result, remaining_results) = result_tail.split_at_mut(1);
        // A table-present block rewrites the complete RAR5 length table;
        // repeat symbols only refer to entries in that same table read.
        // Independent assignments can therefore share the initial scratch.
        let worker_inherited = if blocks[assignment.start].table_present {
            None
        } else {
            inherited_tables.cloned()
        };
        spawn_decode_job(scope, move || {
            worker_result[0] = Some(decode_worker_assignment(
                input,
                blocks,
                assignment,
                worker_inherited,
                initial_code_lengths,
                options,
                worker_items,
            ));
        });
        item_tail = remaining_items;
        result_tail = remaining_results;
    }
    dispatch_started.map_or(0, |started| {
        started.elapsed().as_nanos().min(u64::MAX as u128) as u64
    })
}

/// Reduce one batch's joined worker results into a controller outcome.
///
/// Only valid once the batch's scope has ended: every result slot must be
/// filled, which is exactly what the scope's join guarantees.
fn collect_batch_outcome(scratch: &mut BatchScratch) -> RarResult<ParallelDecodeOutcome> {
    if scratch.results.iter().any(Option::is_none) {
        return Err(RarError::CorruptArchive {
            detail: "RAR5 parallel worker did not complete".into(),
        });
    }
    let first_failure_index = scratch
        .results
        .iter()
        .enumerate()
        .filter_map(|(index, result)| {
            result
                .as_ref()
                .and_then(|result| result.failure.as_ref())
                .map(|failure| (index, failure.block_index))
        })
        .min_by_key(|&(_, block_index)| block_index)
        .map(|(index, _)| index);
    let first_failure = first_failure_index.and_then(|index| {
        scratch.results[index]
            .as_mut()
            .and_then(|result| result.failure.take())
    });
    // Assignments cover the batch in order, so everything before the failing
    // assignment completed cleanly and everything at or after it is unsafe to
    // install. With no failure the batch ends on its last assignment.
    let final_state_index = match first_failure_index {
        Some(index) => index.checked_sub(1),
        None => scratch.results.len().checked_sub(1),
    };
    Ok(ParallelDecodeOutcome {
        final_state_index,
        first_failure,
    })
}

#[allow(clippy::too_many_arguments)]
fn parallel_decode_static(
    input: &[u8],
    blocks: &[BlockInfo],
    range: std::ops::Range<usize>,
    inherited_tables: Option<&TableSet>,
    initial_code_lengths: &[u8],
    extra_dist: bool,
    items: &mut [DecodedItems],
    scratch: &mut BatchScratch,
) -> RarResult<ParallelDecodeOutcome> {
    let pool = rar_decode_pool().ok_or_else(|| RarError::CorruptArchive {
        detail: "RAR5 parallel controller has no worker pool".into(),
    })?;
    // This thread only waits for the batch, so every capped thread is a worker.
    let worker_count = pool
        .current_num_threads()
        .min(MAX_PARALLEL_THREADS)
        .min(crate::decompress::policy::max_decode_threads());
    plan_batch_dispatch(blocks, range, items.len(), worker_count, scratch)?;
    #[cfg(test)]
    note_dispatch_shape(worker_count, scratch.assignments.len(), items.len());
    let mut diagnostics = BatchDiagnostics::start(scratch.assignments.len(), worker_count);
    let worker_options = WorkerOptions {
        extra_dist,
        diagnostics_enabled: diagnostics.is_enabled(),
    };
    let BatchScratch {
        assignments,
        results,
    } = &mut *scratch;

    // `in_place_scope` drives the batch from the calling thread instead of
    // injecting the scope itself into the pool and parking here, which removes
    // one wake/park round-trip per batch.
    //
    // Counted as a user of the pool for as long as the batch runs, so that a
    // ring decoding another member hands its threads back between runs
    // instead of holding them until its own input ends.
    let _pool_user = PoolUser::enter();
    pool.in_place_scope(|scope| {
        let dispatch_nanos = spawn_batch_assignments(
            scope,
            input,
            blocks,
            assignments.as_slice(),
            inherited_tables,
            initial_code_lengths,
            worker_options,
            items,
            results.as_mut_slice(),
        );
        diagnostics.record_dispatch(dispatch_nanos);
    });

    let outcome = collect_batch_outcome(scratch);
    diagnostics.finish(
        scratch
            .results
            .iter()
            .flatten()
            .map(|result| result.final_state.diagnostics),
    );
    outcome
}

// ─── Pipelined block ring ────────────────────────────────────────────────────

/// Rings and per-batch scopes decoding on the shared pool in this process.
/// Above one, a ring's workers take turns on the pool instead of staying with
/// one member until its input runs out.
static LIVE_RINGS: AtomicUsize = AtomicUsize::new(0);

/// A per-batch scope's place in [`LIVE_RINGS`], given up when it ends.
struct PoolUser;

impl PoolUser {
    fn enter() -> Self {
        LIVE_RINGS.fetch_add(1, Ordering::Relaxed);
        Self
    }
}

impl Drop for PoolUser {
    fn drop(&mut self) {
        LIVE_RINGS.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Consecutive blocks one thread claimed, with the buffers they decode into.
struct BlockRun {
    start: usize,
    len: usize,
    /// Nearest table-present block before `start` in this ring; `None` when
    /// the run inherits the tables installed before the ring opened.
    root: Option<usize>,
    items: [DecodedItems; MAX_RUN_BLOCKS],
    /// Offset in the run of the block that failed. Later blocks are undecoded.
    failure: Option<(usize, RarError)>,
}

struct DecodedBlock {
    items: DecodedItems,
    failure: Option<RarError>,
}

struct RingState {
    /// First unclaimed block. Claims are handed out in stream order.
    next: usize,
    /// One past the last claimable block; pulled back to a failing block.
    end: usize,
    /// Latest table-present block below `next`.
    root: Option<usize>,
    /// Cleared buffers. Every claimed block holds one until the controller has
    /// applied it, so at most `done.len()` blocks are outstanding.
    free: Vec<DecodedItems>,
    /// Decoded blocks, indexed by block number modulo the length.
    done: Vec<Option<DecodedBlock>>,
    /// Worker jobs queued or running.
    active: usize,
    /// Worker jobs waiting for a buffer.
    parked: usize,
    /// Block the controller sleeps on.
    awaited: Option<usize>,
    stopped: bool,
    /// A worker unwound, so its claimed blocks will never arrive.
    abandoned: bool,
    counters: Vec<WorkerCounters>,
}

impl RingState {
    /// Claim up to `max_run` blocks, or `None` when no block or no buffer is
    /// available. The last blocks go out one at a time to spread the tail.
    fn claim(&mut self, max_run: usize, tail: usize) -> Option<BlockRun> {
        let remaining = self.end.saturating_sub(self.next);
        if self.stopped || remaining == 0 {
            return None;
        }
        let len = if remaining > tail {
            max_run.min(remaining)
        } else {
            1
        };
        // Short of a pair, one buffer is still worth a block: a worker woken
        // for it would otherwise go straight back to sleep.
        let len = len.min(self.free.len());
        if len == 0 {
            return None;
        }
        let mut items = std::array::from_fn(|_| DecodedItems::new());
        for (slot, buffer) in items
            .iter_mut()
            .zip(self.free.drain(self.free.len() - len..))
        {
            *slot = buffer;
        }
        let start = self.next;
        self.next += len;
        Some(BlockRun {
            start,
            len,
            root: self.root,
            items,
            failure: None,
        })
    }

    /// Jobs to wake and jobs to add now that the controller waits for `index`.
    ///
    /// While at least half the ring is claimed ahead of the controller, one
    /// running worker keeps it fed, and waking more would only park them again.
    fn workers_wanted(&self, index: usize, max_active: usize) -> (usize, usize) {
        let claimable = self.free.len().min(self.end.saturating_sub(self.next));
        if claimable == 0 {
            return (0, 0);
        }
        let ahead = self.next - index;
        let wanted = if ahead * 2 >= self.done.len() {
            usize::from(self.active == self.parked)
        } else {
            claimable.div_ceil(MAX_RUN_BLOCKS)
        };
        let wake = wanted.min(self.parked);
        (wake, (wanted - wake).min(max_active - self.active))
    }
}

/// Bounded hand-off between the decode workers and the applying controller.
///
/// Workers claim runs of blocks in stream order, decode them into the ring's
/// own buffers and keep going until the blocks run out or every buffer is in
/// use. The controller takes blocks back strictly in order. Both meet at one
/// mutex, held for a few moves per run and never while decoding or applying.
///
/// The controller never depends on a worker being scheduled: a block nobody
/// has claimed it decodes itself, and one that is claimed is being decoded by
/// a running thread. A pool kept busy by other members therefore slows a
/// member down but cannot stall it.
struct BlockRing {
    state: Mutex<RingState>,
    /// Workers wait here for a buffer.
    work: Condvar,
    /// The controller waits here for its next block.
    ready: Condvar,
    max_active: usize,
    worker_count: usize,
}

impl BlockRing {
    /// A ring over `range` holding `buffers`, with `max_active` jobs already
    /// accounted for; the caller spawns them. There are never more than
    /// `max_jobs`, nor more than `worker_count`, which sizes the ring.
    fn new(
        range: std::ops::Range<usize>,
        mut buffers: Vec<DecodedItems>,
        worker_count: usize,
        max_jobs: usize,
    ) -> Self {
        let bound = batch_plan::capacity(worker_count) * PIPELINE_DEPTH;
        // An earlier member may have run with more workers than this one.
        buffers.truncate(bound);
        let slots = (range.end - range.start).min(bound).max(buffers.len());
        buffers.resize_with(slots, || {
            DecodedItems::with_capacity(DECODED_ITEMS_CAPACITY)
        });
        for buffer in &mut buffers {
            buffer.clear();
        }
        // The controller decodes too, so a ring of n blocks has work for at
        // most n - 1 jobs.
        let max_active = worker_count.min(max_jobs).min(range.end - range.start - 1);
        LIVE_RINGS.fetch_add(1, Ordering::Relaxed);
        Self {
            state: Mutex::new(RingState {
                next: range.start,
                end: range.end,
                root: None,
                free: buffers,
                done: std::iter::repeat_with(|| None).take(slots).collect(),
                active: max_active,
                parked: 0,
                awaited: None,
                stopped: false,
                abandoned: false,
                counters: Vec::new(),
            }),
            work: Condvar::new(),
            ready: Condvar::new(),
            max_active,
            worker_count,
        }
    }

    fn slots(&self) -> usize {
        self.lock().done.len()
    }

    /// Nothing that can panic partway through an update runs under the lock,
    /// so a poisoned state is still a consistent one.
    fn lock(&self) -> MutexGuard<'_, RingState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn claim(
        &self,
        state: &mut RingState,
        blocks: &[BlockInfo],
        max_run: usize,
    ) -> Option<BlockRun> {
        let run = state.claim(max_run, self.worker_count)?;
        if let Some(offset) = blocks[run.start..run.start + run.len]
            .iter()
            .rposition(|block| block.table_present)
        {
            state.root = Some(run.start + offset);
        }
        Some(run)
    }

    /// File a decoded run and wake the controller if it is waiting for it.
    fn publish(&self, state: &mut RingState, run: BlockRun) {
        let BlockRun {
            start,
            len,
            items,
            failure,
            ..
        } = run;
        let (failed_at, mut failure) = match failure {
            Some((offset, error)) => (offset, Some(error)),
            None => (len, None),
        };
        for (offset, items) in items.into_iter().take(len).enumerate() {
            if offset > failed_at {
                state.free.push(items);
                continue;
            }
            let failure = if offset == failed_at {
                failure.take()
            } else {
                None
            };
            let slot = (start + offset) % state.done.len();
            debug_assert!(state.done[slot].is_none());
            state.done[slot] = Some(DecodedBlock { items, failure });
        }
        if failed_at < len {
            // The controller stops at this block; nothing after it is wanted.
            state.end = state.end.min(start + failed_at + 1);
        }
        if state
            .awaited
            .is_some_and(|block| (start..start + len).contains(&block))
        {
            state.awaited = None;
            self.ready.notify_one();
        }
    }

    /// File `finished` and claim the next run, waiting briefly for a buffer.
    ///
    /// `None` retires the calling job: it is no longer counted as active.
    fn next_run(
        &self,
        blocks: &[BlockInfo],
        finished: Option<BlockRun>,
        runs: usize,
    ) -> Option<BlockRun> {
        let mut state = self.lock();
        if let Some(run) = finished {
            self.publish(&mut state, run);
        }
        let mut waited = false;
        if runs < SHARED_POOL_RUNS || LIVE_RINGS.load(Ordering::Relaxed) <= 1 {
            loop {
                if let Some(run) = self.claim(&mut state, blocks, MAX_RUN_BLOCKS) {
                    return Some(run);
                }
                if waited || state.stopped || state.next >= state.end {
                    break;
                }
                state.parked += 1;
                let (woken, timeout) = self
                    .work
                    .wait_timeout(state, RING_PARK)
                    .unwrap_or_else(PoisonError::into_inner);
                state = woken;
                state.parked -= 1;
                waited = timeout.timed_out();
            }
        }
        state.active -= 1;
        None
    }

    /// Hand back the buffers in `taken` and refill it with the decoded blocks
    /// from `index` on, at most up to `limit` and at least one.
    ///
    /// Until block `index` is there, this thread decodes the next unclaimed
    /// block itself and sleeps only when there is none to claim. A returned
    /// error belongs to the last block taken, whose buffer is empty; the ones
    /// before it are to be applied first.
    fn take_ready(
        &self,
        index: usize,
        limit: usize,
        taken: &mut Vec<DecodedItems>,
        helper: &mut BlockWorker<'_>,
        spawn: impl Fn(usize),
    ) -> RarResult<Option<RarError>> {
        for items in taken.iter_mut() {
            items.clear();
        }
        let mut state = self.lock();
        state.free.append(taken);
        let (mut wake, mut add) = state.workers_wanted(index, self.max_active);
        state.active += add;
        loop {
            if state.abandoned {
                return Err(RarError::CorruptArchive {
                    detail: "RAR5 parallel worker did not complete".into(),
                });
            }
            let mut failure = None;
            while failure.is_none() && index + taken.len() < limit {
                let slot = (index + taken.len()) % state.done.len();
                let Some(block) = state.done[slot].take() else {
                    break;
                };
                taken.push(block.items);
                failure = block.failure;
            }
            let own_run = if taken.is_empty() {
                self.claim(&mut state, helper.job.blocks, 1)
            } else {
                None
            };
            if taken.is_empty() && own_run.is_none() && wake + add == 0 {
                state.awaited = Some(index);
                state = self
                    .ready
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner);
                state.awaited = None;
                continue;
            }
            drop(state);
            for _ in 0..std::mem::take(&mut wake) {
                self.work.notify_one();
            }
            spawn(std::mem::take(&mut add));
            if !taken.is_empty() {
                return Ok(failure);
            }
            let decoded = own_run.map(|mut run| {
                helper.decode(&mut run);
                run
            });
            state = self.lock();
            if let Some(run) = decoded {
                self.publish(&mut state, run);
            }
        }
    }

    /// Take the buffers and worker counters back once every job has joined.
    fn into_parts(self) -> (Vec<DecodedItems>, Vec<WorkerCounters>) {
        let mut state = self.lock();
        let mut buffers = std::mem::take(&mut state.free);
        buffers.extend(state.done.drain(..).flatten().map(|block| block.items));
        let counters = std::mem::take(&mut state.counters);
        drop(state);
        (buffers, counters)
    }
}

impl Drop for BlockRing {
    fn drop(&mut self) {
        LIVE_RINGS.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Releases the workers when the controller leaves the ring, on every path.
struct StopRing<'a>(&'a BlockRing);

impl Drop for StopRing<'_> {
    fn drop(&mut self) {
        self.0.lock().stopped = true;
        self.0.work.notify_all();
    }
}

/// Tells the controller when a worker unwinds with blocks still claimed.
struct AbandonOnUnwind<'a>(&'a BlockRing);

impl Drop for AbandonOnUnwind<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.lock().abandoned = true;
            self.0.ready.notify_one();
        }
    }
}

/// What every thread decoding for one ring reads. Borrows nothing from the
/// decoder, which the controller mutates while the workers run.
#[derive(Clone, Copy)]
struct BlockJob<'a> {
    ring: &'a BlockRing,
    input: &'a [u8],
    blocks: &'a [BlockInfo],
    inherited_tables: Option<&'a TableSet>,
    code_length_count: usize,
    options: WorkerOptions,
}

/// One thread's table state and scratch, kept across the runs it decodes.
/// The block whose tables a worker reads again before it decodes block
/// `index`: `root`, unless `index` is that block or the worker holds its tables
/// already (`held`).
///
/// Out of line, once per block: inlined, the compiled test reads `root`'s
/// value before its variant, and ARM64 Memcheck reports the bytes a `None`
/// leaves unwritten.
#[inline(never)]
fn tables_to_reread(root: Option<usize>, index: usize, held: Option<usize>) -> Option<usize> {
    root.filter(|&root| root != index && held != Some(root))
}

struct BlockWorker<'a> {
    job: BlockJob<'a>,
    tables: Option<TableSet>,
    /// Block `tables` was read from; `None` for the inherited set.
    root: Option<usize>,
    code_lengths: Vec<u8>,
    padded: Vec<u8>,
    diagnostics: WorkerCounters,
}

impl<'a> BlockWorker<'a> {
    fn new(job: BlockJob<'a>) -> Self {
        Self {
            job,
            tables: job.inherited_tables.cloned(),
            root: None,
            // A table read writes every length before it can refer back to it,
            // so the starting values are never seen.
            code_lengths: vec![0; job.code_length_count],
            padded: Vec::new(),
            diagnostics: WorkerCounters::new(),
        }
    }

    fn decode(&mut self, run: &mut BlockRun) {
        if self.job.options.diagnostics_enabled {
            self.diagnostics.record_assignment();
        }
        let mut root = run.root;
        for (offset, items) in run.items[..run.len].iter_mut().enumerate() {
            let index = run.start + offset;
            if self.job.blocks[index].table_present {
                root = Some(index);
            }
            if let Err(error) = self.decode_block(index, root, items) {
                run.failure = Some((offset, error));
                break;
            }
        }
    }

    /// Decode block `index`, whose tables are the ones block `root` carries.
    fn decode_block(
        &mut self,
        index: usize,
        root: Option<usize>,
        items: &mut DecodedItems,
    ) -> RarResult<()> {
        let BlockJob {
            input,
            blocks,
            options,
            ..
        } = self.job;
        if let Some(root) = tables_to_reread(root, index, self.root) {
            // Another thread decoded the block these tables came with. Reading
            // them again costs less than a hand-off and cannot wait on anyone.
            // If they are bad, the root itself fails, and it comes first.
            prepare_block(
                input,
                &blocks[root],
                &mut self.tables,
                &mut self.code_lengths,
                options.extra_dist,
            )?;
            self.root = Some(root);
        }
        decode_worker_block(
            input,
            &blocks[index],
            &mut self.tables,
            &mut self.code_lengths,
            &mut self.padded,
            options,
            &mut self.diagnostics,
            items,
        )?;
        self.root = root;
        Ok(())
    }
}

/// Pool job: decode runs until the ring has none left for this worker.
fn run_ring_worker(job: BlockJob<'_>) {
    let _abandon = AbandonOnUnwind(job.ring);
    let Some(mut run) = job.ring.next_run(job.blocks, None, 0) else {
        return;
    };
    let mut worker = BlockWorker::new(job);
    let mut runs = 0usize;
    loop {
        worker.decode(&mut run);
        runs += 1;
        match job.ring.next_run(job.blocks, Some(run), runs) {
            Some(next) => run = next,
            None => break,
        }
    }
    if job.options.diagnostics_enabled {
        job.ring.lock().counters.push(worker.diagnostics);
    }
}

// ─── Phase 3: Sequential item application ────────────────────────────────────

// ─── Phase 4: Parallel dispatch ──────────────────────────────────────────────

/// Decode a batch of (non-large) blocks in parallel using rayon.
fn decoded_item_buffers(buffers: &mut Vec<DecodedItems>, active_len: usize) -> &mut [DecodedItems] {
    if buffers.len() < active_len {
        buffers.resize_with(active_len, || {
            DecodedItems::with_capacity(DECODED_ITEMS_CAPACITY)
        });
    }

    for buffer in buffers.iter_mut() {
        buffer.clear();
    }

    &mut buffers[..active_len]
}

/// Where the decode pool's threads wait while there is no job for them.
///
/// rayon's own idle loop yields the processor over thirty times before it
/// parks a thread, and every job it picks up wakes up to two more sleeping
/// threads to do the same. Decode work comes in bursts of a few milliseconds,
/// so its threads would spend more time in that loop than decoding. Instead
/// each pool thread runs [`Self::host`] for the life of the pool: it executes
/// the pool's jobs and parks at once when there are none.
///
/// rayon does not know that these threads are waiting, so a job reaches them
/// only through a permit. Every job for the pool must be spawned with
/// [`spawn_decode_job`].
struct PoolIdle {
    /// One permit per job, posted once the job is queued.
    permits: Mutex<usize>,
    posted: Condvar,
    #[cfg(test)]
    parked: AtomicUsize,
}

static POOL_IDLE: PoolIdle = PoolIdle::new();

impl PoolIdle {
    const fn new() -> Self {
        Self {
            permits: Mutex::new(0),
            posted: Condvar::new(),
            #[cfg(test)]
            parked: AtomicUsize::new(0),
        }
    }

    /// Wake a thread for a job that is already in the pool's queue.
    fn post(&self) {
        *self.permits.lock().unwrap_or_else(PoisonError::into_inner) += 1;
        self.posted.notify_one();
    }

    /// Run the pool's jobs on this pool thread, forever.
    ///
    /// No job is left behind: its permit is posted after it is queued, and
    /// whoever takes a permit looks through the queues afterwards, until they
    /// are empty. A job found without its permit leaves one over, which costs
    /// a later look at empty queues.
    fn host(&self) {
        loop {
            while let Some(rayon::Yield::Executed) = rayon::yield_now() {}
            let mut permits = self.permits.lock().unwrap_or_else(PoisonError::into_inner);
            while *permits == 0 {
                #[cfg(test)]
                self.parked.fetch_add(1, Ordering::Relaxed);
                permits = self
                    .posted
                    .wait(permits)
                    .unwrap_or_else(PoisonError::into_inner);
                #[cfg(test)]
                self.parked.fetch_sub(1, Ordering::Relaxed);
            }
            *permits -= 1;
        }
    }
}

/// Queue `body` on the decode pool and wake a thread for it.
fn spawn_decode_job<'scope>(scope: &rayon::Scope<'scope>, body: impl FnOnce() + Send + 'scope) {
    scope.spawn(move |_| body());
    POOL_IDLE.post();
}

/// Dedicated bounded pool for RAR block decode. Keeps decode fan-out off the
/// shared global pool. Its threads idle in [`PoolIdle`].
fn rar_decode_pool() -> Option<&'static ThreadPool> {
    use std::sync::OnceLock;

    static POOL: OnceLock<Option<rayon::ThreadPool>> = OnceLock::new();
    POOL.get_or_init(|| {
        let threads = rar_decode_threads();
        if threads <= 1 {
            return None;
        }
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .thread_name(|i| format!("unrar-rs-dec-{i}"))
            .build()
            .ok()?;
        // Exactly one per thread, and never returning: the pool is never
        // dropped either.
        pool.spawn_broadcast(|_| POOL_IDLE.host());
        Some(pool)
    })
    .as_ref()
}

/// Threads the decode pool has once it is built; asking does not build it.
fn rar_decode_threads() -> usize {
    use std::sync::OnceLock;

    static THREADS: OnceLock<usize> = OnceLock::new();
    *THREADS.get_or_init(|| {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .min(MAX_PARALLEL_THREADS)
    })
}

/// Workers a round can use: the pool's threads, or fewer under the caller's
/// decode thread cap. The first call builds the pool.
fn rar_decode_worker_count() -> usize {
    #[cfg(test)]
    WORKER_COUNT_REQUESTS.set(WORKER_COUNT_REQUESTS.get() + 1);
    rar_decode_pool()
        .map(ThreadPool::current_num_threads)
        .unwrap_or(0)
        .min(MAX_PARALLEL_THREADS)
        .min(crate::decompress::policy::max_decode_threads())
}

#[cfg(test)]
thread_local! {
    static WORKER_COUNT_REQUESTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CONTROLLER_DISPATCH_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static FAST_READER_SELECTION_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static PADDED_READER_SELECTION_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static STREAMING_BLOCK_FALLBACK_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// What the dispatches of one test used at most.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct DispatchShape {
    /// Worker count the plan and the buffers were sized for.
    workers: usize,
    /// Pool jobs that could run at once.
    jobs: usize,
    buffers: usize,
}

#[cfg(test)]
thread_local! {
    static DISPATCH_SHAPE: std::cell::Cell<DispatchShape> = const {
        std::cell::Cell::new(DispatchShape {
            workers: 0,
            jobs: 0,
            buffers: 0,
        })
    };
}

#[cfg(test)]
fn note_dispatch_shape(workers: usize, jobs: usize, buffers: usize) {
    let seen = DISPATCH_SHAPE.get();
    DISPATCH_SHAPE.set(DispatchShape {
        workers: seen.workers.max(workers),
        jobs: seen.jobs.max(jobs),
        buffers: seen.buffers.max(buffers),
    });
}

#[cfg(test)]
fn note_controller_dispatch() {
    CONTROLLER_DISPATCH_COUNT.set(CONTROLLER_DISPATCH_COUNT.get() + 1);
}

/// Counts entries into the staged paths' mid-block streaming fallback, which
/// only a block that cannot be staged whole is supposed to reach.
#[cfg(test)]
pub(super) fn note_streaming_block_fallback() {
    STREAMING_BLOCK_FALLBACK_COUNT.set(STREAMING_BLOCK_FALLBACK_COUNT.get() + 1);
}

#[cfg(test)]
pub(super) fn reset_streaming_block_fallback_count() {
    STREAMING_BLOCK_FALLBACK_COUNT.set(0);
}

#[cfg(test)]
pub(super) fn streaming_block_fallback_count() -> usize {
    STREAMING_BLOCK_FALLBACK_COUNT.get()
}

/// Worker decode runs on pool threads, so tests that drive the full controller
/// observe fast-reader selections through this process-wide counter; the
/// thread-local above stays for tests that decode on their own thread and
/// assert exact counts in isolation.
#[cfg(test)]
static GLOBAL_FAST_READER_SELECTIONS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
fn note_fast_reader_selection() {
    FAST_READER_SELECTION_COUNT.set(FAST_READER_SELECTION_COUNT.get() + 1);
    GLOBAL_FAST_READER_SELECTIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// Batches streamed behind an earlier one in the same ring, so that workers
/// could decode them before the earlier batch was applied.
///
/// Process-wide for the same reason as [`GLOBAL_FAST_READER_SELECTIONS`]: the
/// controller can be driven from any thread, and a `thread_local!` would read
/// zero from a test thread that did not happen to own the controller.
#[cfg(test)]
static GLOBAL_PIPELINED_DISPATCHES: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
fn note_pipelined_dispatches(count: usize) {
    GLOBAL_PIPELINED_DISPATCHES.fetch_add(count, std::sync::atomic::Ordering::Relaxed);
}

#[cfg(test)]
fn note_padded_reader_selection() {
    PADDED_READER_SELECTION_COUNT.set(PADDED_READER_SELECTION_COUNT.get() + 1);
}

// ─── Public entry point ──────────────────────────────────────────────────────

impl LzDecoder {
    /// Decode the complete blocks of `input` whose headers start before
    /// `header_limit`, and return the input bytes they took.
    ///
    /// All output of one call goes to `writer`, whichever block it comes from.
    /// The chunked volume driver relies on that: it passes only blocks that
    /// belong to the current volume, and switches writers between calls.
    pub(super) fn process_buffered_blocks<W: std::io::Write + ?Sized>(
        &mut self,
        input: &[u8],
        logical_len: usize,
        header_limit: usize,
        unpacked_size: u64,
        output_size: &mut u64,
        writer: &mut W,
    ) -> RarResult<usize> {
        #[cfg(test)]
        let pipelined = !self.per_batch_controller;
        #[cfg(not(test))]
        let pipelined = true;
        let logical_input = input
            .get(..logical_len)
            .ok_or_else(|| RarError::CorruptArchive {
                detail: "RAR5 logical staged input exceeds its padded buffer".into(),
            })?;
        let has_inherited_tables = self.has_current_tables();
        let scanned = phase_diagnostics::measure(Phase::HeaderScan, || {
            scan_complete_blocks(logical_input, header_limit, has_inherited_tables)
        })?;
        if scanned.blocks.is_empty() {
            return Ok(0);
        }

        let processing_result = self.run_block_controller(
            input,
            &scanned.blocks,
            unpacked_size,
            output_size,
            writer,
            pipelined,
        );

        self.block_bits_remaining = 0;
        self.is_last_block = scanned.saw_last_block;
        processing_result?;
        self.flush_filters_and_write(writer)?;
        Ok(scanned.consumed_bytes)
    }

    /// Walk `blocks`, dispatching parallel batches and applying them in order.
    ///
    /// # Round pipelining
    ///
    /// With `pipelined` set, consecutive batches are decoded and applied by
    /// [`Self::stream_batches`] inside a single rayon scope: workers decode
    /// ahead while this thread applies. That is sound because the only
    /// cross-block dependency in the decode direction is Huffman-table state,
    /// which is a function of the staged input: a block uses the tables it
    /// carries, those of the nearest earlier block that carries some, or the
    /// set installed before the scope opened. Nothing the apply phase touches
    /// — window bytes, `dist_cache`, `last_length`, pending filters, writer
    /// flushes — is ever read back by a worker. The staged input is neither
    /// refilled nor compacted until this call returns, so the slice the
    /// in-flight workers hold stays valid for the whole round.
    ///
    /// Batches still delimit what the member observes. The declared size is
    /// tested between batches and not inside one, and a decode failure
    /// surfaces after the blocks before it have been applied, so both
    /// controllers stop at the same block with the same output. A block that
    /// forms no batch with its neighbours, such as one whose tables several
    /// later blocks reuse, is decoded inline by the per-batch controller and
    /// is a ring batch of its own; see [`ring_batch_ends`].
    #[allow(clippy::too_many_arguments)]
    fn run_block_controller<W: std::io::Write + ?Sized>(
        &mut self,
        input: &[u8],
        blocks: &[BlockInfo],
        unpacked_size: u64,
        output_size: &mut u64,
        writer: &mut W,
        pipelined: bool,
    ) -> RarResult<()> {
        // Adaptive staged callers may select inline work for this round.
        // Bypass worker buffers entirely while retaining the same live window.
        if crate::decompress::policy::serial() {
            return phase_diagnostics::measure(Phase::SerialApply, || {
                self.decode_span_inline(input, blocks, unpacked_size, output_size, writer)
            });
        }
        // The environment override was checked at the member boundary.
        //
        // The first request for the count starts the pool's threads. A round
        // that decodes inline whatever the count is does not ask, so a member
        // of one block pays for no thread.
        let worker_count = if self.parallel_mode_exhausted || !can_dispatch(blocks) {
            0
        } else {
            rar_decode_worker_count()
        };
        let mut block_index = 0usize;

        while block_index < blocks.len() {
            if *output_size >= unpacked_size {
                break;
            }
            let span_end = next_span_end(blocks, block_index, blocks.len());
            if blocks[block_index].is_large {
                self.parallel_mode_exhausted = true;
            }
            let dispatches = worker_count > 1 && !self.parallel_mode_exhausted;
            if dispatches && pipelined && can_dispatch(&blocks[block_index..]) {
                block_index = self.stream_batches(
                    input,
                    blocks,
                    block_index,
                    worker_count,
                    unpacked_size,
                    output_size,
                    writer,
                )?;
                continue;
            }
            if dispatches && !pipelined {
                let batch_end =
                    next_controller_batch_end(blocks, block_index, blocks.len(), worker_count);
                if batch_end - block_index >= MIN_PARALLEL_BLOCKS {
                    self.decode_and_apply_static_batch(
                        input,
                        blocks,
                        block_index..batch_end,
                        output_size,
                        writer,
                    )?;
                    block_index = batch_end;
                    continue;
                }
            }
            let inline_end = if !self.parallel_mode_exhausted
                && worker_count > 1
                && span_end - block_index > 2
            {
                block_index + 1
            } else {
                span_end
            };
            phase_diagnostics::measure(Phase::SerialApply, || {
                self.decode_span_inline(
                    input,
                    &blocks[block_index..inline_end],
                    unpacked_size,
                    output_size,
                    writer,
                )
            })?;
            block_index = inline_end;
        }
        Ok(())
    }

    /// Decode the blocks from `start` up to the first large one on the pool,
    /// applying them in order on this thread as they arrive.
    ///
    /// Returns the end of the last batch applied: the end of the stretch, or
    /// earlier when the member's output completed. Blocks decoded beyond that
    /// point are discarded along with any failure in them, exactly as if they
    /// had never been dispatched.
    ///
    /// A batch of one block has the inline decoder's semantics. It stops at
    /// the declared size, and if a worker rejects the block the ring ends and
    /// this thread decodes the block inline: that applies the symbols ahead of
    /// the damage, and does not look past the declared size for any.
    ///
    /// Diagnostics: the scope wall is attributed to [`Phase::WorkerDecode`] and
    /// the inline apply to [`Phase::SerialApply`]. Those two spans overlap by
    /// construction, so their sum exceeds the wall clock; neither is inflated,
    /// but they can not be added up.
    #[allow(clippy::too_many_arguments)]
    fn stream_batches<W: std::io::Write + ?Sized>(
        &mut self,
        input: &[u8],
        blocks: &[BlockInfo],
        start: usize,
        worker_count: usize,
        unpacked_size: u64,
        output_size: &mut u64,
        writer: &mut W,
    ) -> RarResult<usize> {
        let pool = rar_decode_pool().ok_or_else(|| RarError::CorruptArchive {
            detail: "RAR5 parallel controller has no worker pool".into(),
        })?;
        let batch_ends = ring_batch_ends(blocks, start, worker_count);
        let end = batch_ends.last().copied().unwrap_or(start);
        #[cfg(test)]
        {
            note_controller_dispatch();
            note_pipelined_dispatches(batch_ends.len() - 1);
            self.pipelined_dispatches += batch_ends.len() - 1;
        }

        let ring = BlockRing::new(
            start..end,
            std::mem::take(&mut self.parallel_item_buffers),
            worker_count,
            // This thread decodes blocks too, so it is one of the capped ones.
            crate::decompress::policy::max_decode_threads() - 1,
        );
        #[cfg(test)]
        note_dispatch_shape(worker_count, ring.max_active, ring.slots());
        // Returning buffers in quarters keeps the workers fed during a long
        // apply without a hand-off per block.
        let group = (ring.slots() / 4).max(1);
        let inherited_tables = self.current_tables();
        let mut diagnostics = BatchDiagnostics::start(ring.max_active, worker_count);
        let job = BlockJob {
            ring: &ring,
            input,
            blocks,
            inherited_tables: inherited_tables.as_ref(),
            code_length_count: self.code_lengths.len(),
            options: WorkerOptions {
                extra_dist: self.extra_dist,
                diagnostics_enabled: diagnostics.is_enabled(),
            },
        };
        let mut helper = BlockWorker::new(job);
        let mut taken: Vec<DecodedItems> = Vec::with_capacity(group);
        let mut rejected_alone = false;

        let scope_timer = phase_diagnostics::Timer::new(Phase::WorkerDecode);
        let applied = pool.in_place_scope(|scope| -> RarResult<usize> {
            let _stop = StopRing(job.ring);
            let spawn = |count: usize| {
                for _ in 0..count {
                    spawn_decode_job(scope, move || run_ring_worker(job));
                }
            };
            let dispatch_started = job.options.diagnostics_enabled.then(Instant::now);
            spawn(job.ring.max_active);
            if let Some(started) = dispatch_started {
                diagnostics
                    .record_dispatch(started.elapsed().as_nanos().min(u64::MAX as u128) as u64);
            }

            let mut index = start;
            for &batch_end in &batch_ends {
                if *output_size >= unpacked_size {
                    break;
                }
                let alone = batch_end - index < MIN_PARALLEL_BLOCKS;
                let mut decode_limit = if alone {
                    unpacked_size
                } else {
                    self.decode_limit()
                };
                while index < batch_end {
                    let failure = job.ring.take_ready(
                        index,
                        batch_end.min(index + group),
                        &mut taken,
                        &mut helper,
                        spawn,
                    )?;
                    phase_diagnostics::measure(Phase::SerialApply, || {
                        self.apply_block_items(&taken, &mut decode_limit, output_size, writer)
                    })?;
                    if let Some(error) = failure {
                        if alone {
                            rejected_alone = true;
                            return Ok(index);
                        }
                        return Err(error);
                    }
                    index += taken.len();
                }
            }
            Ok(index)
        });
        scope_timer.finish();

        let helper_counters = helper.diagnostics;
        // Both may hold the installed set, which would keep its storage from
        // being reused.
        drop(helper);
        drop(inherited_tables);
        let (mut buffers, counters) = ring.into_parts();
        buffers.append(&mut taken);
        self.parallel_item_buffers = buffers;
        diagnostics.finish(counters.into_iter().chain([helper_counters]));

        let applied = applied?;
        self.install_tables_through(input, &blocks[start..applied])?;
        if !rejected_alone {
            return Ok(applied);
        }
        phase_diagnostics::measure(Phase::SerialApply, || {
            self.decode_span_inline(
                input,
                &blocks[applied..applied + 1],
                unpacked_size,
                output_size,
                writer,
            )
        })?;
        Ok(applied + 1)
    }

    /// Install the table state in force after `applied`, a stretch of blocks
    /// the workers decoded: the tables of the last block that carries any.
    ///
    /// Read again from the input, once per stretch, rather than passed back
    /// with every decoded block.
    fn install_tables_through(&mut self, input: &[u8], applied: &[BlockInfo]) -> RarResult<()> {
        let Some(root) = applied.iter().rev().find(|block| block.table_present) else {
            return Ok(());
        };
        let mut tables = self.take_current_tables();
        let extra_dist = self.extra_dist;
        let prepared = prepare_block(input, root, &mut tables, &mut self.code_lengths, extra_dist);
        self.put_back_tables(tables);
        prepared.map(drop)
    }

    fn has_current_tables(&self) -> bool {
        self.nc_table.is_some()
            && self.dc_table.is_some()
            && self.ldc_table.is_some()
            && self.rc_table.is_some()
    }

    /// Snapshot the installed tables for a batch: four refcount bumps, not four
    /// table copies.
    fn current_tables(&self) -> Option<TableSet> {
        match (
            &self.nc_table,
            &self.dc_table,
            &self.ldc_table,
            &self.rc_table,
        ) {
            (Some(nc), Some(dc), Some(ldc), Some(rc)) => Some(TableSet {
                nc: Arc::clone(nc),
                dc: Arc::clone(dc),
                ldc: Arc::clone(ldc),
                rc: Arc::clone(rc),
            }),
            _ => None,
        }
    }

    fn set_table_state(&mut self, state: WorkerState) {
        if let Some(tables) = state.tables {
            self.install_tables_from(tables);
        }
        self.code_lengths = state.code_lengths;
    }

    /// Move the installed tables out, so that reading the next set can reuse
    /// their storage. [`Self::put_back_tables`] installs what comes of it.
    fn take_current_tables(&mut self) -> Option<TableSet> {
        if !self.has_current_tables() {
            return None;
        }
        Some(TableSet {
            nc: self.nc_table.take()?,
            dc: self.dc_table.take()?,
            ldc: self.ldc_table.take()?,
            rc: self.rc_table.take()?,
        })
    }

    fn put_back_tables(&mut self, tables: Option<TableSet>) {
        if let Some(tables) = tables {
            self.install_tables_from(tables);
        }
    }

    fn install_tables_from(&mut self, tables: TableSet) {
        self.nc_table = Some(tables.nc);
        self.dc_table = Some(tables.dc);
        self.ldc_table = Some(tables.ldc);
        self.rc_table = Some(tables.rc);
    }

    fn decode_span_inline<W: std::io::Write + ?Sized>(
        &mut self,
        input: &[u8],
        span: &[BlockInfo],
        unpacked_size: u64,
        output_size: &mut u64,
        writer: &mut W,
    ) -> RarResult<()> {
        let mut code_lengths = self.code_lengths.clone();
        for source in span {
            if source.is_large {
                self.parallel_mode_exhausted = true;
            }
            let mut tables = self.take_current_tables();
            let prepared = prepare_block(
                input,
                source,
                &mut tables,
                &mut code_lengths,
                self.extra_dist,
            );
            self.put_back_tables(tables);
            let prepared = prepared?;
            self.code_lengths.copy_from_slice(&code_lengths);
            self.decode_block_inline(input, &prepared, unpacked_size, output_size, writer)?;
            if *output_size >= unpacked_size {
                break;
            }
        }
        Ok(())
    }

    /// Decode one batch and apply it, with a barrier in between.
    ///
    /// The non-pipelined controller path. Only tests select it: they hold
    /// [`Self::stream_batches`], which every driver uses, to its results.
    fn decode_and_apply_static_batch<W: std::io::Write + ?Sized>(
        &mut self,
        input: &[u8],
        blocks: &[BlockInfo],
        range: std::ops::Range<usize>,
        output_size: &mut u64,
        writer: &mut W,
    ) -> RarResult<()> {
        let worker_count = rar_decode_worker_count();
        if worker_count <= 1 || range.end - range.start > batch_plan::capacity(worker_count) {
            return Err(RarError::CorruptArchive {
                detail: "RAR5 parallel controller received an invalid dispatch".into(),
            });
        }
        let inherited_tables = self.current_tables();
        let initial_code_lengths = self.code_lengths.clone();
        let mut set = std::mem::take(&mut self.parallel_item_buffers);
        let mut scratch = std::mem::take(&mut self.parallel_batch_scratch);
        #[cfg(test)]
        note_controller_dispatch();
        let result = (|| {
            let active = decoded_item_buffers(&mut set, range.end - range.start);
            let outcome = phase_diagnostics::measure(Phase::WorkerDecode, || {
                parallel_decode_static(
                    input,
                    blocks,
                    range.clone(),
                    inherited_tables.as_ref(),
                    &initial_code_lengths,
                    self.extra_dist,
                    active,
                    &mut scratch,
                )
            })?;
            let apply_end = outcome
                .first_failure
                .as_ref()
                .map_or(range.end, |failure| failure.block_index);
            // Only state from an assignment that finished ahead of the failing
            // block is safe to install.
            let final_state = scratch.take_final_state(outcome.final_state_index);
            let apply_result = phase_diagnostics::measure(Phase::SerialApply, || {
                self.apply_decoded_items_parallel(
                    &active[..apply_end - range.start],
                    output_size,
                    writer,
                )
            });
            if let Some(state) = final_state {
                self.set_table_state(state);
            }
            apply_result?;
            if let Some(failure) = outcome.first_failure {
                return Err(failure.error);
            }
            Ok(())
        })();
        self.parallel_item_buffers = set;
        self.parallel_batch_scratch = scratch;
        result
    }

    /// Decode one block straight into the window.
    ///
    /// When the whole payload plus the fast reader's lookahead guard is present
    /// — always true for the staged padded buffer, and true for every interior
    /// block of an in-memory member — this uses the bounded [`BlockReader`],
    /// whose bit accessors are branch-free loads. It reads the same bits as the
    /// checked reader over the same slice, so the output is identical; the
    /// checked [`BitReader`] remains the fallback for tail blocks.
    fn decode_block_inline<W: std::io::Write + ?Sized>(
        &mut self,
        input: &[u8],
        block: &BlockInfo,
        unpacked_size: u64,
        output_size: &mut u64,
        writer: &mut W,
    ) -> RarResult<()> {
        self.block_bits_remaining = block.payload_bits as i64;
        let byte_offset = block.payload_bit_offset / 8;
        let bit_remainder = block.payload_bit_offset % 8;
        let slice = input
            .get(byte_offset..)
            .ok_or_else(|| RarError::CorruptArchive {
                detail: "RAR5 block data starts beyond the staged input".into(),
            })?;
        let block_end_bits = bit_remainder + block.payload_bits;

        if let Ok(mut reader) = BlockReader::new(slice, bit_remainder, block_end_bits) {
            #[cfg(test)]
            note_fast_reader_selection();
            return self.decode_block(&mut reader, unpacked_size, output_size, writer);
        }

        let mut reader = BitReader::new(slice);
        if bit_remainder > 0 {
            reader.skip_bits(bit_remainder as u32)?;
        }

        self.decode_block(&mut reader, unpacked_size, output_size, writer)
    }

    /// `output_size` is the oracle's `UnpPtr` measured from the file start, so
    /// it counts every byte a match copies into the dictionary. What of it
    /// reaches the caller is the write layer's decision, not this loop's — the
    /// bound comes from `decode_limit`, which the serial loop uses too.
    fn apply_decoded_items_parallel<W: std::io::Write + ?Sized>(
        &mut self,
        all_items: &[DecodedItems],
        output_size: &mut u64,
        writer: &mut W,
    ) -> RarResult<()> {
        let mut decode_limit = self.decode_limit();
        self.apply_block_items(all_items, &mut decode_limit, output_size, writer)
    }

    /// [`Self::apply_decoded_items_parallel`] for part of a batch. The caller
    /// carries `decode_limit` across the parts, so splitting a batch does not
    /// change where the bound is re-derived.
    fn apply_block_items<W: std::io::Write + ?Sized>(
        &mut self,
        all_items: &[DecodedItems],
        decode_limit: &mut u64,
        output_size: &mut u64,
        writer: &mut W,
    ) -> RarResult<()> {
        self.apply_items::<W, true>(all_items, decode_limit, output_size, writer)
    }

    /// The item loop. With `SPANS` it hands every stretch of items that can
    /// reach no stop position to [`Self::replay_span`]; the arms below are the
    /// reference that has to match, and replay what it leaves: items at a flush
    /// border, the declared size or the end of the ring, and filters.
    fn apply_items<W: std::io::Write + ?Sized, const SPANS: bool>(
        &mut self,
        all_items: &[DecodedItems],
        decode_limit: &mut u64,
        output_size: &mut u64,
        writer: &mut W,
    ) -> RarResult<()> {
        for block_items in all_items {
            let mut next = 0usize;
            // Where the next fused run starts in the block's literals.
            let mut literal_pos = 0usize;
            loop {
                if SPANS {
                    next += self.replay_span(
                        block_items,
                        next,
                        &mut literal_pos,
                        *decode_limit,
                        output_size,
                    );
                }
                let Some(item) = block_items.get(next) else {
                    break;
                };
                next += 1;
                if *output_size >= *decode_limit {
                    return Ok(());
                }
                // One comparison per item against the precomputed border, the
                // same gate the serial symbol loop uses, so both engines write
                // at identical output offsets.
                if self.window.total_written() >= self.flush_at {
                    self.flush_stream_output(writer)?;
                }

                // A fused run is replayed as the item of its own it stands for,
                // with the same checks before the match that follows it.
                if let DecodedItem::Match { literals, .. } | DecodedItem::CacheRef { literals, .. } =
                    *item
                    && literals != 0
                {
                    let run = &block_items.literals[literal_pos..][..usize::from(literals)];
                    self.replay_literals(run, *decode_limit, output_size, writer)?;
                    literal_pos += run.len();
                    if *output_size >= *decode_limit {
                        return Ok(());
                    }
                    if self.window.total_written() >= self.flush_at {
                        self.flush_stream_output(writer)?;
                    }
                }

                match *item {
                    DecodedItem::LiteralRun { start, len } => {
                        let run = &block_items.literals[start as usize..][..len as usize];
                        self.replay_literals(run, *decode_limit, output_size, writer)?;
                        literal_pos = start as usize + len as usize;
                    }
                    #[cfg(test)]
                    DecodedItem::Literals { bytes, count } => {
                        let n = count as usize + 1;
                        self.window.put_literal_batch(&bytes, n);
                        *output_size += n as u64;
                    }
                    DecodedItem::Match {
                        length, distance, ..
                    } => {
                        let full_len = length as usize;

                        self.insert_old_dist(distance as usize);

                        self.last_length = full_len;
                        self.replay_match(distance as usize, full_len, output_size, writer)?;
                    }
                    DecodedItem::RepeatPrev => {
                        if self.last_length != 0 {
                            let distance = self.dist_cache[0];
                            let full_len = self.last_length;
                            self.replay_match(distance, full_len, output_size, writer)?;
                        }
                    }
                    DecodedItem::CacheRef {
                        cache_idx, length, ..
                    } => {
                        let idx = cache_idx as usize;
                        let distance = self.promote_old_dist(idx)?;

                        let full_len = length as usize;
                        self.last_length = full_len;
                        self.replay_match(distance, full_len, output_size, writer)?;
                    }
                    DecodedItem::Filter {
                        filter_type,
                        block_start_delta,
                        block_length,
                        channels,
                    } => {
                        // Registration is a queue push, exactly as in the serial
                        // path; only an overflowing queue forces a write.
                        let block_start =
                            self.current_file_base_total + *output_size + block_start_delta;
                        self.register_pending_filter(
                            PendingFilter {
                                filter_type: FilterType::from_code(filter_type),
                                block_start,
                                block_length: block_length as usize,
                                channels,
                            },
                            writer,
                        )?;
                        // Same refresh as the serial loop's filter arm: only a
                        // newly queued block can move the bound.
                        *decode_limit = self.decode_limit();
                    }
                }
            }
        }

        Ok(())
    }

    /// Replay items from `next` on for as long as none of them can reach the
    /// write border, `decode_limit` or the end of the ring, and return how many
    /// were applied, 0 included.
    ///
    /// Below the write border the ring has room for a longest match on top of
    /// everything unflushed ([`LzDecoder::flush_border`]), so nothing in here
    /// can overwrite output that is still to be written.
    #[inline]
    fn replay_span(
        &mut self,
        block: &DecodedItems,
        next: usize,
        literal_pos: &mut usize,
        decode_limit: u64,
        output_size: &mut u64,
    ) -> usize {
        let to_flush = self.flush_at.saturating_sub(self.window.total_written());
        let budget = decode_limit.saturating_sub(*output_size).min(to_flush);
        if budget == 0 {
            return 0;
        }
        if self.window.has_wrapped() {
            self.replay_span_on::<false>(block, next, literal_pos, budget, output_size)
        } else {
            self.replay_span_on::<true>(block, next, literal_pos, budget, output_size)
        }
    }

    fn replay_span_on<const FIRST_LAP: bool>(
        &mut self,
        block: &DecodedItems,
        next: usize,
        literal_pos: &mut usize,
        budget: u64,
        output_size: &mut u64,
    ) -> usize {
        // The whole storage, not the committed part: a rounded copy may load
        // past a run.
        let tape = block.literals.bytes.as_slice();
        let mut at = *literal_pos;
        // The distance cache as a ring: `newest` is the slot, modulo the length,
        // of the last distance, with older ones after it. A new distance is then
        // one store over the oldest instead of moving all four.
        const SLOTS: usize = super::DIST_CACHE_SIZE - 1;
        const { assert!(super::DIST_CACHE_SIZE == 4) };
        let mut cache = self.dist_cache;
        let mut newest = 0usize;
        let mut last_length = self.last_length;
        let mut span = self.window.replay_span::<FIRST_LAP>(budget);

        let ops = &block[next..];
        let mut rest = ops.iter();
        // An item that is refused stays, and has changed nothing.
        let applied = loop {
            let Some(item) = rest.next() else {
                break ops.len();
            };
            let taken = match *item {
                DecodedItem::Match {
                    literals,
                    length,
                    distance,
                } => {
                    let literals = usize::from(literals);
                    let (distance, length) = (distance as usize, length as usize);
                    let taken = span.literals_and_match(tape, at, literals, distance, length);
                    if taken {
                        at += literals;
                        newest = newest.wrapping_sub(1);
                        cache[newest & SLOTS] = distance;
                        last_length = length;
                    }
                    taken
                }
                DecodedItem::CacheRef {
                    cache_idx,
                    literals,
                    length,
                } => {
                    let index = usize::from(cache_idx);
                    let distance = cache[newest.wrapping_add(index) & SLOTS];
                    let (literals, length) = (usize::from(literals), length as usize);
                    let taken = span.literals_and_match(tape, at, literals, distance, length);
                    if taken {
                        at += literals;
                        last_length = length;
                        // Move the distance to the front, the newer ones back.
                        let second = newest.wrapping_add(1) & SLOTS;
                        match index {
                            0 => {}
                            1 => {
                                cache[second] = cache[newest & SLOTS];
                                cache[newest & SLOTS] = distance;
                            }
                            2 => {
                                cache[newest.wrapping_add(2) & SLOTS] = cache[second];
                                cache[second] = cache[newest & SLOTS];
                                cache[newest & SLOTS] = distance;
                            }
                            // The oldest is next to the newest in the ring.
                            _ => newest = newest.wrapping_sub(1),
                        }
                    }
                    taken
                }
                DecodedItem::LiteralRun { start, len } => {
                    let (start, len) = (start as usize, len as usize);
                    let taken = span.literals(tape, start, len);
                    if taken {
                        at = start + len;
                    }
                    taken
                }
                // With no earlier match the length is 0, which is refused.
                DecodedItem::RepeatPrev => {
                    span.literals_and_match(tape, at, 0, cache[newest & SLOTS], last_length)
                }
                _ => false,
            };
            if !taken {
                break ops.len() - rest.len() - 1;
            }
        };

        let written = span.written();
        self.window.commit_replay(written);
        *output_size += written as u64;
        *literal_pos = at;
        self.dist_cache = std::array::from_fn(|age| cache[newest.wrapping_add(age) & SLOTS]);
        self.last_length = last_length;
        applied
    }

    fn replay_literals<W: std::io::Write + ?Sized>(
        &mut self,
        mut bytes: &[u8],
        decode_limit: u64,
        output_size: &mut u64,
        writer: &mut W,
    ) -> RarResult<()> {
        while !bytes.is_empty() && *output_size < decode_limit {
            if self.window.total_written() >= self.flush_at {
                self.flush_stream_output(writer)?;
            }
            let room = literal_run_room(
                self.flush_at,
                self.window.total_written(),
                self.window.total_flushed(),
                self.window.dict_size(),
            );
            if room == 0 {
                return Err(RarError::CorruptArchive {
                    detail: "RAR5 literal replay cannot advance within dictionary window".into(),
                });
            }
            let take = bytes
                .len()
                .min(room)
                .min((decode_limit - *output_size).min(usize::MAX as u64) as usize);
            self.window.put_bytes(&bytes[..take]);
            *output_size += take as u64;
            bytes = &bytes[take..];
        }
        Ok(())
    }

    // Literal replay may enter the soft border's match slack while a filter is
    // incomplete. Bound subsequent copies by retained capacity as well. Splitting
    // an overlapping match preserves its distance and lets completed filters flush
    // before the remaining bytes reuse their dictionary space.
    fn replay_match<W: std::io::Write + ?Sized>(
        &mut self,
        distance: usize,
        mut remaining: usize,
        output_size: &mut u64,
        writer: &mut W,
    ) -> RarResult<()> {
        while remaining != 0 {
            let retained = self
                .window
                .total_written()
                .saturating_sub(self.window.total_flushed());
            let room = (self.window.dict_size() as u64).saturating_sub(retained) as usize;
            if room == 0 {
                return Err(RarError::CorruptArchive {
                    detail: "RAR5 match replay cannot advance within dictionary window".into(),
                });
            }
            let take = remaining.min(room);
            self.window.copy(distance, take)?;
            *output_size += take as u64;
            remaining -= take;
            if remaining != 0 {
                self.flush_stream_output(writer)?;
            }
        }
        Ok(())
    }

    /// Attempt parallel decompression. Returns `None` if the input has too few
    /// blocks to benefit (caller should fall back to single-threaded).
    pub(super) fn try_decompress_parallel<W: std::io::Write>(
        &mut self,
        input: &[u8],
        unpacked_size: u64,
        writer: &mut W,
    ) -> RarResult<Option<u64>> {
        if !parallel_enabled() || rar_decode_threads() <= 1 {
            return Ok(None);
        }

        // Asking for the worker count starts the pool's threads, so that waits
        // until the blocks are known to need them. Without a pool the serial
        // loop decodes the member, up to and including a bad header.
        let has_inherited_tables = self.has_current_tables();
        let scanned = match phase_diagnostics::measure(Phase::HeaderScan, || {
            scan_blocks(input, has_inherited_tables)
        }) {
            Ok(scanned) => scanned,
            Err(_) if rar_decode_worker_count() <= 1 => return Ok(None),
            Err(error) => return Err(error),
        };
        if scanned.blocks.len() < MIN_PARALLEL_BLOCKS {
            return Ok(None);
        }
        if can_dispatch(&scanned.blocks) && rar_decode_worker_count() <= 1 {
            return Ok(None);
        }

        let mut output_size = 0u64;
        // Single writer, one immutable input slice for the whole member: the
        // in-memory path pipelines its batches just like the staged loop.
        let processing_result = self.run_block_controller(
            input,
            &scanned.blocks,
            unpacked_size,
            &mut output_size,
            writer,
            true,
        );

        self.block_bits_remaining = 0;
        self.is_last_block = scanned.saw_last_block;
        processing_result?;
        self.flush_filters_and_write(writer)?;

        Ok(Some(output_size))
    }
}

// The flush border is a soft threshold that reserves room for a whole LZ
// item. A pending filter can keep it behind the write pointer. In that case
// advance one literal, as the serial loop does, then retry the flush. Always
// respect the hard retained-window capacity, even if no flush made progress.
fn literal_run_room(flush_at: u64, written: u64, flushed: u64, dict_size: usize) -> usize {
    let retained = written.saturating_sub(flushed);
    let capacity = (dict_size as u64).saturating_sub(retained);
    flush_at.saturating_sub(written).max(1).min(capacity) as usize
}

#[cfg(test)]
pub(super) mod tests {
    // These tests drive the pre-0.9.0 buffered entry point on purpose: it is
    // still part of the crate's surface until 0.10.0, and holding the decoder
    // to it here is what proves the wrappers stay honest.
    #![allow(deprecated)]
    use super::*;

    fn reset_dispatch_count() {
        CONTROLLER_DISPATCH_COUNT.set(0);
    }

    fn dispatch_count() -> usize {
        CONTROLLER_DISPATCH_COUNT.get()
    }

    fn reset_fast_reader_selection_count() {
        FAST_READER_SELECTION_COUNT.set(0);
        PADDED_READER_SELECTION_COUNT.set(0);
    }

    fn fast_reader_selection_count() -> usize {
        FAST_READER_SELECTION_COUNT.get()
    }

    fn padded_reader_selection_count() -> usize {
        PADDED_READER_SELECTION_COUNT.get()
    }

    fn global_fast_reader_selections() -> usize {
        GLOBAL_FAST_READER_SELECTIONS.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Monotonic, so a concurrently running test can only add to it: every
    /// assertion below is on a delta.
    fn global_pipelined_dispatches() -> usize {
        GLOBAL_PIPELINED_DISPATCHES.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Pack `symbols` MSB-first as fixed-width codes, guarded for the fast
    /// reader. With uniform code lengths the canonical Huffman code of a symbol
    /// is its own index, so a 9-bit code over [`rar7_tables`]'s NC table
    /// decodes back to the symbol that was written.
    fn packed_symbols(symbols: &[u16], code_bits: usize) -> Vec<u8> {
        let total_bits = symbols.len() * code_bits;
        let mut packed = vec![0u8; total_bits.div_ceil(8) + LOOKAHEAD_BYTES];
        let mut cursor = 0usize;
        for &symbol in symbols {
            for offset in (0..code_bits).rev() {
                packed[cursor / 8] |= (((symbol >> offset) & 1) as u8) << (7 - cursor % 8);
                cursor += 1;
            }
        }
        packed
    }

    /// Literal-only blocks wide enough to fill several controller batches at
    /// any pool size, plus the bytes they decode to.
    ///
    /// Every block carries the same number of 9-bit literal codes, so the
    /// blocks are byte aligned and their offsets are exact.
    fn literal_block_stream(block_count: usize) -> (Vec<u8>, Vec<BlockInfo>, Vec<u8>) {
        const SYMBOLS_PER_BLOCK: usize = 8;
        const CODE_BITS: usize = 9;

        let symbols: Vec<u16> = (0..block_count * SYMBOLS_PER_BLOCK)
            .map(|index| (index % 251) as u16)
            .collect();
        let input = packed_symbols(&symbols, CODE_BITS);
        let blocks = (0..block_count)
            .map(|index| {
                test_block(
                    index * SYMBOLS_PER_BLOCK * CODE_BITS,
                    SYMBOLS_PER_BLOCK * CODE_BITS,
                    false,
                )
            })
            .collect();
        let expected = symbols.iter().map(|&symbol| symbol as u8).collect();
        (input, blocks, expected)
    }

    /// Drive one controller run on a decoder of its own.
    ///
    /// The fourth element is that decoder's pipelined-dispatch count, so a
    /// caller asserting on overlaps reads a number only this run produced.
    fn run_controller(
        input: &[u8],
        blocks: &[BlockInfo],
        unpacked_size: u64,
        pipelined: bool,
    ) -> (RarResult<()>, u64, Vec<u8>, usize) {
        let mut decoder = LzDecoder::new(128 * 1024, 1);
        decoder.install_tables_from(rar7_tables());
        let mut output_size = 0u64;
        let mut output = Vec::new();
        let result = decoder.run_block_controller(
            input,
            blocks,
            unpacked_size,
            &mut output_size,
            &mut output,
            pipelined,
        );
        decoder.flush_filters_and_write(&mut output).unwrap();
        (result, output_size, output, decoder.pipelined_dispatches)
    }

    fn plan_assignments(
        blocks: &[BlockInfo],
        start: usize,
        end: usize,
        worker_count: usize,
    ) -> RarResult<Vec<BlockAssignment>> {
        let mut assignments = Vec::new();
        build_assignments(blocks, start, end, worker_count, &mut assignments)?;
        Ok(assignments)
    }

    fn shifted_payload(payload: &[u8], payload_bits: usize, offset: usize) -> Vec<u8> {
        let payload_end = offset + payload_bits;
        let mut shifted = vec![0u8; payload_end.div_ceil(8) + LOOKAHEAD_BYTES];
        for bit in 0..payload_bits {
            let value = (payload[bit / 8] >> (7 - bit % 8)) & 1;
            shifted[(offset + bit) / 8] |= value << (7 - (offset + bit) % 8);
        }
        shifted
    }

    fn rar7_tables() -> TableSet {
        TableSet {
            nc: Arc::new(HuffmanTable::build(&[9u8; 306]).unwrap().into()),
            dc: Arc::new(HuffmanTable::build(&[7u8; 80]).unwrap().into()),
            ldc: Arc::new(HuffmanTable::build(&[4u8; 16]).unwrap()),
            rc: Arc::new(HuffmanTable::build(&[6u8; 44]).unwrap()),
        }
    }

    fn test_block(
        payload_bit_offset: usize,
        payload_bits: usize,
        table_present: bool,
    ) -> BlockInfo {
        BlockInfo {
            payload_bit_offset,
            payload_bits,
            table_present,
            is_large: false,
        }
    }

    #[test]
    fn static_assignments_pack_two_independent_blocks() {
        let blocks = vec![
            test_block(0, 1, true),
            test_block(1, 1, true),
            test_block(2, 1, true),
            test_block(3, 1, true),
        ];
        // Two workers, four independent blocks: two contiguous pairs. Each
        // worker decodes a warm sequential run; measured, that locality beats
        // finer-grained stealing on every profiled workload.
        let assignments = plan_assignments(&blocks, 0, 4, 2).unwrap();
        assert_eq!(
            assignments
                .iter()
                .map(|assignment| (assignment.start, assignment.end))
                .collect::<Vec<_>>(),
            vec![(0, 2), (2, 4)]
        );
        assert!(
            assignments
                .iter()
                .all(|assignment| blocks[assignment.start].table_present)
        );
    }

    /// The uniform fast paths chunk a full round into one contiguous run per
    /// worker, and a round never covers more than [`batch_plan::capacity`]
    /// blocks.
    #[test]
    fn independent_assignments_are_chunked_runs_capped_at_round_capacity() {
        for worker_count in 2..=MAX_PARALLEL_THREADS {
            let capacity = batch_plan::capacity(worker_count);
            for table_present in [true, false] {
                let blocks = vec![test_block(0, 1, table_present); capacity];

                let assignments = plan_assignments(&blocks, 0, capacity, worker_count).unwrap();
                assert_eq!(assignments.len(), worker_count, "workers {worker_count}");
                assert!(
                    assignments
                        .iter()
                        .all(|assignment| assignment.end - assignment.start <= 2)
                );
                assert!(
                    assignments
                        .windows(2)
                        .all(|pair| pair[0].end == pair[1].start)
                );
                assert_eq!(assignments.first().unwrap().start, 0);
                assert_eq!(assignments.last().unwrap().end, capacity);

                // The controller never hands over more than a round's worth,
                // and one block past capacity is rejected rather than split.
                let oversized = vec![test_block(0, 1, table_present); capacity + 1];
                assert!(
                    plan_assignments(&oversized, 0, capacity + 1, worker_count).is_err(),
                    "workers {worker_count}"
                );
            }
        }
    }

    #[test]
    fn static_assignments_keep_short_tableless_span_together() {
        let blocks = vec![
            test_block(0, 1, true),
            test_block(1, 1, false),
            test_block(2, 1, true),
        ];
        let assignments = plan_assignments(&blocks, 0, 3, 2).unwrap();
        assert_eq!(assignments.len(), 2);
        assert_eq!((assignments[0].start, assignments[0].end), (0, 2));
        assert_eq!((assignments[1].start, assignments[1].end), (2, 3));
    }

    #[test]
    fn long_tableless_span_uses_established_tables_in_parallel() {
        let mut blocks = vec![test_block(0, 1, true)];
        blocks.extend((1..7).map(|offset| test_block(offset, 1, false)));

        // The table-defining root is decoded first. Once installed, the
        // inherited-table suffix can be split without reparsing or mutation.
        assert_eq!(next_controller_batch_end(&blocks, 0, blocks.len(), 4), 0);
        assert_eq!(next_controller_batch_end(&blocks, 1, blocks.len(), 4), 7);

        // The six-block suffix shares the installed set and splits into
        // contiguous ≤2-block runs, one per worker at most.
        let assignments = plan_assignments(&blocks, 1, 7, 4).unwrap();
        assert_eq!(assignments.len(), 3);
        assert!(
            assignments
                .iter()
                .all(|assignment| assignment.end - assignment.start <= 2)
        );
        assert!(assignments.iter().all(|assignment| {
            blocks[assignment.start..assignment.end]
                .iter()
                .all(|block| !block.table_present)
        }));

        blocks[4].is_large = true;
        assert_eq!(next_controller_batch_end(&blocks, 1, blocks.len(), 4), 4);
    }

    #[test]
    fn controller_batch_end_caps_workers_and_respects_large_fallback() {
        let mut blocks = vec![test_block(0, 1, true); 20];
        blocks[4].is_large = true;
        assert_eq!(next_controller_batch_end(&blocks, 0, blocks.len(), 3), 4);
        blocks[4].is_large = false;
        assert_eq!(next_controller_batch_end(&blocks, 0, blocks.len(), 3), 6);
        assert_eq!(next_controller_batch_end(&blocks, 0, blocks.len(), 1), 0);
    }

    #[test]
    fn literal_only_huffman_block_uses_one_byte_per_symbol() {
        let symbols = 10_000usize;
        // The existing uniform nine-bit NC table maps zero bits to literal 0.
        let bits = symbols * 9;
        let input = vec![0; bits.div_ceil(8) + LOOKAHEAD_BYTES];
        let block = BlockInfo {
            payload_bit_offset: 0,
            payload_bits: bits,
            table_present: false,
            is_large: false,
        };
        let mut items = DecodedItems::new();
        decode_block_symbols(&input, &block, &rar7_tables(), true, &mut items).unwrap();
        assert_eq!(items.len(), 1, "one operation per literal run");
        assert_eq!(items.literals[..], vec![0; symbols]);
        assert!(items.literals.bytes.capacity() <= symbols.next_power_of_two());
        items.clear();
        assert!(items.literals.is_empty());
        assert!(items.is_empty());
    }

    #[test]
    fn packed_literal_run_crosses_flush_borders_without_expansion() {
        let expected: Vec<_> = (0..300_000).map(|i| (i * 31) as u8).collect();
        let mut items = DecodedItems::new();
        for &byte in &expected {
            items.literals.push(byte);
        }
        items.finish_literals(&mut 0);
        assert_eq!(items.len(), 1);
        let mut decoder = LzDecoder::new(128 * 1024, 0);
        decoder.begin_file_decode(expected.len() as u64);
        let mut output = Vec::new();
        let mut count = 0;
        decoder
            .apply_decoded_items_parallel(&[items], &mut count, &mut output)
            .unwrap();
        decoder.flush_filters_and_write(&mut output).unwrap();
        assert_eq!(output, expected);
        assert_eq!(count, expected.len() as u64);
    }

    #[test]
    fn packed_literal_run_honors_declared_output_limit() {
        let mut items = DecodedItems::new();
        for &byte in b"abcdef" {
            items.literals.push(byte);
        }
        items.finish_literals(&mut 0);
        let mut decoder = LzDecoder::new(128 * 1024, 0);
        decoder.begin_file_decode(3);
        let mut output = Vec::new();
        let mut count = 0;
        decoder
            .apply_decoded_items_parallel(&[items], &mut count, &mut output)
            .unwrap();
        decoder.flush_filters_and_write(&mut output).unwrap();
        assert_eq!(output, b"abc");
        assert_eq!(count, 3);
    }

    #[test]
    fn literal_run_allowance_respects_soft_and_hard_capacity() {
        for written in 0..=128 {
            for flushed in 0..=written {
                for border in [0, written, written + 16] {
                    let room = literal_run_room(border, written, flushed, 128);
                    let free = 128 - (written - flushed) as usize;
                    assert!(room <= free);
                    assert_eq!(room == 0, free == 0);
                    if border <= written && free > 0 {
                        assert_eq!(room, 1, "retry flushing after each literal in the slack");
                    }
                }
            }
        }
        assert_eq!(literal_run_room(0, u64::MAX, u64::MAX - 1, 128), 1);
    }

    #[test]
    fn decoded_item_stays_cache_sized() {
        // The apply loop streams these items, so the u64 distance must not grow
        // the item beyond 16 bytes.
        assert_eq!(std::mem::size_of::<DecodedItem>(), 16);
    }

    #[test]
    fn decode_block_symbols_preserves_rar7_distance_beyond_u32() {
        // Uniform code lengths make canonical codes equal symbol indices:
        // NC len 9 (306 syms), DC len 7 (80 syms, RAR7 DCX), LDC len 4, RC len 6.
        let tables = rar7_tables();

        // Bitstream: NC sym 262 (9 bits) → length slot 0 (len 2, no extra),
        // DC sym 66 (7 bits) → 32 distance bits: 28 high bits = 0 from the
        // stream, low 4 bits from LDC sym 3. distance = (2<<32) + 3 + 1.
        // Packed MSB-first: 100000110 1000010 0^28 0011 = 48 bits.
        let input = [0x83u8, 0x42, 0x00, 0x00, 0x00, 0x03, 0, 0, 0, 0];
        let block = BlockInfo {
            payload_bit_offset: 0,
            payload_bits: 48,
            table_present: false,
            is_large: false,
        };

        reset_fast_reader_selection_count();
        // A large block never takes the padded fallback, so this is the
        // checked-reader reference decode.
        let checked_block = BlockInfo {
            is_large: true,
            ..block.clone()
        };
        let mut checked_items = DecodedItems::new();
        decode_block_symbols(&input, &checked_block, &tables, true, &mut checked_items).unwrap();
        assert_eq!(fast_reader_selection_count(), 0);
        assert_eq!(padded_reader_selection_count(), 0);

        // The same unpadded slice as a normal block: the tail is staged into a
        // guarded scratch instead of falling back to the checked reader.
        let mut padded_items = DecodedItems::new();
        decode_block_symbols(&input, &block, &tables, true, &mut padded_items).unwrap();
        assert_eq!(padded_reader_selection_count(), 1);
        assert_eq!(fast_reader_selection_count(), 1);
        assert_eq!(padded_items.len(), checked_items.len());

        let mut guarded_input = input[..6].to_vec();
        guarded_input.resize(6 + LOOKAHEAD_BYTES, 0);
        let mut items = DecodedItems::new();
        decode_block_symbols(&guarded_input, &block, &tables, true, &mut items).unwrap();
        assert_eq!(fast_reader_selection_count(), 2);
        assert_eq!(padded_reader_selection_count(), 1);

        assert_eq!(items.len(), 1);
        let DecodedItem::Match {
            length, distance, ..
        } = items[0]
        else {
            panic!("expected a match item");
        };
        let expected = (2u64 << 32) + 3 + 1;
        assert!(expected > u32::MAX as u64);
        assert_eq!(
            distance,
            usize::try_from(expected).unwrap_or(usize::MAX) as u64
        );
        // Base length 2, +3 from the distance-based length adjustment.
        assert_eq!(length, 5);

        let DecodedItem::Match {
            length: checked_length,
            distance: checked_distance,
            ..
        } = checked_items[0]
        else {
            panic!("expected a checked-reader match item");
        };
        assert_eq!((length, distance), (checked_length, checked_distance));

        let shifted_input = shifted_payload(&input, 48, 3);
        let shifted_block = BlockInfo {
            payload_bit_offset: 3,
            ..block.clone()
        };
        let mut shifted_items = DecodedItems::new();
        decode_block_symbols(
            &shifted_input,
            &shifted_block,
            &tables,
            true,
            &mut shifted_items,
        )
        .unwrap();
        assert_eq!(fast_reader_selection_count(), 3);
        let DecodedItem::Match {
            length: shifted_length,
            distance: shifted_distance,
            ..
        } = shifted_items[0]
        else {
            panic!("expected an unaligned fast-reader match item");
        };
        assert_eq!((length, distance), (shifted_length, shifted_distance));

        let short_block = BlockInfo {
            payload_bits: 47,
            ..block
        };
        let mut malformed_items = DecodedItems::new();
        let error = decode_block_symbols(
            &guarded_input,
            &short_block,
            &tables,
            true,
            &mut malformed_items,
        )
        .unwrap_err();
        assert!(matches!(error, RarError::CorruptArchive { .. }));
        assert_eq!(fast_reader_selection_count(), 4);
    }

    fn differential_xorshift(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    #[derive(Debug, PartialEq, Eq)]
    enum ItemShape {
        Literals(Vec<u8>),
        Match(u32, u64),
        RepeatPrev,
        CacheRef(u8, u32),
        Filter(u8, u64, u32, u8),
    }

    /// Decoded items reduced to everything the apply phase can observe.
    ///
    /// Compare literal bytes, independent of their offset in recycled storage
    /// and of whether a run is an item of its own.
    fn item_shapes(block: &DecodedItems) -> Vec<ItemShape> {
        let mut shapes = Vec::new();
        let mut literal_pos = 0usize;
        for item in block {
            if let DecodedItem::Match { literals, .. } | DecodedItem::CacheRef { literals, .. } =
                *item
                && literals != 0
            {
                let run = &block.literals[literal_pos..][..usize::from(literals)];
                shapes.push(ItemShape::Literals(run.to_vec()));
                literal_pos += run.len();
            }
            shapes.push(match *item {
                DecodedItem::LiteralRun { start, len } => {
                    assert_eq!(start as usize, literal_pos, "runs are in storage order");
                    literal_pos += len as usize;
                    ItemShape::Literals(block.literals[start as usize..literal_pos].to_vec())
                }
                DecodedItem::Literals { bytes, count } => {
                    ItemShape::Literals(bytes[..=count as usize].to_vec())
                }
                DecodedItem::Match {
                    length, distance, ..
                } => ItemShape::Match(length, distance),
                DecodedItem::RepeatPrev => ItemShape::RepeatPrev,
                DecodedItem::CacheRef {
                    cache_idx, length, ..
                } => ItemShape::CacheRef(cache_idx, length),
                DecodedItem::Filter {
                    filter_type,
                    block_start_delta,
                    block_length,
                    channels,
                } => ItemShape::Filter(filter_type, block_start_delta, block_length, channels),
            });
        }
        assert_eq!(literal_pos, block.literals.len(), "literals left over");
        shapes
    }

    /// The wide loop has to produce the items, the final position and the end
    /// check of the per-symbol loops for any code the tables can carry, wherever
    /// the block ends within a symbol.
    #[test]
    fn rar5_wide_and_per_symbol_loops_agree_on_random_streams() {
        const BLOCK_BYTES: usize = 4096;

        type Outcome = (Result<(), String>, usize, Vec<ItemShape>);
        fn outcome(
            result: RarResult<()>,
            reader: &BlockReader<'_>,
            items: &DecodedItems,
        ) -> Outcome {
            (
                result.map_err(|error| error.to_string()),
                reader.position(),
                item_shapes(items),
            )
        }

        let mut state = 0x1319_8a2e_0370_7344u64;
        let mut seen = [0usize; 5];
        let (mut clean, mut overshot) = (0usize, 0usize);
        // Recycled, as a worker's buffer is, so stale bytes would show.
        let mut wide_items = DecodedItems::new();
        for trial in 0..64usize {
            let extra_dist = trial % 2 == 1;
            let damage = if trial % 6 == 5 { 3 } else { 0 };
            let distances = if extra_dist { 80 } else { 64 };
            let [nc, dc, ldc, rc] = [306, distances, 16, NUM_LENGTH_SLOTS].map(|symbols| {
                let shuffle = symbols != 306 || trial % 3 == 0;
                let lengths =
                    super::super::tests::random_code_lengths(symbols, shuffle, damage, &mut state);
                HuffmanTable::build(&lengths).unwrap()
            });
            let tables = TableSet {
                nc: Arc::new(nc.into()),
                dc: Arc::new(dc.into()),
                ldc: Arc::new(ldc),
                rc: Arc::new(rc),
            };
            let span_tables = SpanTables::build(&tables.nc, &tables.dc, &tables.ldc, &tables.rc);
            // Random up to the end of the guard, as when another block follows.
            let data: Vec<u8> = (0..BLOCK_BYTES + LOOKAHEAD_BYTES)
                .map(|_| (differential_xorshift(&mut state) >> 29) as u8)
                .collect();

            for cut in 0..24usize {
                let start = (differential_xorshift(&mut state) % 8) as usize;
                // Whole blocks, and tiny ones that are all "near the end".
                let end = match cut {
                    0..8 => BLOCK_BYTES * 8 - cut,
                    8..16 => start + cut * 7,
                    _ => start + (differential_xorshift(&mut state) % 30_000) as usize,
                };
                let mut counters = WorkerCounters::new();

                let mut reader = BlockReader::new(&data, start, end).unwrap();
                let mut items = DecodedItems::new();
                let result = decode_block_symbols_inner::<_, false>(
                    &mut reader,
                    end,
                    &tables,
                    extra_dist,
                    &mut items,
                    &mut counters,
                );
                let reference = outcome(result, &reader, &items);

                let mut reader = BlockReader::new(&data, start, end).unwrap();
                let mut items = DecodedItems::new();
                let result = decode_block_symbols_fast_body::<false>(
                    &mut reader,
                    end,
                    &tables,
                    extra_dist,
                    &mut items,
                    &mut counters,
                );
                assert!(
                    outcome(result, &reader, &items) == reference,
                    "trial {trial} cut {cut}: per-symbol loops differ"
                );

                let mut reader = BlockReader::new(&data, start, end).unwrap();
                wide_items.clear();
                let result =
                    decode_block_symbols_wide_body(&mut reader, &span_tables, &mut wide_items);
                assert!(
                    outcome(result, &reader, &wide_items) == reference,
                    "trial {trial} cut {cut}: wide loop differs"
                );

                #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
                if x86_v3::available() {
                    let mut reader = BlockReader::new(&data, start, end).unwrap();
                    wide_items.clear();
                    // SAFETY: `available` proved the clone's feature set.
                    let result = unsafe {
                        x86_v3::decode_block_symbols_wide(
                            &mut reader,
                            &span_tables,
                            &mut wide_items,
                        )
                    };
                    assert!(
                        outcome(result, &reader, &wide_items) == reference,
                        "trial {trial} cut {cut}: v3 wide loop differs"
                    );
                }

                if reference.0.is_ok() {
                    clean += 1;
                } else {
                    overshot += 1;
                }
                for item in &reference.2 {
                    seen[match item {
                        ItemShape::Literals(_) => 0,
                        ItemShape::Match(..) => 1,
                        ItemShape::RepeatPrev => 2,
                        ItemShape::CacheRef(..) => 3,
                        ItemShape::Filter(..) => 4,
                    }] += 1;
                }
            }
        }
        assert!(seen.iter().all(|&count| count > 0), "items seen: {seen:?}");
        assert!(clean > 0 && overshot > 0, "{clean} clean, {overshot} past");
    }

    /// The register-cursor fast loop and the checked `BitReader` fallback must
    /// decode the same bits into the same items.
    ///
    /// Randomized payloads over the uniform RAR7 tables give a realistic mix:
    /// mostly literals — so batches flush both at eight and at a run break —
    /// plus matches with length and distance extra bits, low-distance codes,
    /// cache references, repeats and the occasional filter descriptor.
    #[test]
    fn fast_cursor_and_checked_paths_decode_identical_items() {
        const BLOCKS: usize = 8;
        const BLOCK_BYTES: usize = 256;
        /// Block payload plus a zeroed gap wide enough to be a full guard.
        const STRIDE: usize = BLOCK_BYTES + LOOKAHEAD_BYTES;

        let tables = rar7_tables();
        let mut state = 0x243f_6a88_85a3_08d3u64;
        // Random block payloads separated by zeroed gaps, so everything either
        // engine can reach past a block's logical end is the same zero run
        // whichever guard it was given.
        let mut stream = vec![0u8; BLOCKS * STRIDE + LOOKAHEAD_BYTES];
        for block in 0..BLOCKS {
            for byte in 0..BLOCK_BYTES {
                stream[block * STRIDE + byte] = (differential_xorshift(&mut state) >> 29) as u8;
            }
        }

        let mut total_items = 0usize;
        let mut matches = 0usize;
        let mut non_literals = 0usize;

        for index in 0..BLOCKS {
            let bit_remainder = index % 8;
            let payload_bit_offset = index * STRIDE * 8 + bit_remainder;

            // Walk the logical end down to the largest symbol boundary these
            // bits actually produce. Any other end leaves the final symbol
            // straddling the border, which both engines reject — and then they
            // agree only on failing, which proves much less.
            let mut payload_bits = BLOCK_BYTES * 8 - bit_remainder;
            let mut block = test_block(payload_bit_offset, payload_bits, false);
            let mut items = DecodedItems::new();
            while decode_block_symbols(&stream, &block, &tables, true, &mut items).is_err() {
                assert!(
                    payload_bits > BLOCK_BYTES * 4,
                    "block {index} never landed on a symbol boundary"
                );
                payload_bits -= 1;
                block = test_block(payload_bit_offset, payload_bits, false);
                items.clear();
            }

            reset_fast_reader_selection_count();
            let mut fast = DecodedItems::new();
            decode_block_symbols(&stream, &block, &tables, true, &mut fast).unwrap();
            assert_eq!(
                fast_reader_selection_count(),
                1,
                "block {index} never reached the fast reader"
            );
            assert_eq!(padded_reader_selection_count(), 0);

            // Both x86-64 entry points over the same block: the shipped baseline
            // body and the v3 clone, bypassing the runtime probe so the pair is
            // compared on every capable host regardless of the override knob.
            #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
            if is_x86_feature_detected!("avx2")
                && is_x86_feature_detected!("bmi1")
                && is_x86_feature_detected!("bmi2")
                && is_x86_feature_detected!("lzcnt")
                && is_x86_feature_detected!("popcnt")
            {
                let slice = &stream[payload_bit_offset / 8..];
                let block_end_bits = bit_remainder + payload_bits;
                let mut counters = WorkerCounters::new();

                let mut reader = BlockReader::new(slice, bit_remainder, block_end_bits).unwrap();
                let mut baseline = DecodedItems::new();
                decode_block_symbols_fast_body::<false>(
                    &mut reader,
                    block_end_bits,
                    &tables,
                    true,
                    &mut baseline,
                    &mut counters,
                )
                .unwrap();

                let mut reader = BlockReader::new(slice, bit_remainder, block_end_bits).unwrap();
                let mut v3 = DecodedItems::new();
                // SAFETY: the feature set was detected just above.
                unsafe {
                    x86_v3::decode_block_symbols_fast::<false>(
                        &mut reader,
                        block_end_bits,
                        &tables,
                        true,
                        &mut v3,
                        &mut counters,
                    )
                }
                .unwrap();

                assert_eq!(
                    item_shapes(&v3),
                    item_shapes(&baseline),
                    "block {index}: v3 clone diverged from the baseline body"
                );
            }

            // One byte short of the fast reader's lookahead contract, so its
            // constructor refuses the block; `is_large` then suppresses the
            // padded restage, which is the only route to the checked reader.
            // The checked reader still has 31 readable bytes past the block —
            // far more than the ~100 bits a single symbol can span — and they
            // hold the same content as the fast reader's guard.
            let block_end_bits = bit_remainder + payload_bits;
            let byte_offset = payload_bit_offset / 8;
            let guard_start = block_end_bits.div_ceil(8);
            let truncated = &stream[..byte_offset + guard_start + LOOKAHEAD_BYTES - 1];
            let checked_block = BlockInfo {
                is_large: true,
                ..block.clone()
            };
            reset_fast_reader_selection_count();
            let mut checked = DecodedItems::new();
            decode_block_symbols(truncated, &checked_block, &tables, true, &mut checked).unwrap();
            assert_eq!(
                fast_reader_selection_count(),
                0,
                "block {index} stayed on the fast reader"
            );
            assert_eq!(padded_reader_selection_count(), 0);

            let fast_shapes = item_shapes(&fast);
            let checked_shapes = item_shapes(&checked);
            assert_eq!(fast_shapes, checked_shapes, "block {index}");

            // The diagnostics instantiation of the fast loop decodes the same
            // items and counts one Huffman classification per decoded symbol.
            let mut counters = WorkerCounters::new();
            let mut padded = Vec::new();
            let mut diagnostic = DecodedItems::new();
            decode_block_symbols_counted(
                &stream,
                &block,
                &tables,
                true,
                true,
                &mut diagnostic,
                &mut counters,
                &mut padded,
            )
            .unwrap();
            assert_eq!(
                item_shapes(&diagnostic),
                fast_shapes,
                "block {index} under diagnostics"
            );

            assert!(!fast.is_empty(), "block {index} decoded nothing");
            total_items += fast_shapes.len();
            for shape in &fast_shapes {
                match shape {
                    ItemShape::Literals(_) => {}
                    ItemShape::Match(..) => {
                        matches += 1;
                        non_literals += 1;
                    }
                    _ => non_literals += 1,
                }
            }
        }

        assert!(total_items > 200, "only {total_items} items decoded");
        assert!(matches > 0, "randomized stream produced no matches");
        assert!(
            non_literals > matches,
            "randomized stream produced no repeats or cache references"
        );
    }

    #[test]
    fn serial_archive_policy_disables_parallel_controller_locally() {
        let before = parallel_enabled();
        {
            let _scope = crate::DecodeMode::Serial.enter();
            assert!(!parallel_enabled());
            {
                let _nested = crate::DecodeMode::Auto.enter();
                assert_eq!(parallel_enabled(), before);
            }
            assert!(!parallel_enabled());
        }
        assert_eq!(parallel_enabled(), before);
    }

    #[test]
    fn parallel_enabled_defaults_on() {
        assert!(parallel_enabled_from_disable_env(None));
    }

    #[test]
    fn parallel_disable_env_turns_off_parallel_path() {
        assert!(!parallel_enabled_from_disable_env(Some(
            std::ffi::OsStr::new("1")
        )));
    }

    #[test]
    fn decoded_item_buffers_reuse_allocations() {
        let mut buffers = Vec::new();
        let first_ptr = {
            let active = decoded_item_buffers(&mut buffers, 2);
            active[0].push(DecodedItem::RepeatPrev);
            active[0].as_ptr()
        };

        let active = decoded_item_buffers(&mut buffers, 2);
        assert_eq!(active.len(), 2);
        assert!(active[0].is_empty());
        assert!(active[0].capacity() >= DECODED_ITEMS_CAPACITY);
        assert_eq!(active[0].as_ptr(), first_ptr);
    }

    #[test]
    fn parallel_apply_keeps_filter_until_future_bytes_arrive() {
        let mut decoder = LzDecoder::new(128 * 1024, 0);
        let mut output_size = 0u64;
        let mut out = Vec::new();
        let all_items = vec![
            vec![
                DecodedItem::Filter {
                    filter_type: 7,
                    block_start_delta: 0,
                    block_length: 1,
                    channels: 0,
                },
                DecodedItem::Literals {
                    bytes: [b'X', 0, 0, 0, 0, 0, 0, 0],
                    count: 0,
                },
            ]
            .into(),
        ];

        decoder
            .apply_decoded_items_parallel(&all_items, &mut output_size, &mut out)
            .unwrap();

        // Registration queues only: the filter is still pending and no byte has
        // been written, because the write border is far ahead.
        assert_eq!(output_size, 1);
        assert!(out.is_empty());
        assert_eq!(decoder.pending_filters.len(), 1);

        // The member-end flush retires it and suppresses its block.
        decoder.flush_filters_and_write(&mut out).unwrap();

        assert!(out.is_empty());
        assert!(decoder.pending_filters.is_empty());
        assert_eq!(decoder.current_file_written_size, 1);
    }

    #[test]
    fn parallel_apply_writes_at_the_border_not_per_item_or_per_block() {
        struct CountingWriter {
            writes: usize,
            bytes: usize,
        }

        impl std::io::Write for CountingWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.writes += 1;
                self.bytes += buf.len();
                Ok(buf.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let dict_size = 256 * 1024;
        let mut decoder = LzDecoder::new(dict_size, 0);
        let mut writer = CountingWriter {
            writes: 0,
            bytes: 0,
        };
        let mut output_size = 0u64;

        // 64 "blocks" of 512 literal items each: 8 bytes per item.
        let blocks: Vec<DecodedItems> = (0..64)
            .map(|_| {
                vec![
                    DecodedItem::Literals {
                        bytes: [0xA5; 8],
                        count: 7,
                    };
                    512
                ]
                .into()
            })
            .collect();
        let produced = 64 * 512 * 8;

        decoder
            .apply_decoded_items_parallel(&blocks, &mut output_size, &mut writer)
            .unwrap();
        decoder.flush_filters_and_write(&mut writer).unwrap();

        assert_eq!(output_size, produced);
        assert_eq!(writer.bytes as u64, produced);
        let border_span = dict_size as u64 - super::super::MAX_INCREMENTAL_LZ_MATCH;
        let border_crossings = produced.div_ceil(border_span) as usize + 1;
        assert!(
            writer.writes <= border_crossings * 2,
            "expected at most {} writes, saw {}",
            border_crossings * 2,
            writer.writes
        );
        // Per-block cadence would have been at least one write per block.
        assert!(writer.writes < blocks.len(), "saw {} writes", writer.writes);
    }

    #[test]
    fn parallel_filter_offsets_include_current_file_base_total() {
        let mut decoder = LzDecoder::new(128 * 1024, 0);
        decoder.current_file_base_total = 1_000;
        let mut output_size = 7u64;
        let mut out = Vec::new();
        let all_items = vec![
            vec![DecodedItem::Filter {
                filter_type: 1,
                block_start_delta: 5,
                block_length: 4,
                channels: 0,
            }]
            .into(),
        ];

        decoder
            .apply_decoded_items_parallel(&all_items, &mut output_size, &mut out)
            .unwrap();

        assert!(out.is_empty());
        assert_eq!(decoder.pending_filters.len(), 1);
        assert_eq!(
            decoder.pending_filters[0].block_start,
            decoder.current_file_base_total + output_size + 5
        );
    }

    #[test]
    fn match_variants_finish_a_retained_filter_before_reusing_window_space() {
        for item in [
            DecodedItem::Match {
                literals: 0,
                length: 8,
                distance: 1,
            },
            DecodedItem::RepeatPrev,
            DecodedItem::CacheRef {
                cache_idx: 0,
                literals: 0,
                length: 8,
            },
        ] {
            let mut decoder = LzDecoder::new(128 * 1024, 0);
            let size = decoder.window.dict_size();
            decoder.begin_file_decode((size + 6) as u64);
            let mut out = Vec::new();
            decoder
                .register_pending_filter(
                    PendingFilter {
                        filter_type: FilterType::E8,
                        block_start: 0,
                        block_length: size,
                        channels: 0,
                    },
                    &mut out,
                )
                .unwrap();
            decoder.window.put_bytes(&vec![b'A'; size - 2]);
            decoder.dist_cache[0] = 1;
            decoder.last_length = 8;
            let mut count = (size - 2) as u64;
            decoder
                .apply_decoded_items_parallel(&[vec![item].into()], &mut count, &mut out)
                .unwrap();
            decoder.flush_filters_and_write(&mut out).unwrap();
            assert_eq!(out, vec![b'A'; size + 6]);
            assert_eq!(count, (size + 6) as u64);
            assert!(decoder.pending_filters.is_empty());
        }
    }

    /// One operation of a random stream, with the literal runs unfused.
    enum StreamOp {
        Literals(Vec<u8>),
        Item(DecodedItem),
    }

    /// Pack a stream as the workers do, or with every run an item of its own.
    fn pack_ops(ops: &[StreamOp], fuse: bool) -> DecodedItems {
        let mut items = DecodedItems::new();
        let mut start = 0usize;
        for op in ops {
            let mut item = match op {
                StreamOp::Literals(bytes) => {
                    for &byte in bytes {
                        items.literals.push(byte);
                    }
                    continue;
                }
                StreamOp::Item(item) => *item,
            };
            match &mut item {
                DecodedItem::Match { literals, .. } | DecodedItem::CacheRef { literals, .. }
                    if fuse =>
                {
                    *literals = items.fuse_literals(&mut start);
                }
                _ => items.finish_literals(&mut start),
            }
            items.push(item);
        }
        items.finish_literals(&mut start);
        items
    }

    fn random_ops(state: &mut u64, dict_size: usize, position: &mut usize) -> Vec<StreamOp> {
        let mut below = |bound: usize| (differential_xorshift(state) >> 11) as usize % bound;
        let mut ops = Vec::new();
        for _ in 0..below(400) {
            let kind = below(100);
            if below(2) == 0 {
                let count = match below(200) {
                    0 => 1 + below(70_000),
                    1..=20 => 17 + below(120),
                    _ => 1 + below(17),
                };
                ops.push(StreamOp::Literals(
                    (0..count).map(|_| below(256) as u8).collect(),
                ));
                *position += count;
            }
            let length = match below(60) {
                0 => 0x1004,
                1..=6 => 2 + below(0x1002),
                7..=20 => 2 + below(70),
                _ => 2 + below(16),
            } as u32;
            let history = (*position).clamp(1, dict_size);
            let distance = match below(300) {
                0 => dict_size + 1 + below(4),
                1 => usize::MAX / 3,
                // Around everything written so far, where the ring is empty.
                2 => (*position + below(4)).max(1),
                3..=20 => dict_size - below(40),
                21..=140 => 1 + below(40).min(history - 1),
                _ => 1 + below(history),
            } as u64;
            ops.push(StreamOp::Item(match kind {
                0..=69 => DecodedItem::Match {
                    literals: 0,
                    length,
                    distance,
                },
                70..=91 => DecodedItem::CacheRef {
                    cache_idx: below(4) as u8,
                    literals: 0,
                    length,
                },
                92..=98 => DecodedItem::RepeatPrev,
                _ => {
                    let filter_type = below(5) as u8;
                    DecodedItem::Filter {
                        filter_type,
                        block_start_delta: below(3_000) as u64,
                        block_length: match below(4) {
                            0 => below(dict_size + 10),
                            _ => below(20_000),
                        } as u32,
                        channels: if filter_type == 0 {
                            1 + below(32) as u8
                        } else {
                            0
                        },
                    }
                }
            }));
            // Close enough to aim distances with; repeats are not tracked.
            *position += length as usize;
        }
        ops
    }

    /// Replaying spans of fused items has to leave the output, the size of
    /// every write, the errors and the decoder where replaying one unfused item
    /// at a time through the window's own copies does, on every lap of the ring
    /// and over a window that still holds another member's bytes.
    #[test]
    fn span_replay_matches_item_replay_on_random_streams() {
        #[derive(Default)]
        struct Sink {
            bytes: Vec<u8>,
            writes: Vec<usize>,
        }
        impl std::io::Write for Sink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.bytes.extend_from_slice(buf);
                self.writes.push(buf.len());
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let mut state = 0xa409_3822_299f_31d0u64;
        let (mut wrapped, mut clamped, mut spans_applied) = (0usize, 0usize, 0usize);
        for trial in 0..48usize {
            // One ring too small to lend a span, and three it wraps often.
            let dict_size = [4096usize, 6000, 16 * 1024, 128 * 1024][trial % 4];
            let mut spans = LzDecoder::new(dict_size, 1);
            let mut items = LzDecoder::new(dict_size, 1);
            for decoder in [&mut spans, &mut items] {
                decoder.window.put_bytes(&vec![0xEE; dict_size]);
                decoder.prepare_reuse(dict_size, 1).unwrap();
            }

            for member in 0..3usize {
                let mut position = spans.window.total_written() as usize;
                let blocks: Vec<Vec<StreamOp>> = (0..6)
                    .map(|_| random_ops(&mut state, dict_size, &mut position))
                    .collect();
                let fused: Vec<_> = blocks.iter().map(|ops| pack_ops(ops, true)).collect();
                let unfused: Vec<_> = blocks.iter().map(|ops| pack_ops(ops, false)).collect();
                let declared = if member == 1 {
                    differential_xorshift(&mut state) % 60_000
                } else {
                    u64::MAX
                };
                spans.begin_file_decode(declared);
                items.begin_file_decode(declared);

                let (mut span_out, mut item_out) = (Sink::default(), Sink::default());
                let (mut span_size, mut item_size) = (0u64, 0u64);
                let (mut span_limit, mut item_limit) = (spans.decode_limit(), items.decode_limit());
                for (fused, unfused) in fused.iter().zip(&unfused) {
                    let context = format!("trial {trial} member {member}");
                    let spanned = spans.apply_block_items(
                        std::slice::from_ref(fused),
                        &mut span_limit,
                        &mut span_size,
                        &mut span_out,
                    );
                    let itemised = items.apply_items::<_, false>(
                        std::slice::from_ref(unfused),
                        &mut item_limit,
                        &mut item_size,
                        &mut item_out,
                    );
                    assert_eq!(
                        spanned.as_ref().map_err(ToString::to_string),
                        itemised.as_ref().map_err(ToString::to_string),
                        "{context}"
                    );
                    assert_eq!(span_size, item_size, "{context}");
                    assert_eq!(span_limit, item_limit, "{context}");
                    assert_eq!(spans.dist_cache, items.dist_cache, "{context}");
                    assert_eq!(spans.last_length, items.last_length, "{context}");
                    assert_eq!(spans.flush_at, items.flush_at, "{context}");
                    assert_eq!(
                        spans.window.position(),
                        items.window.position(),
                        "{context}"
                    );
                    if spanned.is_err() {
                        break;
                    }
                }
                clamped += usize::from(span_size >= declared);
                let flushed = (
                    spans
                        .flush_filters_and_write(&mut span_out)
                        .map_err(|error| error.to_string()),
                    items
                        .flush_filters_and_write(&mut item_out)
                        .map_err(|error| error.to_string()),
                );
                assert_eq!(flushed.0, flushed.1, "trial {trial} member {member}");
                assert!(
                    span_out.bytes == item_out.bytes,
                    "trial {trial} member {member}: output differs"
                );
                assert_eq!(
                    span_out.writes, item_out.writes,
                    "trial {trial} member {member}"
                );
                // All the history a later match could still read.
                let total = spans.window.total_written();
                let history = total.min(dict_size as u64);
                assert!(
                    spans.window.copy_output(total - history, history as usize)
                        == items.window.copy_output(total - history, history as usize),
                    "trial {trial} member {member}: history differs"
                );
                wrapped += usize::from(spans.window.has_wrapped());
            }

            // The comparison proves nothing if the span loop never ran.
            let mut probe = LzDecoder::new(dict_size, 1);
            probe.begin_file_decode(u64::MAX);
            let block = pack_ops(&[StreamOp::Literals(vec![7; 9])], true);
            spans_applied += probe.replay_span(&block, 0, &mut 0, u64::MAX, &mut 0);
        }
        assert!(
            wrapped > 0 && clamped > 0,
            "{wrapped} wrapped, {clamped} clamped"
        );
        assert_eq!(spans_applied, 36, "every ring but the smallest lends spans");
    }

    #[test]
    fn decoded_match_flushes_before_crossing_write_border() {
        let mut decoder = LzDecoder::new(8, 0);
        decoder.window.put_bytes(b"abcdef");
        let mut output_size = 6;
        let mut out = Vec::new();

        decoder
            .apply_decoded_items_parallel(
                &[vec![DecodedItem::Match {
                    literals: 0,
                    length: 3,
                    distance: 1,
                }]
                .into()],
                &mut output_size,
                &mut out,
            )
            .unwrap();

        assert_eq!(out, b"abcdef");
        assert_eq!(decoder.window.total_flushed(), 6);
        assert_eq!(output_size, 9);
    }

    #[test]
    fn inline_match_flushes_before_crossing_write_border() {
        let mut decoder = LzDecoder::new(8, 0);
        let tables = rar7_tables();
        decoder.install_tables_from(tables.clone());
        decoder.window.put_bytes(b"abcdef");
        let block = BlockInfo {
            payload_bit_offset: 0,
            payload_bits: 16,
            table_present: false,
            is_large: false,
        };
        let mut output_size = 6;
        let mut out = Vec::new();

        decoder
            .decode_block_inline(&[0x83, 0x80], &block, 9, &mut output_size, &mut out)
            .unwrap();

        assert_eq!(out, b"abcdef");
        assert_eq!(decoder.window.total_flushed(), 6);
        assert_eq!(output_size, 9);
    }

    #[test]
    fn controller_batch_end_stops_before_large_block() {
        let blocks = vec![
            BlockInfo {
                payload_bit_offset: 0,
                payload_bits: 1,
                table_present: true,
                is_large: false,
            },
            BlockInfo {
                payload_bit_offset: 1,
                payload_bits: 1,
                table_present: true,
                is_large: false,
            },
            BlockInfo {
                payload_bit_offset: 2,
                payload_bits: 1,
                table_present: true,
                is_large: true,
            },
            BlockInfo {
                payload_bit_offset: 3,
                payload_bits: 1,
                table_present: true,
                is_large: false,
            },
        ];

        assert_eq!(next_controller_batch_end(&blocks, 0, 4, 4), 2);
        assert_eq!(next_controller_batch_end(&blocks, 3, 4, 4), 4);
    }

    #[test]
    fn inline_span_makes_a_nonleading_large_block_file_sticky() {
        let mut decoder = LzDecoder::new(128 * 1024, 1);
        decoder.install_tables_from(rar7_tables());
        let mut blocks = vec![test_block(0, 0, false), test_block(0, 0, false)];
        blocks[1].is_large = true;
        let mut output_size = 0;
        let mut output = Vec::new();

        decoder
            .decode_span_inline(&[], &blocks, 1, &mut output_size, &mut output)
            .unwrap();

        assert!(decoder.parallel_mode_exhausted);
    }

    #[test]
    fn tableless_block_inherits_worker_table_state() {
        let mut tables = Some(rar7_tables());
        let before = tables.as_ref().map(std::ptr::from_ref);
        let source = test_block(0, 0, false);
        let mut code_lengths = vec![0u8; 484];
        let prepared = prepare_block(&[], &source, &mut tables, &mut code_lengths, false).unwrap();
        assert!(!prepared.table_present);
        assert_eq!(prepared.payload_bits, 0);
        assert_eq!(before, tables.as_ref().map(std::ptr::from_ref));
    }

    #[test]
    fn table_present_blocks_are_independent_length_table_roots() {
        let blocks = vec![test_block(0, 1, true), test_block(1, 1, true)];
        let assignments = plan_assignments(&blocks, 0, blocks.len(), 2).unwrap();
        assert_eq!(assignments.len(), 2);
        assert_eq!((assignments[0].start, assignments[0].end), (0, 1));
        assert_eq!((assignments[1].start, assignments[1].end), (1, 2));
        assert!(blocks.iter().all(|block| block.table_present));
    }

    #[test]
    fn worker_stops_its_assignment_at_the_first_failure() {
        let input = [0x83u8, 0x42, 0x00, 0x00, 0x00, 0x03, 0, 0, 0, 0];
        let blocks = vec![
            test_block((input.len() + 1) * 8, 1, true),
            test_block(0, 48, false),
        ];
        let mut items = vec![DecodedItems::new(), DecodedItems::new()];
        let result = decode_worker_assignment(
            &input,
            &blocks,
            Batch { start: 0, end: 2 },
            Some(rar7_tables()),
            &[0u8; 484],
            WorkerOptions {
                extra_dist: true,
                diagnostics_enabled: false,
            },
            &mut items,
        );

        // The controller applies nothing at or past the failing block and never
        // installs this assignment's state, so decoding on is wasted work.
        assert_eq!(result.failure.unwrap().block_index, 0);
        assert!(items[1].is_empty());
    }

    /// Four bits of code length for each symbol of the bootstrap code.
    fn bootstrap_lengths(present: &[usize]) -> Vec<u8> {
        let mut input = vec![0u8; huffman::HUFF_BC / 2];
        for &symbol in present {
            input[symbol / 2] |= if symbol.is_multiple_of(2) { 0x10 } else { 0x01 };
        }
        input
    }

    #[test]
    fn worker_leaves_no_partial_table_state_behind_a_rejected_block() {
        // All-zero lengths are a full (degenerate) table read.
        let too_long = vec![0u8; 2048];
        let truncated = vec![0u8; huffman::HUFF_BC / 2 + 4];
        // Codes 0 and 1 stand for length 0 and for "repeat the last one".
        let mut bad_repeat = bootstrap_lengths(&[0, 16]);
        bad_repeat.resize(2048, 0xff);

        let lookups = |set: &TableSet| -> Vec<(u16, u32)> {
            (0..1u32 << 15)
                .flat_map(|bits| {
                    let bits = bits << 1;
                    [
                        set.nc.lookup(bits),
                        set.dc.lookup(bits),
                        set.ldc.lookup(bits),
                        set.rc.lookup(bits),
                    ]
                })
                .collect()
        };
        for (input, payload_bits, expected) in [
            (&too_long, 1, "exceed block payload"),
            (&truncated, 1 << 14, "cannot skip"),
            (&bad_repeat, 1 << 14, "repeat used at index zero"),
        ] {
            let source = test_block(0, payload_bits, true);
            let mut tables = Some(rar7_tables());
            // What the block is refused with when there is nothing to reuse.
            let first = prepare_block(input, &source, &mut None, &mut [0u8; 484], true)
                .err()
                .unwrap();
            assert!(first.to_string().contains(expected), "{first}");

            let before = tables.as_ref().map(|set| Arc::as_ptr(&set.nc));
            let looked_up = lookups(tables.as_ref().unwrap());
            let error = prepare_block(input, &source, &mut tables, &mut [0u8; 484], true)
                .err()
                .unwrap();

            assert!(matches!(error, RarError::CorruptArchive { .. }));
            assert_eq!(error.to_string(), first.to_string());
            let after = tables.as_ref().unwrap();
            assert_eq!(before, Some(Arc::as_ptr(&after.nc)));
            assert!(lookups(after) == looked_up, "{expected}");
        }
    }

    #[test]
    fn table_storage_is_reused_unless_something_else_holds_it() {
        // Every length zero: a table without codes.
        let input = vec![0u8; 2048];
        let source = test_block(0, 1 << 14, true);
        let mut code_lengths = vec![0u8; 484];
        let mut tables = Some(rar7_tables());
        let storage = Arc::as_ptr(&tables.as_ref().unwrap().nc);

        prepare_block(&input, &source, &mut tables, &mut code_lengths, true).unwrap();
        let held = tables.clone().unwrap();
        assert_eq!(Arc::as_ptr(&held.nc), storage);
        assert_eq!(held.nc.max_length(), 0);

        // Now shared, so the next block's tables go elsewhere.
        let mut one_code = bootstrap_lengths(&[0, 1]);
        one_code.resize(2048, 0xff);
        prepare_block(&one_code, &source, &mut tables, &mut code_lengths, true).unwrap();
        let after = tables.as_ref().unwrap();
        assert_ne!(Arc::as_ptr(&after.nc), storage);
        assert_eq!(after.nc.max_length(), 1);
        assert_eq!(held.nc.max_length(), 0);
    }

    #[test]
    fn controller_applies_only_the_successful_prefix_before_failure() {
        if rar_decode_worker_count() <= 1 {
            return;
        }

        let mut input = vec![0x20, 0x80];
        input.resize(input.len() + LOOKAHEAD_BYTES, 0);
        let blocks = vec![
            test_block(0, 9, false),
            test_block((input.len() + 1) * 8, 9, false),
        ];
        let mut decoder = LzDecoder::new(128 * 1024, 1);
        decoder.install_tables_from(rar7_tables());
        let mut output_size = 0;
        let mut output = Vec::new();

        let error = decoder
            .decode_and_apply_static_batch(
                &input,
                &blocks,
                0..blocks.len(),
                &mut output_size,
                &mut output,
            )
            .unwrap_err();

        assert!(matches!(error, RarError::CorruptArchive { .. }));
        assert_eq!(output_size, 1);
        decoder.flush_filters_and_write(&mut output).unwrap();
        assert_eq!(output, b"A");
    }

    #[test]
    fn worker_failure_returns_after_all_scoped_jobs_join() {
        let worker_count = rar_decode_worker_count();
        if worker_count <= 1 {
            return;
        }
        let blocks = vec![test_block(0, 0, true); 4];
        let mut items = (0..4)
            .map(|_| DecodedItems::new())
            .collect::<Vec<DecodedItems>>();
        let mut scratch = BatchScratch::default();
        // A uniform span is planned as at most one contiguous run per worker,
        // so the assignment count follows the pool width, not the block count:
        // four blocks are four assignments only from four workers up, and two
        // assignments on a narrower pool. Derive it rather than restate it —
        // hosts with fewer than four cores are otherwise a false failure.
        let mut planned = Vec::new();
        batch_plan::plan_batches_into(0, blocks.len(), worker_count, &mut planned);
        let result = parallel_decode_static(
            &[],
            &blocks,
            0..blocks.len(),
            None,
            &[0u8; 484],
            false,
            &mut items,
            &mut scratch,
        );
        let outcome = result.unwrap();
        assert_eq!(scratch.results.len(), planned.len());
        // Whatever the width, the first assignment starts at block 0 and fails
        // there, so the reduced failure is the same on every pool.
        assert_eq!(outcome.first_failure.unwrap().block_index, 0);
        // Failing at the first block leaves no assignment safe to install.
        assert_eq!(outcome.final_state_index, None);

        let input = [0x83u8, 0x42, 0x00, 0x00, 0x00, 0x03, 0, 0, 0, 0];
        let valid_blocks = vec![test_block(0, 48, false); 2];
        let tables = rar7_tables();
        let outcome = parallel_decode_static(
            &input,
            &valid_blocks,
            0..valid_blocks.len(),
            Some(&tables),
            &[0u8; 484],
            true,
            &mut items[..valid_blocks.len()],
            &mut scratch,
        )
        .unwrap();
        assert_eq!(scratch.results.len(), 2);
        assert!(outcome.first_failure.is_none());
        assert_eq!(outcome.final_state_index, Some(1));
        assert!(
            items[..valid_blocks.len()]
                .iter()
                .all(|buffer| !buffer.is_empty())
        );
        // The scratch is reusable: both batches ran through the same buffers.
        assert!(scratch.assignments.capacity() >= 2);
    }

    #[test]
    fn adaptive_rounds_switch_engines_without_restarting_the_window() {
        let per_round = batch_plan::capacity(MAX_PARALLEL_THREADS) * 2;
        let (input, blocks, expected) = literal_block_stream(per_round * 4);
        let mut decoder = LzDecoder::new(128 * 1024, 1);
        decoder.install_tables_from(rar7_tables());
        let mut output_size = 0;
        let mut output = Vec::new();
        let mut feedback = super::super::adaptive::AdaptiveDecode::default();
        let bytes = 1024 * 1024;
        feedback.observe_inline(bytes, std::time::Duration::from_millis(10));
        for (round, blocks) in blocks.chunks(per_round).enumerate() {
            feedback.observe_input(
                bytes,
                std::time::Duration::from_millis(if round % 2 == 0 { 100 } else { 1 }),
            );
            let parallel = feedback.use_parallel(bytes);
            assert_eq!(parallel, round % 2 == 1);
            // This decoder's own count, not the process-wide one: the exact
            // comparison below has to read state no other test can move.
            let before = decoder.pipelined_dispatches;
            {
                let _inline = (!parallel).then(|| crate::DecodeMode::Serial.enter());
                decoder
                    .run_block_controller(
                        &input,
                        blocks,
                        expected.len() as u64,
                        &mut output_size,
                        &mut output,
                        true,
                    )
                    .unwrap();
            }
            if !parallel {
                assert_eq!(decoder.pipelined_dispatches, before);
            } else if rar_decode_worker_count() > 1 {
                assert!(decoder.pipelined_dispatches > before);
            }
        }
        decoder.flush_filters_and_write(&mut output).unwrap();
        assert_eq!(output_size, expected.len() as u64);
        assert_eq!(output, expected);
    }

    #[test]
    fn pipelined_batches_match_the_sequential_batch_order_byte_for_byte() {
        if rar_decode_worker_count() <= 1 {
            return;
        }

        // Four full batches at the widest pool, more at a narrower one: a batch
        // holds at most two blocks per worker.
        let (input, blocks, expected) =
            literal_block_stream(batch_plan::capacity(MAX_PARALLEL_THREADS) * 4);
        let unpacked_size = expected.len() as u64;

        let (pipelined_result, pipelined_size, pipelined_output, overlaps) =
            run_controller(&input, &blocks, unpacked_size, true);
        let (sequential_result, sequential_size, sequential_output, _) =
            run_controller(&input, &blocks, unpacked_size, false);

        pipelined_result.unwrap();
        sequential_result.unwrap();
        assert_eq!(pipelined_size, unpacked_size);
        assert_eq!(pipelined_size, sequential_size);
        assert_eq!(pipelined_output, sequential_output);
        assert_eq!(pipelined_output, expected);
        // ...and the batches shared a ring instead of joining one by one.
        assert!(overlaps > 0, "no batch overlapped a serial apply");
    }

    #[test]
    fn pipelined_failure_applies_every_batch_before_the_failing_block() {
        let worker_count = rar_decode_worker_count();
        if worker_count <= 1 {
            return;
        }

        // Three full batches; the second block of the last one reads past the
        // end of the input, so its assignment fails there.
        let batch_blocks = batch_plan::capacity(worker_count);
        let (input, mut blocks, expected) = literal_block_stream(batch_blocks * 3);
        let failing_index = batch_blocks * 2 + 1;
        blocks[failing_index].payload_bit_offset = (input.len() + 1) * 8;
        let applied = failing_index * 8;

        let (pipelined_result, pipelined_size, pipelined_output, overlaps) =
            run_controller(&input, &blocks, expected.len() as u64, true);
        assert!(overlaps > 0);
        let (sequential_result, sequential_size, sequential_output, _) =
            run_controller(&input, &blocks, expected.len() as u64, false);

        assert!(matches!(
            pipelined_result.unwrap_err(),
            RarError::CorruptArchive { .. }
        ));
        assert!(matches!(
            sequential_result.unwrap_err(),
            RarError::CorruptArchive { .. }
        ));
        // Every block ahead of the failure applied, and nothing at or past it.
        assert_eq!(pipelined_size, applied as u64);
        assert_eq!(pipelined_size, sequential_size);
        assert_eq!(pipelined_output, sequential_output);
        assert_eq!(pipelined_output, expected[..applied]);
    }

    #[test]
    fn pipelined_controller_recycles_a_bounded_buffer_set() {
        let worker_count = rar_decode_worker_count();
        if worker_count <= 1 {
            return;
        }

        let bound = batch_plan::capacity(worker_count) * PIPELINE_DEPTH;
        let (input, blocks, expected) = literal_block_stream(bound * 3);
        let mut decoder = LzDecoder::new(128 * 1024, 1);
        decoder.install_tables_from(rar7_tables());

        // Far more blocks than buffers, twice: every buffer comes back, and
        // neither round holds more than the ring's bound.
        for _ in 0..2 {
            let mut output_size = 0u64;
            let mut output = Vec::new();
            decoder
                .run_block_controller(
                    &input,
                    &blocks,
                    expected.len() as u64,
                    &mut output_size,
                    &mut output,
                    true,
                )
                .unwrap();
            decoder.flush_filters_and_write(&mut output).unwrap();
            assert_eq!(output_size, expected.len() as u64);
            assert_eq!(output, expected);
            assert_eq!(decoder.parallel_item_buffers.len(), bound);
        }
    }

    /// A literal prefix over inherited tables, then pairs of a block that only
    /// carries tables and one that uses them, so that a pair split between two
    /// workers has to find its tables from the input.
    ///
    /// The tables are the all-zero ones zeroed input parses to: they read
    /// literal 0 out of every fifteen zero bits.
    fn mixed_table_stream(prefix: usize, pairs: usize) -> (Vec<u8>, Vec<BlockInfo>, Vec<u8>) {
        const TABLE_BITS: usize = 20 * 4 + (306 + 80 + 16 + 44) * 15;
        let (mut input, mut blocks, mut expected) = literal_block_stream(prefix);
        let mut offset = input.len() * 8;
        for pair in 0..pairs {
            let literals = pair % 7 + 1;
            blocks.push(test_block(offset, TABLE_BITS, true));
            offset += TABLE_BITS;
            blocks.push(test_block(offset, literals * 15, false));
            offset += literals * 15;
            expected.resize(expected.len() + literals, 0);
        }
        input.resize(offset.div_ceil(8) + LOOKAHEAD_BYTES, 0);
        (input, blocks, expected)
    }

    #[test]
    fn ring_resolves_tables_across_workers_and_installs_the_last_set() {
        if rar_decode_worker_count() <= 1 {
            return;
        }
        for prefix in [0, 1, 16, 17] {
            let (input, blocks, expected) = mixed_table_stream(prefix, 60);
            let mut states = Vec::new();
            for pipelined in [true, false] {
                let mut decoder = LzDecoder::new(128 * 1024, 1);
                decoder.install_tables_from(rar7_tables());
                decoder.code_lengths.fill(3);
                let mut output_size = 0;
                let mut output = Vec::new();
                decoder
                    .run_block_controller(
                        &input,
                        &blocks,
                        expected.len() as u64,
                        &mut output_size,
                        &mut output,
                        pipelined,
                    )
                    .unwrap();
                decoder.flush_filters_and_write(&mut output).unwrap();
                assert_eq!(output, expected, "prefix {prefix} pipelined {pipelined}");
                assert_eq!(decoder.nc_table.as_ref().unwrap().max_length(), 0);
                states.push(decoder.code_lengths.clone());
            }
            assert_eq!(states[0], states[1]);
        }
    }

    /// A failure behind the block that completes the member is not reported
    /// when it lies in a later batch, and is when it lies in the same one.
    #[test]
    fn output_completion_is_tested_between_batches() {
        let worker_count = rar_decode_worker_count();
        if worker_count <= 1 {
            return;
        }
        let batch = batch_plan::capacity(worker_count);
        for (failing_index, fails) in [(batch - 1, true), (batch, false)] {
            let (input, mut blocks, expected) = literal_block_stream(batch * 3);
            blocks[failing_index].payload_bit_offset = (input.len() + 1) * 8;
            for pipelined in [true, false] {
                let (result, size, output, _) = run_controller(&input, &blocks, 8, pipelined);
                assert_eq!(result.is_err(), fails, "pipelined {pipelined}");
                assert_eq!(size, failing_index as u64 * 8);
                assert_eq!(output, expected[..failing_index * 8]);
            }
        }
    }

    /// Asking for the worker count starts the pool, so only a round that can
    /// dispatch may ask.
    #[test]
    fn rounds_that_cannot_dispatch_do_not_start_the_pool() {
        for pipelined in [false, true] {
            let (input, blocks, expected) = literal_block_stream(1);
            WORKER_COUNT_REQUESTS.set(0);
            let (result, _, output, _) =
                run_controller(&input, &blocks, expected.len() as u64, pipelined);
            result.unwrap();
            assert_eq!(output, expected);
            assert_eq!(WORKER_COUNT_REQUESTS.get(), 0, "one block");

            let (input, mut blocks, expected) = literal_block_stream(6);
            blocks[0].is_large = true;
            let (result, _, output, _) =
                run_controller(&input, &blocks, expected.len() as u64, pipelined);
            result.unwrap();
            assert_eq!(output, expected);
            assert_eq!(WORKER_COUNT_REQUESTS.get(), 0, "leading large block");

            blocks[0].is_large = false;
            blocks[1].is_large = true;
            for count in [2, 6] {
                let expected = &expected[..count * 8];
                let (result, _, output, _) =
                    run_controller(&input, &blocks[..count], expected.len() as u64, pipelined);
                result.unwrap();
                assert_eq!(output, expected);
                assert_eq!(WORKER_COUNT_REQUESTS.get(), 0, "second block large");
            }

            blocks[1].is_large = false;
            let (result, _, output, _) =
                run_controller(&input, &blocks, expected.len() as u64, pipelined);
            result.unwrap();
            assert_eq!(output, expected);
            assert!(WORKER_COUNT_REQUESTS.get() > 0, "several blocks");
        }
    }

    /// One block of a [`framed_stream`].
    #[derive(Clone)]
    struct FramedBlock {
        /// Literal code width of the tables the block carries; `None` reuses
        /// the ones in force.
        tables: Option<u32>,
        literals: usize,
        /// Length of an E8 filter queued ahead of the block's first byte.
        filter: Option<u32>,
        /// Bits cut off the end of the payload, inside its last symbol.
        cut: usize,
    }

    impl FramedBlock {
        fn new(tables: Option<u32>, literals: usize) -> Self {
            Self {
                tables,
                literals,
                filter: None,
                cut: 0,
            }
        }
    }

    /// Bytes no filter changes, so that a filtered block reads the same.
    fn framed_byte(position: usize) -> u8 {
        (position * 7 % 199) as u8
    }

    /// Blocks with real headers and tables, for a decoder of version 1.
    ///
    /// Each block decodes to its literals and one eight-byte match. Returns the
    /// stream, the offset of every block header, and what the stream decodes to
    /// with the output offset at the end of every block.
    fn framed_stream(blocks: &[FramedBlock]) -> (Vec<u8>, Vec<usize>, Vec<u8>, Vec<usize>) {
        fn put(payload: &mut Vec<u8>, bits: &mut usize, value: u32, count: u32) {
            for shift in (0..count).rev() {
                if bits.is_multiple_of(8) {
                    payload.push(0);
                }
                *payload.last_mut().unwrap() |= (((value >> shift) & 1) as u8) << (7 - *bits % 8);
                *bits += 1;
            }
        }

        let mut stream = Vec::new();
        let mut starts = Vec::new();
        let mut expected: Vec<u8> = Vec::new();
        let mut ends = Vec::new();
        let mut width = 0u32;
        for (index, block) in blocks.iter().enumerate() {
            let (mut payload, mut bits) = (Vec::new(), 0usize);
            if let Some(tables) = block.tables {
                width = tables;
                // The table lengths are coded in two bits each: the lengths in
                // use are 4, 6, 7 and the literal width, in code order.
                for length in 0..20 {
                    let used = [4, 6, 7, width].contains(&length);
                    put(&mut payload, &mut bits, if used { 2 } else { 0 }, 4);
                }
                for (symbols, code) in [(306, 3), (80, 2), (16, 0), (44, 1)] {
                    for _ in 0..symbols {
                        put(&mut payload, &mut bits, code, 2);
                    }
                }
            }
            if let Some(length) = block.filter {
                put(&mut payload, &mut bits, 256, width);
                put(&mut payload, &mut bits, 0, 2 + 8);
                put(&mut payload, &mut bits, 1, 2);
                put(&mut payload, &mut bits, length & 0xff, 8);
                put(&mut payload, &mut bits, length >> 8, 8);
                put(&mut payload, &mut bits, 1, 3);
            }
            for _ in 0..block.literals {
                let byte = framed_byte(expected.len());
                put(&mut payload, &mut bits, u32::from(byte), width);
                expected.push(byte);
            }
            // Length slot 6 is eight bytes, distance slot 3 is distance four.
            put(&mut payload, &mut bits, 262 + 6, width);
            put(&mut payload, &mut bits, 3, 7);
            for _ in 0..8 {
                expected.push(expected[expected.len() - 4]);
            }
            ends.push(expected.len());

            bits -= block.cut;
            payload.truncate(bits.div_ceil(8));
            let size = (payload.len() as u32).to_le_bytes();
            let flags = ((bits - 1) % 8) as u8
                | 2 << 3
                | u8::from(index + 1 == blocks.len()) << 6
                | u8::from(block.tables.is_some()) << 7;
            starts.push(stream.len());
            stream.push(flags);
            stream.push(0x5a ^ flags ^ size[0] ^ size[1] ^ size[2]);
            stream.extend_from_slice(&size[..3]);
            stream.extend_from_slice(&payload);
        }
        (stream, starts, expected, ends)
    }

    /// A member of one block, for a decoder of version 1: a filter over its
    /// first `length` bytes, then those bytes and an eight-byte match.
    pub(crate) fn filtered_block_stream(length: usize) -> Vec<u8> {
        let mut block = FramedBlock::new(Some(9), length);
        block.filter = Some(length as u32);
        framed_stream(&[block]).0
    }

    /// Everything one [`LzDecoder::process_buffered_blocks`] call shows its
    /// caller. The tables are left out after an error, which ends the member.
    #[derive(Debug, PartialEq)]
    struct RoundOutcome {
        result: Result<usize, String>,
        output_size: u64,
        output: Vec<u8>,
        code_lengths: Option<Vec<u8>>,
    }

    fn run_round(stream: &[u8], unpacked_size: u64, per_batch: bool) -> (RoundOutcome, usize) {
        let mut input = stream.to_vec();
        input.resize(stream.len() + LOOKAHEAD_BYTES, 0);
        let mut decoder = LzDecoder::new(128 * 1024, 1);
        decoder.per_batch_controller = per_batch;
        decoder.begin_file_decode(unpacked_size);
        let mut output_size = 0;
        let mut output = Vec::new();
        reset_dispatch_count();
        let result = decoder.process_buffered_blocks(
            &input,
            stream.len(),
            stream.len(),
            unpacked_size,
            &mut output_size,
            &mut output,
        );
        let code_lengths = result.is_ok().then(|| decoder.code_lengths.clone());
        let outcome = RoundOutcome {
            result: result.map_err(|error| error.to_string()),
            output_size,
            output,
            code_lengths,
        };
        (outcome, dispatch_count())
    }

    /// Table blocks followed by any number of blocks that reuse the tables,
    /// with block lengths that differ and tables that do too.
    fn reuse_layout(spans: &[usize], literals: usize) -> Vec<FramedBlock> {
        let mut layout = Vec::new();
        for (span, &reusing) in spans.iter().enumerate() {
            let width = if span % 2 == 0 { 9 } else { 10 };
            layout.push(FramedBlock::new(Some(width), literals + span));
            for block in 0..reusing {
                layout.push(FramedBlock::new(None, literals + block % 5));
            }
        }
        layout
    }

    #[test]
    fn ring_decodes_table_reuse_like_the_per_batch_controller() {
        if rar_decode_worker_count() <= 1 {
            return;
        }
        for spans in [
            &[5][..],
            &[40, 40, 1, 2, 3, 0, 0, 7],
            &[17, 0, 16, 1, 0, 15, 2],
            &[1, 2, 1, 2, 0, 33],
        ] {
            let layout = reuse_layout(spans, 40);
            let (stream, _, expected, ends) = framed_stream(&layout);

            let (ring, rings) = run_round(&stream, expected.len() as u64, false);
            let (per_batch, _) = run_round(&stream, expected.len() as u64, true);
            assert_eq!(ring.result, Ok(stream.len()));
            assert_eq!(ring.output, expected);
            assert_eq!(ring, per_batch, "spans {spans:?}");
            assert_eq!(rings, 1, "the whole stream is one ring");

            // The member's output completes at, just short of and just past the
            // end of every block.
            for &end in &ends {
                for size in [end - 20, end, end + 1] {
                    let (ring, _) = run_round(&stream, size as u64, false);
                    let (per_batch, _) = run_round(&stream, size as u64, true);
                    assert_eq!(ring, per_batch, "spans {spans:?} size {size}");
                }
            }
        }
    }

    /// A worker rejects a block whose last symbol runs past its end; the inline
    /// decoder takes it. Which of the two decides depends on the block's place.
    #[test]
    fn ring_reports_damage_like_the_per_batch_controller() {
        if rar_decode_worker_count() <= 1 {
            return;
        }
        let layout = reuse_layout(&[5, 40, 1, 2, 3, 0], 40);
        let (mut failed, mut passed) = (0, 0);
        for index in 0..layout.len() {
            let mut cut = layout.clone();
            cut[index].cut = 3;
            let (cut_stream, starts, expected, ends) = framed_stream(&cut);
            // Turning a byte of the tables over damages the block carrying them.
            let mut bad_tables = cut_stream.clone();
            bad_tables[starts[index] + 5..][..8].fill(0xff);

            for stream in [&cut_stream, &bad_tables] {
                let middle = ends[index] - 20;
                for size in [expected.len(), ends[index], middle] {
                    let (ring, _) = run_round(stream, size as u64, false);
                    let (per_batch, _) = run_round(stream, size as u64, true);
                    assert_eq!(ring, per_batch, "block {index} size {size}");
                    if ring.result.is_ok() {
                        passed += 1;
                    } else {
                        failed += 1;
                    }
                }
            }
        }
        assert!(failed > 0 && passed > 0, "failed {failed} passed {passed}");
    }

    /// A queued filter that reaches past the declared size moves the bound for
    /// a batch but not for a block decoded inline.
    #[test]
    fn ring_bounds_a_filter_past_the_declared_size_like_the_per_batch_controller() {
        if rar_decode_worker_count() <= 1 {
            return;
        }
        let spans = [5, 3, 1, 6, 0];
        let blocks = reuse_layout(&spans, 40);
        for index in 0..blocks.len() {
            let mut layout = blocks.clone();
            layout[index].filter = Some(300);
            let (stream, _, _, ends) = framed_stream(&layout);
            for &end in &ends {
                let size = (end - 20) as u64;
                let (ring, _) = run_round(&stream, size, false);
                let (per_batch, _) = run_round(&stream, size, true);
                assert_eq!(ring, per_batch, "filter in block {index} size {size}");
            }
        }
    }

    /// Records every write with the volume it was made to.
    struct VolumeWriter<'a> {
        volume: usize,
        writes: &'a std::cell::RefCell<Vec<(usize, Vec<u8>)>>,
    }

    impl std::io::Write for VolumeWriter<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.writes.borrow_mut().push((self.volume, bytes.to_vec()));
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// The volumes' byte counts or the error, every write, and the number of
    /// batches that shared a ring.
    type ChunkedOutcome = (
        Result<Vec<(usize, u64)>, String>,
        Vec<(usize, Vec<u8>)>,
        usize,
    );

    fn run_chunked(
        stream: &[u8],
        boundaries: &[usize],
        unpacked_size: u64,
        per_batch: bool,
    ) -> ChunkedOutcome {
        let transitions = boundaries
            .iter()
            .enumerate()
            .map(|(index, &offset)| crate::decompress::VolumeTransition {
                volume_index: index + 1,
                compressed_offset: offset as u64,
            })
            .collect();
        let writes = std::cell::RefCell::new(Vec::new());
        let mut decoder = LzDecoder::new(128 * 1024, 1);
        decoder.per_batch_controller = per_batch;
        let result = decoder.decompress_reader_to_writer_chunked(
            stream,
            unpacked_size,
            0,
            Arc::new(Mutex::new(transitions)),
            |volume| {
                Ok(VolumeWriter {
                    volume,
                    writes: &writes,
                })
            },
        );
        let overlaps = decoder.pipelined_dispatches;
        (
            result.map_err(|error| error.to_string()),
            writes.into_inner(),
            overlaps,
        )
    }

    /// Runs `stream` through every chunked driver and checks that each reports,
    /// per volume, the bytes that volume's writer was handed.
    fn assert_chunk_counts(stream: &[u8], boundaries: &[usize], size: u64, wanted: &[u64]) {
        let transitions: Vec<_> = boundaries
            .iter()
            .enumerate()
            .map(|(index, &offset)| crate::decompress::VolumeTransition {
                volume_index: index + 1,
                compressed_offset: offset as u64,
            })
            .collect();
        for driver in ["slice", "reader", "serial reader"] {
            let writes = std::cell::RefCell::new(Vec::new());
            let factory = |volume| {
                Ok(VolumeWriter {
                    volume,
                    writes: &writes,
                })
            };
            let mut decoder = LzDecoder::new(128 * 1024, 1);
            let chunks = if driver == "slice" {
                decoder.decompress_to_writer_chunked(stream, size, 0, &transitions, factory)
            } else {
                let _serial =
                    (driver == "serial reader").then(|| crate::DecodeMode::Serial.enter());
                decoder.decompress_reader_to_writer_chunked(
                    stream,
                    size,
                    0,
                    Arc::new(Mutex::new(transitions.clone())),
                    factory,
                )
            }
            .unwrap();
            let mut written = vec![0u64; boundaries.len() + 1];
            for (volume, bytes) in writes.into_inner() {
                written[volume] += bytes.len() as u64;
            }
            assert_eq!(written, wanted, "{driver}");
            let wanted: Vec<_> = wanted.iter().copied().enumerate().collect();
            assert_eq!(chunks, wanted, "{driver}");
        }
    }

    #[test]
    fn chunk_counts_are_the_bytes_each_writer_was_handed() {
        // One filtered block carries the member past its declared byte.
        assert_chunk_counts(&filtered_block_stream(4096), &[], 1, &[4096]);

        // A filtered block that starts in one volume and ends in the next is
        // written whole in the second.
        let mut layout = reuse_layout(&[10], 40);
        layout[0].filter = Some(300);
        let (stream, starts, expected, _) = framed_stream(&layout);
        let size = expected.len() as u64;
        assert_chunk_counts(&stream, &[starts[1]], size, &[0, size]);
    }

    /// A filter queued in the first block reaches past the declared size and
    /// past that block's end. The per-volume drivers go on into the next block
    /// as the whole-member decoder does, and hand their writers the same bytes.
    #[test]
    fn chunked_volumes_decode_past_the_declared_size_like_the_whole_member() {
        let mut layout = vec![
            FramedBlock::new(Some(9), 40),
            FramedBlock::new(None, 20),
            FramedBlock::new(None, 20),
        ];
        layout[0].filter = Some(4096);
        let (stream, starts, _, _) = framed_stream(&layout);
        let declared = 10;

        let mut whole = Vec::new();
        let whole_result = LzDecoder::new(128 * 1024, 1)
            .decompress_to_writer(&stream, declared, &mut whole)
            .map_err(|error| error.to_string());

        for boundaries in [vec![], vec![starts[1]]] {
            let transitions: Vec<_> = boundaries
                .iter()
                .enumerate()
                .map(|(index, &offset)| crate::decompress::VolumeTransition {
                    volume_index: index + 1,
                    compressed_offset: offset as u64,
                })
                .collect();
            for driver in ["slice", "reader", "serial reader"] {
                let writes = std::cell::RefCell::new(Vec::new());
                let factory = |volume| {
                    Ok(VolumeWriter {
                        volume,
                        writes: &writes,
                    })
                };
                let mut decoder = LzDecoder::new(128 * 1024, 1);
                let chunks = if driver == "slice" {
                    decoder.decompress_to_writer_chunked(
                        &stream,
                        declared,
                        0,
                        &transitions,
                        factory,
                    )
                } else {
                    let _serial =
                        (driver == "serial reader").then(|| crate::DecodeMode::Serial.enter());
                    decoder.decompress_reader_to_writer_chunked(
                        &stream[..],
                        declared,
                        0,
                        Arc::new(Mutex::new(transitions.clone())),
                        factory,
                    )
                };
                let written: Vec<u8> = writes
                    .into_inner()
                    .into_iter()
                    .flat_map(|(_, bytes)| bytes)
                    .collect();
                let result = chunks
                    .map(|chunks| chunks.iter().map(|(_, bytes)| bytes).sum::<u64>())
                    .map_err(|error| error.to_string());
                assert_eq!(result, whole_result, "{driver}, {boundaries:?}");
                assert_eq!(written, whole, "{driver}, {boundaries:?}");
            }
        }
    }

    #[test]
    fn a_filtered_block_past_the_declared_size_is_counted() {
        let stream = filtered_block_stream(4096);
        for serial in [false, true] {
            let _serial = serial.then(|| crate::DecodeMode::Serial.enter());
            let mut decoder = LzDecoder::new(128 * 1024, 1);
            let mut out = Vec::new();
            let count = decoder.decompress_to_writer(&stream, 1, &mut out).unwrap();
            assert_eq!((count, out.len()), (4096, 4096), "slice, serial {serial}");

            let mut decoder = LzDecoder::new(128 * 1024, 1);
            let mut out = Vec::new();
            let count = decoder
                .decompress_reader_to_writer(&stream[..], 1, &mut out)
                .unwrap();
            assert_eq!((count, out.len()), (4096, 4096), "reader, serial {serial}");
        }
    }

    #[test]
    fn chunked_volumes_decode_alike_on_the_ring_and_per_batch() {
        if rar_decode_worker_count() <= 1 {
            return;
        }
        // Several windows of output, so that writes happen inside a volume.
        let layout = reuse_layout(&[50, 0, 0, 0, 1, 30, 2, 28], 4000);
        let (stream, starts, expected, ends) = framed_stream(&layout);
        let boundaries = [
            // Inside a block, twice inside one block, and right at a header.
            starts[45] + 700,
            starts[70] + 1,
            starts[70] + 2000,
            starts[100],
        ];

        let compare = |stream: &[u8], size: usize| -> ChunkedOutcome {
            let ring = run_chunked(stream, &boundaries, size as u64, false);
            let per_batch = run_chunked(stream, &boundaries, size as u64, true);
            assert_eq!(ring.0, per_batch.0, "size {size}");
            assert!(ring.1 == per_batch.1, "size {size}: writes differ");
            assert!(ring.2 > 0, "no batch was decoded ahead");
            assert_eq!(per_batch.2, 0);
            ring
        };

        // A block belongs to the volume its header starts in.
        let (result, writes, _) = compare(&stream, expected.len());
        let mut output = vec![Vec::new(); boundaries.len() + 1];
        for (volume, bytes) in writes {
            output[volume].extend_from_slice(&bytes);
        }
        let mut wanted = vec![Vec::new(); boundaries.len() + 1];
        let mut from = 0;
        for (&start, &end) in starts.iter().zip(&ends) {
            let volume = boundaries.iter().filter(|&&at| at <= start).count();
            wanted[volume].extend_from_slice(&expected[from..end]);
            from = end;
        }
        assert!(output == wanted, "a volume got another one's bytes");
        assert_eq!(
            result.unwrap(),
            wanted
                .iter()
                .enumerate()
                .map(|(volume, bytes)| (volume, bytes.len() as u64))
                .collect::<Vec<_>>()
        );

        // The declared size ends the member inside a later batch.
        for block in [30, 46, 71, 99, 110] {
            for size in [ends[block] - 100, ends[block]] {
                let (result, writes, _) = compare(&stream, size);
                assert!(result.is_ok());
                let written: usize = writes.iter().map(|(_, bytes)| bytes.len()).sum();
                assert_eq!(written, size);
            }
        }

        // A damaged block in a later batch, in the first volume and in others.
        for block in [35, 60, 93, 112] {
            let mut damaged = layout.clone();
            damaged[block].cut = 3;
            let (damaged, ..) = framed_stream(&damaged);
            let (result, ..) = compare(&damaged, expected.len());
            assert!(result.is_err(), "block {block}");
        }
    }

    /// Decode on at most `threads` threads until the scope ends; 0 is no cap.
    fn cap_threads(threads: usize) -> crate::decompress::policy::Scope {
        crate::decompress::policy::ExecutionPolicy {
            max_decode_threads: std::num::NonZeroUsize::new(threads),
            ..crate::decompress::policy::ExecutionPolicy::DEFAULT
        }
        .enter()
    }

    #[test]
    fn a_thread_cap_bounds_the_workers_and_buffers_of_both_controllers() {
        let pool = rar_decode_worker_count();
        if pool <= 1 {
            return;
        }
        let (input, blocks, expected) =
            literal_block_stream(batch_plan::capacity(MAX_PARALLEL_THREADS) * PIPELINE_DEPTH * 2);
        for cap in [0, 1, 2, 3, MAX_PARALLEL_THREADS + 2] {
            for pipelined in [true, false] {
                let case = format!("cap {cap} pipelined {pipelined}");
                let _cap = cap_threads(cap);
                DISPATCH_SHAPE.set(DispatchShape::default());
                WORKER_COUNT_REQUESTS.set(0);
                let (result, size, output, _) =
                    run_controller(&input, &blocks, expected.len() as u64, pipelined);
                result.unwrap();
                assert_eq!(size, expected.len() as u64, "{case}");
                assert!(output == expected, "{case}: output differs");

                let shape = DISPATCH_SHAPE.get();
                if cap == 1 {
                    // The inline decoder, without a look at the pool.
                    assert_eq!(shape, DispatchShape::default(), "{case}");
                    assert_eq!(WORKER_COUNT_REQUESTS.get(), 0, "{case}");
                    continue;
                }
                let threads = if cap == 0 { usize::MAX } else { cap };
                let workers = pool.min(threads);
                let round = batch_plan::capacity(workers);
                let wanted = if pipelined {
                    DispatchShape {
                        workers,
                        // The calling thread decodes beside the jobs.
                        jobs: workers.min(threads - 1),
                        buffers: round * PIPELINE_DEPTH,
                    }
                } else {
                    DispatchShape {
                        workers,
                        jobs: workers,
                        buffers: round,
                    }
                };
                assert_eq!(shape, wanted, "{case}");
            }
        }
    }

    /// A decoder that ran with more workers gives the surplus buffers up.
    #[test]
    fn a_thread_cap_shrinks_the_buffers_an_earlier_round_left() {
        if rar_decode_worker_count() <= 1 {
            return;
        }
        let (input, blocks, expected) =
            literal_block_stream(batch_plan::capacity(MAX_PARALLEL_THREADS) * PIPELINE_DEPTH);
        let mut decoder = LzDecoder::new(128 * 1024, 1);
        decoder.install_tables_from(rar7_tables());
        for cap in [0, 2, 0] {
            let _cap = cap_threads(cap);
            let mut output_size = 0;
            let mut output = Vec::new();
            decoder
                .run_block_controller(
                    &input,
                    &blocks,
                    expected.len() as u64,
                    &mut output_size,
                    &mut output,
                    true,
                )
                .unwrap();
            decoder.flush_filters_and_write(&mut output).unwrap();
            assert!(output == expected, "cap {cap}");
            assert_eq!(
                decoder.parallel_item_buffers.len(),
                batch_plan::capacity(rar_decode_worker_count()) * PIPELINE_DEPTH,
                "cap {cap}"
            );
        }
    }

    #[test]
    fn whole_members_decode_alike_under_every_thread_cap() {
        let layout = reuse_layout(&[50, 0, 0, 0, 1, 30, 2, 28], 4000);
        let (stream, starts, expected, _) = framed_stream(&layout);
        let size = expected.len() as u64;
        let boundaries = [starts[45] + 700, starts[100]];
        let (volumes, ..) = run_chunked(&stream, &boundaries, size, false);
        // The single-threaded decoder may put a block at a volume boundary on
        // the other side of it, so a cap of one is held to serial mode.
        let (serial_volumes, ..) = {
            let _serial = crate::DecodeMode::Serial.enter();
            run_chunked(&stream, &boundaries, size, false)
        };
        for cap in [0, 1, 2, 3] {
            let _cap = cap_threads(cap);

            DISPATCH_SHAPE.set(DispatchShape::default());
            let mut decoder = LzDecoder::new(128 * 1024, 1);
            let mut output = Vec::new();
            decoder
                .decompress_reader_to_writer(&stream[..], size, &mut output)
                .unwrap();
            assert!(output == expected, "cap {cap}");
            if cap == 1 {
                // The single-threaded reader never stages input.
                assert!(decoder.staged_input.is_none());
                assert_eq!(DISPATCH_SHAPE.get(), DispatchShape::default());
            }

            let mut output = Vec::new();
            LzDecoder::new(128 * 1024, 1)
                .decompress_to_writer(&stream, size, &mut output)
                .unwrap();
            assert!(output == expected, "cap {cap} in memory");

            let (capped_volumes, writes, _) = run_chunked(&stream, &boundaries, size, false);
            let wanted = if cap == 1 { &serial_volumes } else { &volumes };
            assert_eq!(&capped_volumes, wanted, "cap {cap}");
            let written: Vec<u8> = writes.into_iter().flat_map(|(_, bytes)| bytes).collect();
            assert!(written == expected, "cap {cap} per volume");
            if cap == 1 {
                assert_eq!(DISPATCH_SHAPE.get(), DispatchShape::default());
            }
        }
    }

    /// The in-memory entry point scans the headers before it asks.
    #[test]
    fn in_memory_members_that_cannot_dispatch_do_not_start_the_pool() {
        if rar_decode_threads() <= 1 {
            return;
        }
        let small = FramedBlock::new(Some(9), 50);
        let large = FramedBlock::new(Some(9), 130_000);
        for (layout, asks) in [
            (vec![small.clone()], false),
            (vec![large.clone(), small.clone(), small.clone()], false),
            (vec![small.clone(), large.clone()], false),
            (vec![small.clone(), large, small.clone()], false),
            (vec![small.clone(), small], true),
        ] {
            let (stream, _, expected, _) = framed_stream(&layout);
            let mut decoder = LzDecoder::new(128 * 1024, 1);
            let mut output = Vec::new();
            WORKER_COUNT_REQUESTS.set(0);
            let written = decoder
                .decompress_to_writer(&stream, expected.len() as u64, &mut output)
                .unwrap();
            assert_eq!(written, expected.len() as u64);
            assert!(output == expected);
            assert_eq!(WORKER_COUNT_REQUESTS.get() > 0, asks);
        }
    }

    #[test]
    fn concurrent_rings_share_the_pool() {
        if rar_decode_worker_count() <= 1 {
            return;
        }
        std::thread::scope(|scope| {
            for thread in 0..4 {
                scope.spawn(move || {
                    let (input, blocks, expected) = literal_block_stream(400 + thread * 37);
                    for _ in 0..8 {
                        let (result, _, output, _) =
                            run_controller(&input, &blocks, expected.len() as u64, true);
                        result.unwrap();
                        assert_eq!(output, expected);
                    }
                });
            }
        });
    }

    /// Runs `before` ahead of every write, with the number of writes so far.
    struct PacedWriter<F> {
        output: Vec<u8>,
        writes: usize,
        before: F,
    }

    impl<F: FnMut(usize) -> std::io::Result<()>> std::io::Write for PacedWriter<F> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            (self.before)(self.writes)?;
            self.writes += 1;
            self.output.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Enough literal blocks that the smallest window is written out more than
    /// once while the ring is open.
    const PACED_BLOCKS: usize = 40_000;

    /// Drive one ring into a [`PacedWriter`], without the closing flush.
    fn run_paced_ring(
        input: &[u8],
        blocks: &[BlockInfo],
        unpacked_size: u64,
        before: impl FnMut(usize) -> std::io::Result<()>,
    ) -> (RarResult<()>, u64, LzDecoder, Vec<u8>, usize) {
        let mut decoder = LzDecoder::new(128 * 1024, 1);
        decoder.install_tables_from(rar7_tables());
        let mut writer = PacedWriter {
            output: Vec::new(),
            writes: 0,
            before,
        };
        let mut output_size = 0u64;
        let result = decoder.run_block_controller(
            input,
            blocks,
            unpacked_size,
            &mut output_size,
            &mut writer,
            true,
        );
        (result, output_size, decoder, writer.output, writer.writes)
    }

    #[test]
    fn idle_pool_runs_every_job_and_parks_every_thread() {
        const THREADS: usize = 3;
        let idle: &'static PoolIdle = Box::leak(Box::new(PoolIdle::new()));
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(THREADS)
            .build()
            .unwrap();
        pool.spawn_broadcast(move |_| idle.host());

        // Every scope joins, so a job nobody was woken for hangs the test.
        std::thread::scope(|threads| {
            for caller in 0..4usize {
                let pool = &pool;
                threads.spawn(move || {
                    for round in 0..200usize {
                        let jobs = (caller + round) % 5 + 1;
                        let ran = AtomicUsize::new(0);
                        pool.in_place_scope(|scope| {
                            for _ in 0..jobs {
                                scope.spawn(|_| {
                                    ran.fetch_add(1, Ordering::Relaxed);
                                });
                                idle.post();
                            }
                        });
                        assert_eq!(ran.load(Ordering::Relaxed), jobs);
                    }
                });
            }
        });

        // A panicking job reaches its own scope and costs the pool no thread.
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pool.in_place_scope(|scope| {
                scope.spawn(|_| std::panic::resume_unwind(Box::new("job")));
                idle.post();
            });
        }));
        assert!(unwound.is_err());

        let deadline = Instant::now() + Duration::from_secs(30);
        while idle.parked.load(Ordering::Relaxed) != THREADS {
            assert!(Instant::now() < deadline, "a pool thread did not park");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// The ring's writer decodes a whole member on the per-batch path before
    /// it returns, so that member can only finish on threads the ring gave up.
    #[test]
    fn per_batch_member_finishes_inside_a_ring_with_a_stalled_writer() {
        if rar_decode_worker_count() <= 1 {
            return;
        }
        let (input, blocks, expected) = literal_block_stream(PACED_BLOCKS);
        let (other_input, other_blocks, other_expected) = literal_block_stream(500);
        let (result, size, mut decoder, mut output, writes) =
            run_paced_ring(&input, &blocks, expected.len() as u64, |_| {
                let (result, _, output, overlaps) = run_controller(
                    &other_input,
                    &other_blocks,
                    other_expected.len() as u64,
                    false,
                );
                result.unwrap();
                assert_eq!(overlaps, 0);
                assert_eq!(output, other_expected);
                Ok(())
            });
        result.unwrap();
        assert!(writes > 0, "the ring never wrote while it was open");
        assert_eq!(size, expected.len() as u64);
        decoder.flush_filters_and_write(&mut output).unwrap();
        assert_eq!(output, expected);
    }

    #[test]
    fn rings_and_per_batch_members_share_the_pool() {
        if rar_decode_worker_count() <= 1 {
            return;
        }
        let start = std::sync::Barrier::new(4);
        std::thread::scope(|scope| {
            for thread in 0..4 {
                let start = &start;
                scope.spawn(move || {
                    let (input, blocks, expected) = literal_block_stream(700 + thread * 37);
                    start.wait();
                    for _ in 0..8 {
                        let (result, _, output, _) =
                            run_controller(&input, &blocks, expected.len() as u64, thread % 2 == 0);
                        result.unwrap();
                        assert_eq!(output, expected);
                    }
                });
            }
        });
    }

    /// Writes far longer than [`RING_PARK`] retire every worker, and the
    /// controller has to bring them back; writes that take no time never do.
    #[test]
    fn ring_keeps_order_and_errors_at_any_writer_pace() {
        if rar_decode_worker_count() <= 1 {
            return;
        }
        let (input, blocks, expected) = literal_block_stream(PACED_BLOCKS);
        let unpacked_size = expected.len() as u64;
        let mut failing_blocks = blocks.clone();
        let failing_index = PACED_BLOCKS * 3 / 4;
        failing_blocks[failing_index].payload_bit_offset = (input.len() + 1) * 8;

        for pause in [Duration::ZERO, RING_PARK * 5] {
            let pace = |_: usize| -> std::io::Result<()> {
                if !pause.is_zero() {
                    std::thread::sleep(pause);
                }
                Ok(())
            };

            let (result, size, mut decoder, mut output, writes) =
                run_paced_ring(&input, &blocks, unpacked_size, pace);
            result.unwrap();
            assert!(writes > 1);
            assert_eq!(size, unpacked_size);
            decoder.flush_filters_and_write(&mut output).unwrap();
            assert_eq!(output, expected);

            // A block that does not decode: everything before it is applied.
            let (result, size, mut decoder, mut output, _) =
                run_paced_ring(&input, &failing_blocks, unpacked_size, pace);
            assert!(matches!(
                result.unwrap_err(),
                RarError::CorruptArchive { .. }
            ));
            assert_eq!(size, failing_index as u64 * 8);
            decoder.flush_filters_and_write(&mut output).unwrap();
            assert_eq!(output, expected[..failing_index * 8]);

            // A writer that fails partway: the ring stops and its jobs join.
            let (result, _, _, output, writes) =
                run_paced_ring(&input, &blocks, unpacked_size, |write| {
                    pace(write)?;
                    if write == 1 {
                        return Err(std::io::Error::other("writer"));
                    }
                    Ok(())
                });
            assert!(result.is_err());
            assert_eq!(writes, 1);
            assert_eq!(output, expected[..output.len()]);
        }
    }

    /// Existence is the wrong guard under partial Git LFS hydration (see
    /// stored_layout.rs): the no-fixture CI lane checks fixtures out as
    /// pointer stubs, which exist and then fail the signature parse.
    fn rar5_solid_hydrated() -> bool {
        use std::io::Read;
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/rar5/rar5_solid.rar");
        let hydrated = std::fs::File::open(&path).is_ok_and(|mut file| {
            let mut magic = [0u8; 4];
            file.read_exact(&mut magic).is_ok() && &magic == b"Rar!"
        });
        if !hydrated {
            eprintln!("skipping test: rar5_solid.rar fixture not hydrated (LFS pointer)");
        }
        hydrated
    }

    #[test]
    fn hydrated_multiblock_extraction_dispatches_controller() {
        if rar_decode_worker_count() <= 1 || !rar5_solid_hydrated() {
            return;
        }
        reset_dispatch_count();
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/rar5/rar5_solid.rar");
        let mut archive = crate::RarArchive::open(std::fs::File::open(fixture).unwrap()).unwrap();
        let options = crate::ExtractOptions::default();
        for member_index in 0..archive.metadata().members.len() {
            archive
                .extract_member(member_index, &options, None)
                .unwrap();
            if dispatch_count() > 0 {
                break;
            }
        }
        assert!(dispatch_count() > 0);
    }

    /// Heap memory handed out as caller memory, junk-filled, counted while it
    /// lives.
    struct JunkWindow {
        bytes: Box<[u8]>,
        live: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    // SAFETY: a heap buffer of `len` bytes owned by this value alone.
    unsafe impl crate::WindowMemory for JunkWindow {
        fn as_mut_ptr(&mut self) -> *mut u8 {
            self.bytes.as_mut_ptr()
        }

        fn len(&self) -> usize {
            self.bytes.len()
        }
    }

    impl Drop for JunkWindow {
        fn drop(&mut self) {
            self.live.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[derive(Default)]
    struct JunkWindows {
        live: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        requests: std::sync::atomic::AtomicUsize,
    }

    impl crate::WindowAllocator for JunkWindows {
        fn allocate(&self, len: usize) -> std::io::Result<Box<dyn crate::WindowMemory>> {
            self.requests
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.live.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(Box::new(JunkWindow {
                bytes: (0..len)
                    .map(|i| (i as u8).wrapping_mul(29) | 0x41)
                    .collect(),
                live: std::sync::Arc::clone(&self.live),
            }))
        }
    }

    /// The parallel decoder writes into a window from a
    /// [`crate::WindowAllocator`] exactly as into a heap window: workers never
    /// touch the window, the controller thread applies their output to it.
    #[test]
    fn parallel_extraction_into_an_allocator_window_matches_the_heap() {
        if rar_decode_worker_count() <= 1 || !rar5_solid_hydrated() {
            return;
        }
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/rar5/rar5_solid.rar");
        let allocator = std::sync::Arc::new(JunkWindows::default());
        let shared: std::sync::Arc<dyn crate::WindowAllocator> = allocator.clone();
        let mut heap = crate::RarArchive::open(std::fs::File::open(&fixture).unwrap()).unwrap();
        let mut archive = crate::RarArchive::open(std::fs::File::open(&fixture).unwrap()).unwrap();
        archive.set_limits(crate::Limits {
            max_dict_size: 64 * 1024,
            window_allocator: Some(shared),
            ..crate::Limits::default()
        });

        let mut dispatched = false;
        for member_index in 0..archive.len() {
            let mut expected = Vec::new();
            heap.by_index(member_index)
                .unwrap()
                .copy_to(&mut expected)
                .unwrap();
            reset_dispatch_count();
            let mut actual = Vec::new();
            archive
                .by_index(member_index)
                .unwrap()
                .copy_to(&mut actual)
                .unwrap();
            dispatched |= dispatch_count() > 0;
            assert!(
                actual == expected,
                "member {member_index} differs from the heap extraction"
            );
            if dispatched {
                break;
            }
        }
        assert!(dispatched, "the parallel controller never ran");
        assert_eq!(
            allocator.requests.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        drop(archive);
        assert_eq!(allocator.live.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[test]
    fn staged_straddles_stay_on_the_fast_block_path() {
        // 83 MB of compressed data against a 4 MiB stage: every refill leaves a
        // block straddling the staging edge, and none of this member's blocks
        // is anywhere near large enough to need the mid-block streaming reader.
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/rar5/rar5_solid.rar");
        if !rar5_solid_hydrated() {
            let _ = &fixture;
            return;
        }

        reset_streaming_block_fallback_count();
        // Worker decode happens on pool threads, so the thread-local counter on
        // this thread stays 0; observe the process-wide counter as a delta
        // instead (monotonic, so concurrent tests can only add to it).
        let fast_before = global_fast_reader_selections();
        let overlaps_before = global_pipelined_dispatches();

        let mut archive = crate::RarArchive::open(std::fs::File::open(fixture).unwrap()).unwrap();
        let unpacked_size = archive.metadata().members[0]
            .unpacked_size
            .expect("member declares its size");
        assert!(unpacked_size > crate::decompress::lz::staged_input::LOGICAL_CAPACITY as u64);

        // `verify` checks CRC32 and BLAKE2sp against the stored hashes, so a
        // clean extraction is the byte-identical assertion.
        let options = crate::ExtractOptions {
            verify: true,
            ..crate::ExtractOptions::default()
        };
        let extracted = archive.extract_member(0, &options, None).unwrap();
        assert_eq!(extracted.to_bytes().unwrap().len() as u64, unpacked_size);

        // Straddling blocks are deferred to the next staged round, so the
        // checked mid-block reader is never reached for this member.
        assert_eq!(streaming_block_fallback_count(), 0);
        // ...and block decode — on whichever pool thread it landed — took the
        // bounded fast reader over the padded stage.
        assert!(global_fast_reader_selections() > fast_before);
        // A member this wide runs many batches per staged round, so the staged
        // controller must have hidden applies under worker decode. `verify`
        // above is the byte-identical assertion for that pipelined output.
        if rar_decode_worker_count() > 1 {
            assert!(
                global_pipelined_dispatches() > overlaps_before,
                "staged rounds never overlapped a batch with an apply"
            );
        }
    }

    #[test]
    fn phase_diagnostics_follow_process_opt_in_contract() {
        if rar_decode_worker_count() <= 1 || !rar5_solid_hydrated() {
            return;
        }

        let run = |enabled: bool| {
            let mut command = std::process::Command::new(std::env::current_exe().unwrap());
            command
                .arg("hydrated_multiblock_extraction_dispatches_controller")
                .arg("--nocapture")
                .arg("--test-threads=1")
                .env_remove("RARPAR_BENCH_PHASES");
            if enabled {
                command.env("RARPAR_BENCH_PHASES", "1");
            }
            command.output().unwrap()
        };

        let enabled = run(true);
        assert!(enabled.status.success());
        let enabled_log = format!(
            "{}{}",
            String::from_utf8_lossy(&enabled.stdout),
            String::from_utf8_lossy(&enabled.stderr)
        );
        for phase in ["staging", "header_scan", "worker_decode", "serial_apply"] {
            assert!(
                enabled_log.contains(&format!("RARPAR_BENCH_PHASE {{\"phase\":\"{phase}\"")),
                "missing {phase} marker from enabled controller run"
            );
        }

        let disabled = run(false);
        assert!(disabled.status.success());
        let disabled_log = format!(
            "{}{}",
            String::from_utf8_lossy(&disabled.stdout),
            String::from_utf8_lossy(&disabled.stderr)
        );
        assert!(!disabled_log.contains("RARPAR_BENCH_PHASE "));
    }
}
