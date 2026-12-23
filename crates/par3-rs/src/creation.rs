//! Explicit advanced creation plans over stable source identities.

use crate::runtime::{EngineFile as File, MemoryCategory, OpenBudgeted};
use std::collections::{BTreeMap, VecDeque};
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::create::{MetadataRepeats, metadata_repeats};
use crate::creation_forward::{
    FileSpan, ForwardEncoder, ForwardLayout, ForwardReader, ForwardWalk, HeldRows, Tap,
};
pub use crate::creation_input::{CreationInput, ReadAt};
use crate::creation_output::{CallerTarget, CarrierTarget, LocalTarget, OutputOrder, SinkTarget};
pub use crate::creation_output::{
    CarrierSink, CreationOutput, CreationScratch, LocalFiles, OutputFile,
};
use crate::fft::{FftCodec, FftGeometry};
use crate::gf::MulAccBatch;
use crate::packet::{
    BlockChecksum, BlockRange, CHECKSUM_PAIR_LEN, CauchyMatrixPacket, ChunkDescription, ChunkTail,
    CreatorPacket, DirectoryPacket, FftMatrixPacket, FilePacket, GaloisField, HEADER_SIZE,
    PacketBody, PacketHeader, PacketType, RootPacket, StartPacket,
};
use crate::placement::{CrcFilter, SlidingCrc, SlidingWindow};
pub use crate::runtime::ForwardUnsupported;
use crate::runtime::{EngineError, EngineResult, ExecutionOptions, Reservation};
use crate::source::{
    OwedChecks, SourceAccess, SourceId, SourceSnapshot, ensure_snapshot, read_exact_at,
};
use crate::{
    Fingerprint, FingerprintHasher, InputSetId, Packet, QUICK_HASH_LEN, RollingHasher,
    TAIL_HASH_LEN,
};

/// Codec selection. The default is [`CreationCodec::FftAuto`]. The simpler
/// [`crate::create::create`] writes Cauchy sets, as the reference does by
/// default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CreationCodec {
    /// Cauchy matrix, with a field chosen from the required indices.
    Cauchy,
    /// FFT Reed-Solomon with the smallest geometry that holds the requested
    /// recovery: see [`fft_geometry_for`]. The plan resolves this to
    /// [`CreationCodec::Fft`] once it has counted the blocks, rounds the
    /// recovery count up to whole rows of the chosen cohort count, and
    /// reports the result in [`CreationRequirements::codec`].
    #[default]
    FftAuto,
    /// FFT Reed-Solomon with an explicit geometry, optionally interleaved.
    Fft {
        /// Log2 of recovery capacity per cohort, not the number being written.
        /// The format reserves negative values for a second FFT encoder
        /// formulation that the reference implementation never writes; a
        /// plan refuses them.
        capacity_log2: i8,
        /// Extra cohorts; zero means one cohort.
        interleave: u64,
    },
}

/// The largest FFT recovery capacity of one cohort: a cohort of `n` inputs
/// and capacity `2^k` needs `n + 2^k <= 65536`, the size of GF(2^16), and
/// holds at least one input.
pub const FFT_MAX_COHORT_CAPACITY: u64 = 1 << 15;

/// The FFT geometry [`CreationCodec::FftAuto`] resolves to, for `blocks`
/// input blocks and the recovery indices `first..first + count`.
///
/// It takes the fewest cohorts `C` that fit — one whenever it does — and
/// then the smallest power-of-two capacity per cohort that holds every
/// requested index. A cohort of `ceil(blocks / C)` inputs fits when its
/// inputs plus its capacity are at most 65,536, so with one cohort any
/// recovery count up to `65536 - blocks` rounded down to a power of two is
/// held, and more inputs or recovery are split over more cohorts. `first`
/// must start a row, a multiple of `C`. Returns the codec and `count`
/// rounded up to whole rows (a multiple of `C`).
///
/// The request is refused only when no cohort count fits: with no input
/// blocks, or, for `first == 0`, when `count` exceeds
/// `FFT_MAX_COHORT_CAPACITY * blocks` (32,768 recovery blocks per input
/// block). Cauchy holds `blocks + first + count <= 65536`.
pub fn fft_geometry_for(blocks: u64, first: u64, count: u64) -> EngineResult<(CreationCodec, u64)> {
    if blocks == 0 {
        return Err(EngineError::Unsupported(
            "an FFT set needs at least one input block",
        ));
    }
    const REFUSED: EngineError = EngineError::Unsupported(
        "requested recovery exceeds every FFT geometry (32768 recovery blocks per input block)",
    );
    let field = FFT_MAX_COHORT_CAPACITY * 2;
    // Each cohort holds at most `field - 1` inputs.
    let fewest = blocks.div_ceil(field - 1);
    if first
        .checked_add(count)
        .is_none_or(|last| first == 0 && last > FFT_MAX_COHORT_CAPACITY.saturating_mul(blocks))
    {
        return Err(REFUSED);
    }
    for cohorts in fewest..=blocks {
        if !first.is_multiple_of(cohorts) {
            continue;
        }
        let inputs = blocks.div_ceil(cohorts);
        let rows = count.div_ceil(cohorts);
        let Some(capacity) = (first / cohorts + rows).max(1).checked_next_power_of_two() else {
            continue;
        };
        if capacity <= FFT_MAX_COHORT_CAPACITY
            && inputs + capacity <= field
            && let Some(count) = rows.checked_mul(cohorts)
        {
            return Ok((
                CreationCodec::Fft {
                    capacity_log2: capacity.trailing_zeros() as i8,
                    interleave: cohorts - 1,
                },
                count,
            ));
        }
    }
    Err(REFUSED)
}

/// Full-block deduplication policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Deduplication {
    /// Every input region has its own logical block.
    None,
    /// Reuse blocks and tails with identical strong fingerprints and lengths.
    Aligned,
    /// Search arbitrary byte alignments for previously seen full blocks, using
    /// CRC64 localization followed by BLAKE3 confirmation.
    Sliding,
}

/// How many copies of the set's metadata a carrier holds; see
/// [`CreationPlan::set_metadata_copies`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum MetadataCopies {
    /// As the reference writes: a whole copy at the head, then, for a
    /// carrier of `n` rows or blocks, `floor(log2 n)` further copies of every
    /// packet after the Creator packet, spread between the payload packets.
    #[default]
    Reference,
    /// The whole copy at the head of each carrier only.
    Once,
}

/// Explicit recovery-volume layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VolumeLayout {
    /// Volumes grow by powers of two.
    Variable,
    /// Every volume contains at most this many recovery packets. An
    /// interleaved volume holds whole rows, so this is rounded down to a
    /// multiple of the cohort count, and a limit below one row is refused.
    Uniform(u64),
    /// Bound each recovery carrier's bytes, including its metadata copy.
    SizeLimited(u64),
}

/// Advanced creation options. Recovery indices are global across cohorts.
#[derive(Clone, Debug)]
pub struct CreationOptions {
    /// Block size, in bytes; must be nonzero and field aligned.
    pub block_size: u64,
    /// Matrix family and geometry.
    pub codec: CreationCodec,
    /// First global recovery index to create. An interleaved set is cut into
    /// rows of one index per cohort, so this must start a row: a value that is
    /// not a multiple of the cohort count is refused.
    pub first_recovery: u64,
    /// Number of recovery packets to create. An interleaved set can only be
    /// asked for whole rows, so this must be a multiple of the cohort count.
    pub recovery_count: u64,
    /// Repeated-data treatment.
    pub deduplication: Deduplication,
    /// Also write authenticated original Data packets.
    pub store_data: bool,
    /// Recovery carrier sizing.
    pub volumes: VolumeLayout,
    /// Creator packet text.
    pub creator: String,
    /// Execution budgets and cancellation.
    pub execution: ExecutionOptions,
}

impl Default for CreationOptions {
    fn default() -> Self {
        Self {
            block_size: 1 << 20,
            codec: CreationCodec::FftAuto,
            first_recovery: 0,
            recovery_count: 1,
            deduplication: Deduplication::None,
            store_data: false,
            volumes: VolumeLayout::Variable,
            creator: crate::create::CreateOptions::default_creator(),
            execution: ExecutionOptions::for_creation(),
        }
    }
}

/// One explicitly named input. No directory discovery is performed.
#[derive(Clone, Debug)]
pub struct CreationSource {
    /// Relative path encoded in authenticated metadata.
    pub name: String,
    /// Identity resolved by the supplied source provider.
    pub source: SourceId,
}

#[derive(Clone)]
struct Piece {
    source: SourceId,
    snapshot: SourceSnapshot,
    at: u64,
    length: u64,
    offset: u64,
}
/// Consecutive full blocks read from consecutive bytes of one source.
#[derive(Clone, Copy)]
struct FullRun {
    first: u64,
    count: u64,
    source: SourceId,
    snapshot: SourceSnapshot,
    at: u64,
}

/// A block that packed tails share: no checksum, its pieces, and its fill.
struct PackedBlock {
    pieces: Vec<Piece>,
    used: u64,
}

/// The plan's logical blocks, held in [`BLOCK_BYTES`] each: one checksum per
/// block, the full blocks as runs of consecutive source bytes, and the few
/// blocks packed tails share, each with its pieces. Every piece a block reads
/// is derived from these when it is needed.
#[derive(Default)]
struct Blocks {
    /// One per block; a packed block's entry is unused.
    checksums: Vec<BlockChecksum>,
    /// Ascending by first block.
    runs: Vec<FullRun>,
    /// Ascending by block index.
    packed: Vec<(u64, PackedBlock)>,
    block_size: u64,
}

/// An External Data packet the plan writes from its checksums: its header,
/// and the blocks `first..end` it describes.
struct ExternalRun {
    header: [u8; HEADER_SIZE],
    first: usize,
    end: usize,
}

impl ExternalRun {
    fn len(&self) -> u64 {
        (HEADER_SIZE + 8 + CHECKSUM_PAIR_LEN * (self.end - self.first)) as u64
    }
}

/// What [`Blocks`] holds per block: its checksum.
const BLOCK_BYTES: usize = size_of::<BlockChecksum>();

/// What a plan keeps per carrier: its unit range and its size.
const CARRIER_BYTES: usize = size_of::<(u64, u64)>() + size_of::<u64>();

/// What a deduplicating build may hold per input block at its peak: a chunk
/// description per block and per tail, twice over (described and written),
/// the lookup maps, the packed tails and their slots.
const DEDUPLICATED_BLOCK_BYTES: usize = 1024;

/// What the plan charges per input block. Without deduplication a block is
/// its checksum, and its own data carrier when data carriers may hold one
/// block each; every file's runs, tail and chunks are in the per-file charge.
fn input_block_plan_bytes(options: &CreationOptions) -> usize {
    match options.deduplication {
        Deduplication::None if options.store_data => BLOCK_BYTES + CARRIER_BYTES,
        Deduplication::None => BLOCK_BYTES,
        Deduplication::Aligned | Deduplication::Sliding => DEDUPLICATED_BLOCK_BYTES,
    }
}

/// What the plan charges per recovery block: at most one carrier each.
const RECOVERY_BLOCK_BYTES: usize = CARRIER_BYTES;

impl Blocks {
    fn new(block_size: u64, capacity: usize) -> Self {
        Self {
            checksums: Vec::with_capacity(capacity),
            runs: Vec::new(),
            packed: Vec::new(),
            block_size,
        }
    }

    fn len(&self) -> usize {
        self.checksums.len()
    }

    fn is_empty(&self) -> bool {
        self.checksums.is_empty()
    }

    /// Add a full block read from `piece`, returning its index.
    fn push_full(&mut self, piece: &Piece, checksum: BlockChecksum) -> u64 {
        let index = self.checksums.len() as u64;
        match self.runs.last_mut() {
            Some(run)
                if run.source == piece.source
                    && run.snapshot == piece.snapshot
                    && run.first + run.count == index
                    && run.at + run.count * self.block_size == piece.at =>
            {
                run.count += 1;
            }
            _ => self.runs.push(FullRun {
                first: index,
                count: 1,
                source: piece.source,
                snapshot: piece.snapshot,
                at: piece.at,
            }),
        }
        self.checksums.push(checksum);
        index
    }

    /// Add an empty block for packed tails, returning its index.
    fn push_packed(&mut self) -> usize {
        let index = self.checksums.len();
        self.checksums.push(BlockChecksum {
            rolling_hash: 0,
            fingerprint: [0; 16],
        });
        self.packed.push((
            index as u64,
            PackedBlock {
                pieces: Vec::new(),
                used: 0,
            },
        ));
        index
    }

    fn packed_at(&self, index: usize) -> Option<&PackedBlock> {
        self.packed
            .binary_search_by_key(&(index as u64), |(at, _)| *at)
            .ok()
            .map(|at| &self.packed[at].1)
    }

    fn packed_mut(&mut self, index: usize) -> &mut PackedBlock {
        let at = self
            .packed
            .binary_search_by_key(&(index as u64), |(at, _)| *at)
            .expect("a packed block");
        &mut self.packed[at].1
    }

    /// The pieces block `index` reads, in block order.
    fn pieces(&self, index: usize) -> impl Iterator<Item = Piece> + '_ {
        let packed = self.packed_at(index);
        let full = if packed.is_some() {
            None
        } else {
            let at = self.runs.partition_point(|run| run.first <= index as u64);
            let run = &self.runs[at - 1];
            Some(Piece {
                source: run.source,
                snapshot: run.snapshot,
                at: run.at + (index as u64 - run.first) * self.block_size,
                length: self.block_size,
                offset: 0,
            })
        };
        full.into_iter().chain(
            packed
                .into_iter()
                .flat_map(|block| block.pieces.iter().cloned()),
        )
    }

    /// Runs of consecutive blocks that carry checksums, as `first..end`.
    fn checksum_runs(&self) -> Vec<(usize, usize)> {
        let mut runs = Vec::new();
        let mut start = 0;
        for (packed, _) in self.packed.iter().map(|(at, block)| (*at as usize, block)) {
            if start < packed {
                runs.push((start, packed));
            }
            start = packed + 1;
        }
        if start < self.len() {
            runs.push((start, self.len()));
        }
        runs
    }
}

struct PlannedFile {
    name: String,
    source: SourceId,
    snapshot: SourceSnapshot,
    packet: FilePacket,
}

/// Where encoded recovery rows wait for their carriers. Either way row `r`
/// of the requested range starts at byte `r * block_size`.
enum RecoverySpool<'p> {
    /// Rows the plan has held since it was built in one pass.
    Held(&'p [u8]),
    /// Every row resident, charged to the budget until the carriers are built.
    Memory {
        rows: Vec<u8>,
        _reservation: Reservation,
    },
    /// A scratch file. Fields drop in order, so it closes before its path goes.
    File {
        file: File,
        _path: crate::session_repair::ScratchFile,
    },
}

impl RecoverySpool<'_> {
    fn write(&mut self, at: u64, bytes: &[u8]) -> EngineResult<()> {
        match self {
            Self::Held(_) => return Err(EngineError::InvalidState("rows already encoded")),
            Self::Memory { rows, .. } => {
                let at = at as usize;
                rows[at..at + bytes.len()].copy_from_slice(bytes);
            }
            Self::File { file, .. } => {
                file.seek(SeekFrom::Start(at))?;
                file.write_all(bytes)?;
            }
        }
        Ok(())
    }
}

/// Read-only requirements available before any output or scratch file is created.
#[derive(Clone, Debug)]
pub struct CreationRequirements {
    /// Logical blocks after deduplication and tail packing.
    pub blocks: u64,
    /// Total original bytes described by the set.
    pub source_bytes: u64,
    /// Full blocks reused by deduplication.
    pub reused_blocks: u64,
    /// Exact recovery scratch size: the length of the spool, and so the most
    /// the scratch folder holds. A spooled file shrinks as the recovery
    /// carriers are staged; [`CreationPlan::peak_disk_bytes`] adds the
    /// staged outputs to it.
    pub scratch_bytes: u64,
    /// Bytes of one complete copy of the metadata: the whole index file, and
    /// the first copy at the head of each carrier. A carrier of `n` rows
    /// (recovery) or blocks (data) also repeats every metadata packet but the
    /// Creator packet `floor(log2(n))` more times between its payload packets,
    /// as the reference does, unless [`CreationPlan::set_metadata_copies`]
    /// chose otherwise; `output_sizes` counts those copies.
    pub metadata_bytes: u64,
    /// Exact index and carrier lengths, in execution order.
    pub output_sizes: Vec<u64>,
    /// Field stored in the Start packet.
    pub field: GaloisField,
    /// Number of cohorts, one for Cauchy.
    pub cohorts: u64,
    /// The codec the set is written with: never [`CreationCodec::FftAuto`],
    /// which the plan resolves to the FFT geometry it chose.
    pub codec: CreationCodec,
    /// Recovery packets the set will carry, after a percentage is applied
    /// and a count is completed to whole rows.
    pub recovery_count: u64,
}

/// What [`CreationPlan::execute`] will take from the plan's
/// [`ExecutionOptions::memory`] budget, from
/// [`CreationPlan::memory_requirements`]. Every allocation execution makes
/// that grows with the inputs or the recovery count is reserved from that
/// budget first, so the run never holds more than its limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct CreationMemory {
    /// Bytes the plan holds now: its metadata and layout, and the sources it
    /// kept from the hash pass, if it kept them, or the recovery data of a
    /// set with a [`CreationInput::forward`] input.
    pub retained_bytes: usize,
    /// The most of the budget execution holds at once, `retained_bytes`
    /// included, and never more than the budget's limit. It is an upper
    /// bound: execution sizes its stripes, row batches and worker pools to
    /// what the budget has free, so it takes less when the budget has less.
    pub peak_bytes: usize,
    /// The smallest [`ExecutionOptions::memory`] limit with which this
    /// plan's build, from the same sources and options, and its execution to
    /// the same `stem` and scratch folder both succeed, when nothing else
    /// shares the budget. It may exceed the plan's own limit.
    /// [`minimum_creation_memory`] gives a figure no smaller than this from
    /// counts alone.
    pub minimum_bytes: usize,
}

/// Counts that size a creation before its sources exist; see
/// [`minimum_creation_memory`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CreationShape {
    /// Sources the set will describe.
    pub files: u64,
    /// The sum over the sources of `ceil(length / block_size)`.
    pub input_blocks: u64,
    /// The bytes of every source name and of every name given to
    /// [`CreationPlan::build_with_directories`], added up.
    pub name_bytes: u64,
    /// The directories the set will describe, each counted once: those
    /// above each source name and each listed directory, and the listed
    /// directories themselves.
    pub directories: u64,
}

impl CreationShape {
    /// `files` sources covering `input_blocks` blocks between them, with
    /// `name_bytes` of names and no directories.
    #[must_use]
    pub fn new(files: u64, input_blocks: u64, name_bytes: u64) -> Self {
        Self {
            files,
            input_blocks,
            name_bytes,
            directories: 0,
        }
    }

    /// The same counts, describing `directories` directories.
    #[must_use]
    pub fn with_directories(mut self, directories: u64) -> Self {
        self.directories = directories;
        self
    }
}

/// The least [`ExecutionOptions::memory`] limit with which a plan of a set
/// of `shape` is built with `options` and executed to `stem` and
/// `scratch_directory`, computed from the counts alone: nothing is read and
/// no source need exist. The figure is never below
/// [`CreationMemory::minimum_bytes`] for any such set. It bounds the
/// metadata, the output count and the codec geometry from the counts, so it
/// can exceed what a given set needs, most for sets with many
/// deduplicated blocks. It is not for a set with a
/// [`CreationInput::forward`] input, which is encoded whole blocks at a time. `options.memory` is not used: an FFT codec's tables
/// are built once here, outside it.
pub fn minimum_creation_memory(
    options: &CreationOptions,
    shape: CreationShape,
    stem: &Path,
    scratch_directory: &Path,
) -> EngineResult<usize> {
    if options.block_size == 0 {
        return Err(EngineError::InvalidState("zero creation block size"));
    }
    let wide = |value: u64| usize::try_from(value).unwrap_or(usize::MAX);
    let (files, blocks, names, directories) = (
        wide(shape.files),
        wide(shape.input_blocks),
        wide(shape.name_bytes),
        wide(shape.directories),
    );
    let (first, count) = (options.first_recovery, options.recovery_count);
    // Every cohort count a plan of at most this many blocks may choose, and
    // the recovery count completed to whole rows of the largest.
    let (cohorts, count_bound) = match options.codec {
        CreationCodec::Cauchy => (1..=1, count),
        CreationCodec::Fft { interleave, .. } => {
            let cohorts = interleave
                .checked_add(1)
                .ok_or(EngineError::InvalidState("creation cohort overflow"))?;
            (cohorts..=cohorts, count)
        }
        CreationCodec::FftAuto if count == 0 => (1..=1, 0),
        CreationCodec::FftAuto => {
            let cohorts = match fft_geometry_for(shape.input_blocks.max(1), first, count)? {
                (CreationCodec::Fft { interleave, .. }, _) => interleave + 1,
                _ => 1,
            };
            (1..=cohorts, count.saturating_add(cohorts - 1))
        }
    };
    let codec = if count == 0 {
        CodecFloor::None
    } else {
        match options.codec {
            CreationCodec::Cauchy => CodecFloor::Cauchy(GaloisField {
                size: if shape
                    .input_blocks
                    .saturating_add(first)
                    .saturating_add(count)
                    <= 256
                {
                    1
                } else {
                    2
                },
                generator: 0,
            }),
            CreationCodec::Fft {
                capacity_log2,
                interleave,
            } => CodecFloor::Fft(FftGeometry::new(
                shape
                    .input_blocks
                    .div_ceil(interleave.saturating_add(1))
                    .max(1),
                capacity_log2,
            )?),
            CreationCodec::FftAuto => {
                // The widest capacity any cohort count reaches is one
                // cohort's, and the most inputs beside it the field allows.
                let capacity = first
                    .saturating_add(count_bound)
                    .max(1)
                    .checked_next_power_of_two()
                    .unwrap_or(u64::MAX)
                    .min(FFT_MAX_COHORT_CAPACITY);
                let inputs = shape.input_blocks.min(65536 - capacity).max(1);
                CodecFloor::Fft(FftGeometry::new(inputs, capacity.trailing_zeros() as i8)?)
            }
        }
    };
    let creator = options.creator.len();
    // A chunk description is at most 56 bytes; a file has at most two
    // without deduplication, one per block and a tail with aligned
    // deduplication, and twice that with sliding.
    let chunks = |blocks: usize| match options.deduplication {
        Deduplication::None => 2usize,
        Deduplication::Aligned => blocks.saturating_add(1),
        Deduplication::Sliding => blocks.saturating_add(1).saturating_mul(2),
    };
    let children = files.saturating_add(directories);
    // The widest packet the plan holds whole. External Data packets are
    // written from the checksums and checked by hash alone, never held.
    let widest = [
        48 + creator,
        48 + 128,
        (48 + 27usize)
            .saturating_add(names)
            .saturating_add(chunks(blocks).saturating_mul(56)),
        (48 + 64usize)
            .saturating_add(names)
            .saturating_add(children.saturating_mul(16)),
    ]
    .into_iter()
    .max()
    .unwrap_or(0);
    // Creator, Start, matrix and Root; a File packet per source and a
    // Directory packet per directory, each with its name; every child hash
    // once; and External Data runs, which only packed tail blocks separate.
    let runs = files.saturating_add(1);
    let packets = files
        .saturating_add(directories)
        .saturating_add(runs)
        .saturating_add(4);
    let metadata = (48 + creator + 3 * 192)
        .saturating_add(files.saturating_mul(48 + 27))
        .saturating_add(directories.saturating_mul(48 + 6))
        .saturating_add(names.saturating_mul(2))
        .saturating_add(children.saturating_mul(16))
        .saturating_add(
            files
                .saturating_mul(chunks(0))
                .max(chunks(blocks).saturating_add(files.saturating_mul(2)))
                .saturating_mul(56),
        )
        .saturating_add(runs.saturating_mul(56))
        .saturating_add(blocks.saturating_mul(24));
    let metadata = metadata as u64;
    let common = metadata.saturating_sub(48 + creator as u64);
    let carriers = |units: u64, per_unit: u64, extra: u64| -> u64 {
        if units == 0 {
            return 0;
        }
        let packet = options.block_size.saturating_add(extra);
        let size = |count: u64| {
            packet
                .saturating_mul(count)
                .saturating_mul(per_unit)
                .saturating_add(metadata)
                .saturating_add(common.saturating_mul(metadata_repeats(count)))
        };
        let cap = match options.volumes {
            VolumeLayout::Variable => {
                let mut pieces = 0;
                let (mut left, mut growth) = (units, 1u64);
                while left != 0 {
                    left -= left.min(growth);
                    growth = growth.saturating_mul(2);
                    pieces += 1;
                }
                return pieces;
            }
            VolumeLayout::Uniform(limit) => limit / per_unit,
            VolumeLayout::SizeLimited(bytes) => {
                let (mut low, mut high) =
                    (0, bytes.saturating_sub(metadata) / packet.max(1) / per_unit);
                while low < high {
                    let middle = low + (high - low).div_ceil(2);
                    if size(middle) <= bytes {
                        low = middle;
                    } else {
                        high = middle - 1;
                    }
                }
                low
            }
        };
        if cap == 0 { units } else { units.div_ceil(cap) }
    };
    let recovery = cohorts
        .map(|cohorts| {
            let rows = match options.codec {
                CreationCodec::FftAuto => count.div_ceil(cohorts),
                _ => count / cohorts,
            };
            carriers(rows, cohorts, 88)
        })
        .max()
        .unwrap_or(0);
    let data = if options.store_data {
        carriers(shape.input_blocks, 1, 56)
    } else {
        0
    };
    let outputs = wide(recovery.saturating_add(data).saturating_add(1));
    let mut execution = options.execution.clone();
    execution.memory = crate::runtime::MemoryBudget::new(usize::MAX);
    let floor = Floor {
        stripe: options.execution.stripe_bytes.min(64 << 10),
        files,
        plan: wide(count_bound)
            .saturating_mul(RECOVERY_BLOCK_BYTES)
            .saturating_add(creator.saturating_mul(4))
            .saturating_add(4096)
            .saturating_add(blocks.saturating_mul(input_block_plan_bytes(options)))
            .saturating_add(names.saturating_mul(16))
            .saturating_add(files.saturating_mul(2048))
            .saturating_add(directories.saturating_mul(256)),
        paths: path_cost_bytes(stem, scratch_directory, outputs),
        claims: packets.saturating_mul(CLAIM_BYTES),
        widest,
        sliding: sliding_window_bytes(options),
        owed: files.saturating_mul(OWED_BYTES),
        resident: None,
        codec,
    };
    floor.minimum(&execution, options.block_size)
}

/// What sizes the least budget a creation runs in.
struct Floor {
    /// The configured stripe, at most 64 KiB.
    stripe: usize,
    files: usize,
    /// The plan's own reservation once built.
    plan: usize,
    paths: usize,
    claims: usize,
    /// The widest metadata packet.
    widest: usize,
    sliding: usize,
    owed: usize,
    /// Set when the recovery rows may only be in memory.
    resident: Option<ResidentFloor>,
    codec: CodecFloor,
}

/// What rows held in memory change about a [`Floor`].
struct ResidentFloor {
    /// Bytes of every recovery row, held from the encode to the last carrier.
    rows: usize,
    /// Whether any carrier still streams its payloads: a data carrier does.
    streams: bool,
}

/// The codec an encode builds, for its floor.
enum CodecFloor {
    None,
    Cauchy(GaloisField),
    Fft(FftGeometry),
}

impl Floor {
    /// The least limit under which the build, then each stage of execution,
    /// finds every reservation it cannot do without. Optional ones (wider
    /// buffers, worker pools, kept sources, resident rows) are taken only
    /// from room those leave, except the FFT codec's pool, whose cost the
    /// FFT floor follows.
    fn minimum(&self, execution: &ExecutionOptions, block_size: u64) -> EngineResult<usize> {
        // The source entries, the plan, the read buffer and the sliding
        // window, all at once.
        let build = self
            .files
            .saturating_mul(64)
            .saturating_add(self.plan)
            .saturating_add(self.stripe)
            .saturating_add(self.sliding);
        let rows = self.resident.as_ref().map_or(0, |resident| resident.rows);
        let fixed = self.plan.saturating_add(self.paths).saturating_add(rows);
        let block = usize::try_from(block_size).unwrap_or(usize::MAX);
        let streamed = match &self.resident {
            Some(ResidentFloor { streams: false, .. }) => 0,
            Some(ResidentFloor { streams: true, .. }) | None => block,
        };
        let writing = writing_floor_bytes(self.stripe, self.claims, self.widest, streamed);
        let mut budget = build.max(fixed.saturating_add(writing));
        match &self.codec {
            CodecFloor::None => {}
            CodecFloor::Cauchy(field) => {
                // The field, one row, and one source stripe; a row that is
                // not in memory already also takes a stripe buffer.
                let unit = if field.size == 2 { 2 } else { 1 };
                let stripe = self.stripe.min(block) / unit * unit;
                let encode = self
                    .owed
                    .saturating_add(crate::gf::construction_cost(field))
                    .saturating_add(stripe.saturating_mul(match self.resident {
                        Some(_) => 1,
                        None => 2,
                    }))
                    .saturating_add(64);
                budget = budget.max(fixed.saturating_add(encode));
            }
            CodecFloor::Fft(geometry) => {
                let held = fixed.saturating_add(self.owed);
                let free = budget.saturating_sub(held);
                let free = crate::fft::encode_floor_bytes(*geometry, execution, block_size, free)?;
                budget = budget.max(held.saturating_add(free));
            }
        }
        Ok(budget)
    }
}

/// What a sliding search reserves for its window while the build walks.
fn sliding_window_bytes(options: &CreationOptions) -> usize {
    if options.deduplication != Deduplication::Sliding {
        return 0;
    }
    usize::try_from(options.block_size)
        .unwrap_or(usize::MAX)
        .saturating_add(options.execution.stripe_bytes.min(64 << 10))
        .saturating_add(4096)
}

/// The least the carrier stage reserves for one output; see
/// [`CreationPlan::writing_floor`]. A payload is held whole when a block
/// fits, else streamed through a stripe.
fn writing_floor_bytes(stripe: usize, claims: usize, packet: usize, block: usize) -> usize {
    stripe.saturating_add(claims).saturating_add(
        packet
            .saturating_add(512)
            .saturating_mul(2)
            .max(block.min(stripe.saturating_add(512))),
    )
}

/// What execution reserves for `outputs` destination and staging paths.
fn path_cost_bytes(stem: &Path, scratch_directory: &Path, outputs: usize) -> usize {
    stem.as_os_str()
        .len()
        .saturating_mul(4)
        .saturating_add(scratch_directory.as_os_str().len().saturating_mul(2))
        .saturating_add(1024)
        .saturating_mul(outputs)
}

/// Budget for one entry of the authenticating writer's packet index.
const CLAIM_BYTES: usize = 96;
/// Budget for one owed source check in an encode pass.
const OWED_BYTES: usize = 64;

/// A writer that counts what reaches the file into a progress scope.
struct CountedWrites<'g, W> {
    inner: W,
    progress: &'g mut crate::runtime::StageGuard,
}

impl<W: Write> Write for CountedWrites<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let written = self.inner.write(bytes)?;
        self.progress.advance(written as u64);
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
thread_local! {
    /// Whether the next execution on this thread cancels itself just before
    /// its first output is installed: after the last check that honours a
    /// cancel.
    static CANCEL_AT_FIRST_PUBLISH: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn publish_checkpoint(cancel: &crate::runtime::CancellationToken) {
    if CANCEL_AT_FIRST_PUBLISH.with(|flag| flag.replace(false)) {
        cancel.cancel();
    }
}

#[cfg(not(test))]
fn publish_checkpoint(_: &crate::runtime::CancellationToken) {}

/// Source bytes a plan kept from its hash pass, charged to the budget until
/// the encode that reads them has run.
struct ResidentSources {
    sources: BTreeMap<SourceId, Vec<u8>>,
    _reservation: Reservation,
}

/// A plan retains metadata and source slices. It holds complete sources only
/// when all of them fit under the retained ceiling, and only until execution
/// has encoded from them.
pub struct CreationPlan {
    access: Arc<dyn SourceAccess>,
    options: CreationOptions,
    files: Vec<PlannedFile>,
    /// Directory names the caller asked to describe beyond those above the
    /// file names.
    directories: Vec<String>,
    blocks: Blocks,
    /// The metadata packets the plan holds whole, Creator first.
    metadata: Vec<Vec<u8>>,
    /// The External Data packets, which follow `metadata` in every copy and
    /// are written from `blocks`.
    external: Vec<ExternalRun>,
    id: InputSetId,
    root: Fingerprint,
    matrix: Fingerprint,
    /// Recovery carriers as `(first row, rows)`, never as global recovery
    /// indices: one row is one recovery index in every cohort, so a carrier
    /// holds `rows * cohorts` Recovery Data packets and its name counts rows.
    /// With one cohort a row is a recovery index and the two agree.
    volumes: Vec<(u64, u64)>,
    /// Data carriers as `(first block, blocks)`. Blocks are not interleaved, so
    /// these stay in block terms whatever the codec is.
    data_volumes: Vec<(u64, u64)>,
    /// Whether carriers repeat the metadata between their payload packets.
    /// An embedded carrier keeps the single copy its container layout sized.
    repeat_metadata: bool,
    requirements: CreationRequirements,
    /// Every source as the hash pass read it, when all of them fit; the
    /// encode then reads them from here rather than from the provider.
    resident: std::sync::RwLock<Option<ResidentSources>>,
    /// The recovery rows, when a forward input had them encoded as it was
    /// read.
    held: Option<HeldRows>,
    _reservation: Reservation,
}

/// The Cauchy encoder's stripe: the configured stripe, at most 64 KiB and at
/// most one block, in whole field symbols of `unit` bytes.
fn cauchy_stripe(stripe_bytes: usize, block_size: u64, unit: usize) -> EngineResult<usize> {
    let stripe = stripe_bytes
        .min(64 << 10)
        .min(usize::try_from(block_size).unwrap_or(usize::MAX));
    let stripe = stripe / unit * unit;
    if stripe == 0 {
        return Err(EngineError::resource_limit(
            "minimum Cauchy encoding stripe",
        ));
    }
    Ok(stripe)
}

/// What a build does with its sources' bytes.
enum Walk {
    /// Hash them, and keep them for the encode when they fit.
    Hash,
    /// Nothing: settle the set from its lengths, every hash a placeholder.
    Lengths,
    /// Hash them and encode the recovery rows from the same read.
    Encode(ForwardWalk),
}

/// The field of a set of `blocks` blocks in `cohorts` cohorts whose recovery
/// indices end before `last`, once the codec's geometry is settled, or the
/// refusal of a geometry no field holds.
fn settled_field(
    options: &CreationOptions,
    blocks: u64,
    cohorts: u64,
    last: u64,
) -> EngineResult<GaloisField> {
    let field = match options.codec {
        CreationCodec::FftAuto => {
            return Err(EngineError::InvalidState("unresolved FFT geometry"));
        }
        CreationCodec::Cauchy => {
            let total = blocks
                .checked_add(last)
                .ok_or(EngineError::InvalidState("Cauchy geometry overflow"))?;
            if total > 65536 {
                return Err(EngineError::Unsupported("Cauchy geometry exceeds field"));
            }
            if blocks == 0 {
                GaloisField {
                    size: 0,
                    generator: 0,
                }
            } else if total <= 256 {
                GaloisField {
                    size: 1,
                    generator: 0x1d,
                }
            } else {
                GaloisField {
                    size: 2,
                    generator: 0x100b,
                }
            }
        }
        CreationCodec::Fft { capacity_log2, .. } => {
            let geometry = FftGeometry::new(blocks.div_ceil(cohorts), capacity_log2)?;
            if last
                > (geometry.capacity() as u64)
                    .checked_mul(cohorts)
                    .ok_or(EngineError::InvalidState("FFT capacity overflow"))?
            {
                return Err(EngineError::InvalidState(
                    "requested recovery exceeds FFT capacity",
                ));
            }
            if geometry.field_bytes() == 2
                && !geometry.is_trivial()
                && !options.block_size.is_multiple_of(2)
            {
                return Err(EngineError::InvalidState(
                    "creation block is not field aligned",
                ));
            }
            if last == 1 {
                // The reference records no field when the set carries a
                // single recovery block, whatever capacity the matrix
                // reserves. (Its other case, a requested capacity of one
                // with no recovery blocks, is not expressible here: a set
                // without recovery records the geometry's field.) The block
                // is still the first transform parity of the reserved
                // capacity: the XOR of the inputs only when that capacity
                // is one.
                GaloisField {
                    size: 0,
                    generator: 0,
                }
            } else {
                GaloisField {
                    size: geometry.field_bytes() as u8,
                    generator: if geometry.field_bytes() == 1 {
                        0x1d
                    } else {
                        0x2d
                    },
                }
            }
        }
    };
    if field.size == 2 && !options.block_size.is_multiple_of(2) {
        return Err(EngineError::InvalidState(
            "creation block is not field aligned",
        ));
    }
    Ok(field)
}

impl CreationPlan {
    /// Read and hash explicit sources, then expose exact output and scratch
    /// requirements. Holes and changed generations are typed failures.
    /// File, quick-prefix, block, and tail hashes share one source pass; sliding
    /// deduplication additionally reads candidate windows. A source of 8 MiB
    /// or more hashed on a pool is read in the shape
    /// [`ExecutionOptions::read_strategy`] names; otherwise, and under
    /// [`ReadStrategy::Sequential`](crate::runtime::ReadStrategy::Sequential),
    /// forward readers are used when available, with at most one retained
    /// input handle per file. Every shape makes the same reads and the same
    /// set.
    ///
    /// When every source fits beside the plan under
    /// [`ExecutionOptions::retained_bytes`] and the budget has room for it,
    /// the hash pass keeps the bytes it reads and execution encodes from
    /// them, so each source is read once. Otherwise execution reads the
    /// sources again. The packets and recovery data are the same either way.
    ///
    /// The [`Stage::Create`](crate::runtime::Stage::Create) scope a build
    /// opens counts the source bytes the hash pass has walked and ends at the
    /// sum of the source lengths. Cancellation is checked before every chunk
    /// and every read.
    ///
    /// The inputs are stored in the reference's order — longest file tail
    /// (size modulo block size) first, then largest file, then name — whatever order `sources` lists
    /// them in. That order is decided from the source sizes alone, before any
    /// byte is read, so it costs no extra I/O.
    pub fn build(
        access: Arc<dyn SourceAccess>,
        sources: &[CreationSource],
        options: CreationOptions,
    ) -> EngineResult<Self> {
        Self::build_ordered(access, sources, &[], options, true, None, Walk::Hash)
    }

    /// [`Self::build`], or [`Self::build_with_recovery_percent`] when
    /// `recovery_percent` is given, for a set that also describes
    /// `directories`: relative, `/`-separated directory names that need hold
    /// no source, such as empty folders. The directories above each source
    /// name are described without being listed, as are those above each name
    /// given here. A name is checked by the rules a source name is, and one
    /// that is also a source name, or lies beneath one, is refused. Given
    /// the same names, the set describes them exactly as
    /// [`crate::create::create`] does for
    /// [`InputSpec::with_directories`](crate::create::InputSpec::with_directories).
    pub fn build_with_directories(
        access: Arc<dyn SourceAccess>,
        sources: &[CreationSource],
        directories: &[String],
        mut options: CreationOptions,
        recovery_percent: Option<u32>,
    ) -> EngineResult<Self> {
        if recovery_percent.is_some() {
            options.recovery_count = 0;
        }
        Self::build_ordered(
            access,
            sources,
            directories,
            options,
            true,
            recovery_percent,
            Walk::Hash,
        )
    }

    /// [`Self::build`] from what the caller holds: files by path, readers at
    /// any offset, streams that can be read once, or a mixture. Source ids in
    /// errors are the index into `inputs`.
    /// Without a stream every input is read and checked as [`Self::build`] and
    /// [`Self::execute`] read theirs. The set is the same bytes whichever kind
    /// each input is.
    ///
    /// With an input that can only be read forward ([`CreationInput::forward`])
    /// the whole set is made in one pass: every input is read once, here, and
    /// the recovery data is encoded as it is hashed. The plan then holds the
    /// recovery data, charged to [`ExecutionOptions::memory`] until it is
    /// dropped, and can be executed more than once, to any output; `scratch`
    /// is not used. Inputs that are not forward are still checked, when it is
    /// executed, to be the files that were read.
    ///
    /// The encode holds whole blocks beside the recovery data: for Cauchy a
    /// batch of them, usually 32 and fewer in a small budget; for the FFT
    /// codecs one block for each recovery block their capacity allows, which
    /// is a power of two at least the count asked for, and as many again when
    /// the set has more input blocks than that. A budget without room is
    /// refused as [`EngineError::ResourceLimit`] before any input is read.
    /// Where files can be opened at any offset, [`CreationInput::path`] and
    /// [`CreationInput::positioned`] make the same set in much less memory.
    pub fn from_inputs(inputs: Vec<CreationInput>, options: CreationOptions) -> EngineResult<Self> {
        Self::from_inputs_with_directories(inputs, &[], options, None)
    }

    /// [`Self::from_inputs`] for a set that also describes `directories`, and
    /// sizes its recovery by `recovery_percent` when that is given: see
    /// [`Self::build_with_directories`].
    pub fn from_inputs_with_directories(
        inputs: Vec<CreationInput>,
        directories: &[String],
        options: CreationOptions,
        recovery_percent: Option<u32>,
    ) -> EngineResult<Self> {
        let provided = crate::creation_input::provide(inputs, &options)?;
        let (access, sources) = (provided.access, provided.sources);
        if provided.streams.is_empty() {
            return Self::build_with_directories(
                access,
                &sources,
                directories,
                options,
                recovery_percent,
            );
        }
        Self::build_forward(
            access,
            &sources,
            provided.streams,
            directories,
            options,
            recovery_percent,
        )
    }

    /// Build a set some of whose sources can be read only once. The build
    /// runs first over the lengths alone, which settles the layout, the
    /// codec's geometry and the sizes and refuses whatever cannot be made;
    /// the streams are read by the second, which encodes as it hashes.
    fn build_forward(
        access: Arc<dyn SourceAccess>,
        sources: &[CreationSource],
        streams: BTreeMap<SourceId, ForwardReader>,
        directories: &[String],
        mut options: CreationOptions,
        recovery_percent: Option<u32>,
    ) -> EngineResult<Self> {
        let mut lengths = options.clone();
        if recovery_percent.is_some() {
            lengths.recovery_count = 0;
        }
        // The build that reads reports; this one is not a scope of its own.
        lengths.execution.progress = None;
        lengths.execution.diagnostics = crate::runtime::ExecutionDiagnostics::default();
        let layout = Self::build_ordered(
            Arc::clone(&access),
            sources,
            directories,
            lengths,
            true,
            recovery_percent,
            Walk::Lengths,
        )?
        .forward_layout()?;
        options.codec = layout.codec;
        options.recovery_count = layout.recovery_count;
        Self::build_ordered(
            access,
            sources,
            directories,
            options,
            true,
            None,
            Walk::Encode(ForwardWalk { streams, layout }),
        )
    }

    /// What a plan built from lengths settled, for the build that reads.
    fn forward_layout(&self) -> EngineResult<ForwardLayout> {
        let files = self
            .files
            .iter()
            .map(|file| {
                let mut span = FileSpan {
                    source: file.source,
                    snapshot: file.snapshot,
                    first: 0,
                    tail: None,
                };
                for chunk in &file.packet.chunks {
                    if let ChunkDescription::Protected {
                        first_block_index,
                        tail,
                        ..
                    } = chunk
                    {
                        span.first = first_block_index.unwrap_or(span.first);
                        if let ChunkTail::Described {
                            block_index,
                            offset,
                            ..
                        } = tail
                        {
                            span.tail = Some((*block_index, *offset));
                        }
                    }
                }
                span
            })
            .collect();
        // The stem is not known yet, so the longest file name stands in.
        let stem = "x".repeat(255);
        let scratch = CreationScratch::Memory;
        Ok(ForwardLayout {
            files,
            blocks: self.requirements.blocks,
            block_size: self.options.block_size,
            codec: self.options.codec,
            first_recovery: self.options.first_recovery,
            recovery_count: self.options.recovery_count,
            cohorts: self.requirements.cohorts,
            field: self.requirements.field,
            writing: self
                .writing_floor(scratch)
                .saturating_add(self.path_cost(Path::new(&stem), scratch)?),
        })
    }

    /// Size recovery as a percentage of the blocks left after deduplication and
    /// tail packing, rounded up to complete cohort rows. This replaces the
    /// recovery count in the options without scanning the sources again.
    pub fn build_with_recovery_percent(
        access: Arc<dyn SourceAccess>,
        sources: &[CreationSource],
        mut options: CreationOptions,
        percent: u32,
    ) -> EngineResult<Self> {
        options.recovery_count = 0;
        Self::build_ordered(
            access,
            sources,
            &[],
            options,
            true,
            Some(percent),
            Walk::Hash,
        )
    }

    /// Plan the sources in the order given. An embedded carrier lays its body
    /// out ahead of its footer, so it keeps the order its views were listed in.
    pub(crate) fn build_in_source_order(
        access: Arc<dyn SourceAccess>,
        sources: &[CreationSource],
        options: CreationOptions,
    ) -> EngineResult<Self> {
        Self::build_ordered(access, sources, &[], options, false, None, Walk::Hash)
    }

    /// The one build behind every constructor. `walk` says what it does with
    /// the sources' bytes; the layout, the codec's geometry, the volumes and
    /// every size follow from the lengths alone and are the same for each.
    fn build_ordered(
        access: Arc<dyn SourceAccess>,
        sources: &[CreationSource],
        directories: &[String],
        mut options: CreationOptions,
        reference_order: bool,
        recovery_percent: Option<u32>,
        walk: Walk,
    ) -> EngineResult<Self> {
        let (reads, keeps) = match &walk {
            Walk::Hash => (true, true),
            Walk::Lengths => (false, false),
            Walk::Encode(_) => (true, false),
        };
        let mut forward = match walk {
            Walk::Encode(forward) => Some(forward),
            Walk::Hash | Walk::Lengths => None,
        };
        // Advanced by the bytes each chunk of the walk covers, so it ends at
        // the sum of the source lengths whatever the deduplication mode.
        let mut progress = options.execution.stage(crate::runtime::Stage::Create)?;
        if options.block_size == 0 {
            return Err(EngineError::InvalidState("zero creation block size"));
        }
        let entry_bytes = sources
            .len()
            .checked_mul(64)
            .ok_or(EngineError::resource_limit("creation source entries"))?;
        if entry_bytes > options.execution.retained_bytes {
            return Err(EngineError::resource_limit("creation source entries"));
        }
        let _entries = options
            .execution
            .memory
            .reserve_as(MemoryCategory::Caches, entry_bytes)?;
        let recovery_plan_bytes = |count: u64| {
            usize::try_from(count)
                .ok()?
                .checked_mul(RECOVERY_BLOCK_BYTES)
        };
        let per_block = input_block_plan_bytes(&options);
        let mut estimate = recovery_plan_bytes(options.recovery_count)
            .and_then(|n| n.checked_add(options.creator.len().checked_mul(4)?))
            .and_then(|n| n.checked_add(4096))
            .ok_or(EngineError::resource_limit("creation plan"))?;
        let mut source_bytes = 0u64;
        let mut snapshots = Vec::with_capacity(sources.len());
        for source in sources {
            validate_name(&source.name)?;
            let snapshot = access
                .snapshot(source.source)?
                .ok_or(EngineError::Unavailable {
                    source_id: source.source,
                    offset: 0,
                })?;
            let blocks = usize::try_from(snapshot.len.div_ceil(options.block_size))
                .map_err(|_| EngineError::resource_limit("creation blocks"))?;
            estimate = estimate
                .checked_add(
                    blocks
                        .checked_mul(per_block)
                        .ok_or(EngineError::resource_limit("creation plan"))?,
                )
                .and_then(|n| n.checked_add(source.name.len().checked_mul(16)?))
                .and_then(|n| n.checked_add(2048))
                .ok_or(EngineError::resource_limit("creation plan"))?;
            source_bytes = source_bytes
                .checked_add(snapshot.len)
                .ok_or(EngineError::resource_limit("creation source size"))?;
            snapshots.push(snapshot);
        }
        for directory in directories {
            validate_name(directory)?;
            estimate = estimate
                .checked_add(directory.len().saturating_mul(16).saturating_add(256))
                .ok_or(EngineError::resource_limit("creation plan"))?;
        }
        if estimate > options.execution.retained_bytes {
            return Err(EngineError::budget_limit(
                "retained creation plan",
                estimate,
                options.execution.retained_bytes,
                options.execution.retained_bytes,
            ));
        }
        let mut reservation = options
            .execution
            .memory
            .reserve_as(MemoryCategory::Caches, estimate)?;
        // The walk reads each source front to back through one window, a
        // sequential read at a time and across chunk boundaries, as
        // verification reads; a tight budget keeps the small read.
        let longest = snapshots
            .iter()
            .map(|snapshot| snapshot.len)
            .max()
            .unwrap_or(0);
        let small = options.execution.stripe_bytes.min(64 << 10);
        let mut _scratch = if forward.is_some() {
            // The encode comes first; a wider window follows from what is
            // left.
            options
                .execution
                .memory
                .reserve_as(MemoryCategory::SourceScratch, small)?
        } else {
            crate::evidence::verification_buffer(&options.execution, longest)?
        };
        // A forward set's recovery rows and everything their encode needs
        // are admitted here, before any source is read.
        let mut build_floor = 0;
        let mut encoder = match &forward {
            None => None,
            Some(walk) => {
                // Both builds must see the same files.
                for file in &walk.layout.files {
                    ensure_snapshot(access.as_ref(), file.source, file.snapshot)?;
                }
                let spare = if longest >= crate::hash::PARALLEL_SOURCE_BYTES {
                    3 * crate::evidence::WIDE_VERIFY_BYTES
                } else {
                    2 << 20
                };
                let held = entry_bytes + small;
                let encoder = ForwardEncoder::new(&walk.layout, &options.execution, held, spare)?;
                let floor = encoder.as_ref().map_or(0, ForwardEncoder::floor);
                build_floor = held.saturating_add(estimate).saturating_add(floor);
                match crate::evidence::verification_buffer(&options.execution, longest) {
                    Ok(wide) if wide.bytes() > small => _scratch = wide,
                    Ok(_) | Err(EngineError::ResourceLimit(_)) => {}
                    Err(error) => return Err(error),
                }
                encoder
            }
        };
        // What a build must still be able to reserve once the walk starts:
        // the sliding search's window. A wide read buffer or kept sources
        // never take that room.
        let later = sliding_window_bytes(&options);
        if later > options.execution.memory.available() {
            if _scratch.bytes() > small {
                drop(_scratch);
                _scratch = options
                    .execution
                    .memory
                    .reserve_as(MemoryCategory::SourceScratch, small)?;
            }
        }
        let stripe = _scratch.bytes().max(1);
        let mut buffer = vec![0; stripe];
        // A source of at least `PARALLEL_SOURCE_BYTES` may start one pool for
        // the whole plan, admitted as verification admits one; a refusal, or
        // no room left for a parallel-hash buffer, keeps the serial walk. A
        // second buffer, taken only from what is left, lets the next read
        // overlap the hash. Sliding deduplication searches between chunks,
        // so its walk is not known in advance and stays serial.
        let large = reads
            && options.deduplication != Deduplication::Sliding
            && snapshots
                .iter()
                .any(|snapshot| snapshot.len >= crate::hash::PARALLEL_SOURCE_BYTES);
        let shared = encoder.as_ref().and_then(ForwardEncoder::pool);
        let pool = if !large {
            None
        } else if shared.is_some() {
            shared
        } else {
            match crate::runtime::WorkerPool::for_work(
                &options.execution,
                usize::MAX,
                crate::hash::PARALLEL_HASH_BYTES + (128 << 10),
            ) {
                Ok(pool) => pool.map(Arc::new),
                Err(EngineError::ResourceLimit(_)) => None,
                Err(error) => return Err(error),
            }
        };
        // Each buffer is as wide as verification's, so every pool thread
        // takes a share of the file hash and the blocks in it; a budget with
        // no room for that keeps the mebibyte the parallel hash needs. Reads
        // into them stay `stripe` bytes each.
        let mut ahead_buffers = Vec::new();
        let mut _ahead_memory = Vec::new();
        if pool.is_some() {
            let longest = usize::try_from(longest).unwrap_or(usize::MAX);
            let wide = crate::evidence::WIDE_VERIFY_BYTES
                .min(longest)
                .max(crate::hash::PARALLEL_HASH_BYTES);
            // A buffer's finished chunks wait in the ready queue until the
            // walk takes them, an entry per chunk, with the queue's slack.
            let ready = |width: usize| {
                let chunks = (width as u64 / options.block_size).saturating_add(2);
                usize::try_from(chunks)
                    .unwrap_or(usize::MAX)
                    .saturating_mul(2 * size_of::<(u64, Fingerprint, u64)>())
            };
            for width in [wide, crate::hash::PARALLEL_HASH_BYTES] {
                while ahead_buffers.len() < 2 {
                    match options.execution.memory.reserve_as(
                        MemoryCategory::SourceScratch,
                        width.saturating_add(ready(width)),
                    ) {
                        Ok(reservation) if options.execution.memory.available() >= 128 << 10 => {
                            _ahead_memory.push(reservation);
                            ahead_buffers.push(vec![0; width]);
                        }
                        Ok(_) | Err(EngineError::ResourceLimit(_)) => break,
                        Err(error) => return Err(error),
                    }
                }
                if ahead_buffers.len() == 2 || width == crate::hash::PARALLEL_HASH_BYTES {
                    break;
                }
                // Too little room for a wide pair: return what was taken and
                // try the narrow pair, so the two buffers stay one width.
                ahead_buffers.clear();
                _ahead_memory.clear();
            }
        }
        let pool = pool.filter(|_| !ahead_buffers.is_empty());
        // Taken after the planning buffers, so keeping the sources never
        // narrows the hash pass.
        let mut resident = match usize::try_from(source_bytes).ok().filter(|&bytes| {
            keeps
                && bytes != 0
                && estimate
                    .checked_add(bytes)
                    .is_some_and(|need| need <= options.execution.retained_bytes)
                && bytes.saturating_add(later) <= options.execution.memory.available()
        }) {
            Some(bytes) => match options
                .execution
                .memory
                .reserve_as(MemoryCategory::Caches, bytes)
            {
                Ok(reservation) => Some(reservation),
                Err(EngineError::ResourceLimit(_)) => None,
                Err(error) => return Err(error),
            },
            None => None,
        };
        let mut kept = BTreeMap::new();
        let mut files = Vec::new();
        // Every block a source can make, so the table is not regrown.
        let mut blocks = Blocks::new(
            options.block_size,
            snapshots
                .iter()
                .map(|snapshot| snapshot.len.div_ceil(options.block_size))
                .sum::<u64>()
                .try_into()
                .map_err(|_| EngineError::resource_limit("creation blocks"))?,
        );
        let mut full = BTreeMap::<Fingerprint, u64>::new();
        let mut locators = BTreeMap::<u64, Vec<Fingerprint>>::new();
        // Sliding only: at most 16 bytes per block, inside
        // `DEDUPLICATED_BLOCK_BYTES`.
        let mut filter = CrcFilter::new(std::iter::empty())?;
        let rolling = (options.deduplication == Deduplication::Sliding)
            .then(|| SlidingCrc::new(options.block_size));
        let mut tails = BTreeMap::<(u64, Fingerprint), (u64, u64)>::new();
        let mut packing = if options.deduplication == Deduplication::None {
            TailSlots::default()
        } else {
            TailSlots::by_block()
        };
        let mut reused = 0;
        let mut names = BTreeMap::new();
        let mut order: Vec<usize> = (0..sources.len()).collect();
        if reference_order {
            let block_size = options.block_size;
            order.sort_by(|&left, &right| {
                let (one, other) = (snapshots[left].len, snapshots[right].len);
                (other % block_size)
                    .cmp(&(one % block_size))
                    .then_with(|| other.cmp(&one))
                    .then_with(|| {
                        sources[left]
                            .name
                            .as_bytes()
                            .cmp(sources[right].name.as_bytes())
                    })
            });
        }
        for (source, snapshot) in order
            .into_iter()
            .map(|index| (&sources[index], snapshots[index]))
        {
            if names.insert(source.name.clone(), ()).is_some() {
                return Err(EngineError::InvalidState("duplicate creation path"));
            }
            let ahead_pool = pool
                .as_deref()
                .filter(|_| snapshot.len >= crate::hash::PARALLEL_SOURCE_BYTES);
            let positioned = match ahead_pool {
                Some(pool) => PositionedReads::plan(
                    access.as_ref(),
                    source.source,
                    snapshot.len,
                    (ahead_buffers[0].len(), stripe),
                    pool,
                    &options.execution,
                )?,
                None => None,
            };
            let stream = forward
                .as_mut()
                .and_then(|forward| forward.streams.remove(&source.source));
            let span = forward
                .as_ref()
                .and_then(|forward| forward.layout.files.get(files.len()).copied());
            let mut reader = PlanningReader {
                access: access.as_ref(),
                source: source.source,
                snapshot,
                options: &options.execution,
                // Sliding searches may need a second handle; keep that mode
                // usable with a one-handle shared budget. Positioned reads
                // go through the provider's cached handle instead.
                input: if let Some(stream) = stream {
                    WalkInput::Once(stream)
                } else if reads
                    && options.deduplication != Deduplication::Sliding
                    && snapshot.len != 0
                    && positioned.is_none()
                {
                    WalkInput::Provider(access.open_sequential(source.source)?)
                } else {
                    WalkInput::Provider(None)
                },
                position: 0,
                file_hash: FingerprintHasher::new(),
                quick_crc: RollingHasher::new(),
                keep: (resident.is_some() && !kept.contains_key(&source.source))
                    .then(|| vec![0; snapshot.len as usize]),
                ahead: ahead_pool.map(|pool| {
                    HashAhead::new(
                        pool.pool(),
                        &mut ahead_buffers,
                        options.block_size,
                        stripe,
                        positioned,
                    )
                }),
                window: &mut buffer,
                window_at: 0,
                window_len: 0,
                block_size: options.block_size,
                tap: match (&mut encoder, span) {
                    (Some(encoder), Some(span)) => Some(Tap { encoder, span }),
                    _ => None,
                },
                reads,
            };
            let mut chunks = Vec::new();
            let mut at = 0;
            while at < snapshot.len {
                options.execution.cancel.check()?;
                let mut length = (snapshot.len - at).min(options.block_size);
                if let Some(rolling) = &rolling
                    && length == options.block_size
                    && !locators.is_empty()
                    && let Some(shift) = find_shift(
                        access.as_ref(),
                        source.source,
                        snapshot,
                        at,
                        options.block_size,
                        &locators,
                        &filter,
                        rolling,
                        &options.execution,
                    )?
                    && shift != 0
                {
                    length = shift;
                }
                let piece = Piece {
                    source: source.source,
                    snapshot,
                    at,
                    length,
                    offset: 0,
                };
                if length == options.block_size {
                    let (hash, rolling_hash) = reader.hash_chunk(at, length, length)?;
                    let alias = (options.deduplication != Deduplication::None)
                        .then(|| full.get(&hash).copied())
                        .flatten();
                    let index = if let Some(index) = alias {
                        reused += 1;
                        index
                    } else {
                        let index = blocks.push_full(
                            &piece,
                            BlockChecksum {
                                fingerprint: hash,
                                rolling_hash,
                            },
                        );
                        // Only a deduplicating build looks blocks up again.
                        if options.deduplication != Deduplication::None {
                            full.insert(hash, index);
                        }
                        if rolling.is_some() {
                            locators.entry(rolling_hash).or_default().push(hash);
                            if !filter.insert(rolling_hash) {
                                filter = CrcFilter::new(locators.keys().copied())?;
                            }
                        }
                        index
                    };
                    if span.is_some_and(|span| span.first + at / options.block_size != index) {
                        return Err(EngineError::InvalidState("forward layout changed"));
                    }
                    append_full(&mut chunks, index, options.block_size);
                } else if length < 40 {
                    let mut bytes = vec![0; length as usize];
                    reader.read_inline(at, &mut bytes)?;
                    append_tail(
                        &mut chunks,
                        length,
                        ChunkTail::Inline(bytes),
                        options.block_size,
                    );
                } else {
                    let (hash, rolling_hash) = reader.hash_chunk(at, length, 40)?;
                    let alias = (options.deduplication != Deduplication::None)
                        .then(|| tails.get(&(length, hash)).copied())
                        .flatten();
                    let (index, offset) = if let Some(alias) = alias {
                        alias
                    } else {
                        let index = packing.take(length).unwrap_or_else(|| blocks.push_packed());
                        let block = blocks.packed_mut(index);
                        let offset = block.used;
                        block.pieces.push(Piece { offset, ..piece });
                        block.used += length;
                        packing.place(index, options.block_size - block.used);
                        tails.insert((length, hash), (index as u64, offset));
                        (index as u64, offset)
                    };
                    if span.is_some_and(|span| span.tail != Some((index, offset))) {
                        return Err(EngineError::InvalidState("forward layout changed"));
                    }
                    append_tail(
                        &mut chunks,
                        length,
                        ChunkTail::Described {
                            rolling_hash,
                            fingerprint: hash,
                            block_index: index,
                            offset,
                        },
                        options.block_size,
                    );
                }
                at += length;
                progress.advance(length);
            }
            if let WalkInput::Once(stream) = reader.input {
                stream.finish(&options.execution)?;
            }
            ensure_snapshot(access.as_ref(), source.source, snapshot)?;
            let mut fingerprint = reader.file_hash.finalize();
            if !reads && snapshot.len != 0 {
                // Files with the same packet share it, so a set whose bytes
                // are not known is sized as if no two were alike.
                fingerprint[..8].copy_from_slice(&(files.len() as u64 + 1).to_le_bytes());
            }
            if let Some(bytes) = reader.keep.take() {
                kept.insert(source.source, bytes);
            }
            files.push(PlannedFile {
                name: source.name.clone(),
                source: source.source,
                snapshot,
                packet: FilePacket {
                    name: source
                        .name
                        .rsplit('/')
                        .next()
                        .expect("validated path")
                        .to_owned(),
                    quick_rolling_hash: reader.quick_crc.finalize(),
                    fingerprint,
                    option_hashes: Vec::new(),
                    chunks,
                },
            });
        }
        let held = match encoder {
            Some(encoder) => {
                let mut held = encoder.finish()?;
                held.build_floor = build_floor;
                Some(held)
            }
            None => None,
        };
        for file in &files {
            let mut ancestor = parent(&file.name);
            while !ancestor.is_empty() {
                if names.contains_key(ancestor) {
                    return Err(EngineError::InvalidState(
                        "creation path is both a file and a directory",
                    ));
                }
                ancestor = parent(ancestor);
            }
        }
        for directory in directories {
            let mut ancestor = directory.as_str();
            while !ancestor.is_empty() {
                if names.contains_key(ancestor) {
                    return Err(EngineError::InvalidState(
                        "creation path is both a file and a directory",
                    ));
                }
                ancestor = parent(ancestor);
            }
        }
        if options.codec == CreationCodec::FftAuto {
            let wanted = match recovery_percent {
                Some(percent) => (blocks.len() as u64)
                    .checked_mul(u64::from(percent))
                    .map(|n| n.div_ceil(100))
                    .ok_or(EngineError::resource_limit("recovery percentage overflow"))?,
                None => options.recovery_count,
            };
            let (codec, count) =
                fft_geometry_for(blocks.len() as u64, options.first_recovery, wanted)?;
            options.codec = codec;
            // A count completed to whole rows keeps a little more recovery
            // metadata than the estimate admitted; the percentage path
            // below admits its own.
            if recovery_percent.is_none() && count > options.recovery_count {
                let extra = recovery_plan_bytes(count - options.recovery_count)
                    .ok_or(EngineError::resource_limit("creation plan"))?;
                estimate = estimate
                    .checked_add(extra)
                    .ok_or(EngineError::resource_limit("creation plan"))?;
                if estimate > options.execution.retained_bytes {
                    return Err(EngineError::budget_limit(
                        "retained creation plan",
                        estimate,
                        options.execution.retained_bytes,
                        options.execution.retained_bytes,
                    ));
                }
                // Kept sources give way to the plan, as they do to the
                // percentage path's recovery metadata.
                match reservation.grow_by(extra) {
                    Err(EngineError::ResourceLimit(_)) if resident.is_some() => {
                        kept.clear();
                        drop(resident.take());
                        reservation.grow_by(extra)?;
                    }
                    grown => grown?,
                }
                options.recovery_count = count;
            }
        }
        let cohorts = match options.codec {
            CreationCodec::Cauchy => 1,
            CreationCodec::FftAuto => {
                return Err(EngineError::InvalidState("unresolved FFT geometry"));
            }
            CreationCodec::Fft { interleave, .. } => interleave
                .checked_add(1)
                .ok_or(EngineError::InvalidState("creation cohort overflow"))?,
        };
        if let Some(percent) = recovery_percent {
            options.recovery_count = (blocks.len() as u64)
                .checked_mul(u64::from(percent))
                .and_then(|n| n.div_ceil(100).div_ceil(cohorts).checked_mul(cohorts))
                .ok_or(EngineError::resource_limit("recovery percentage overflow"))?;
            let extra = recovery_plan_bytes(options.recovery_count)
                .ok_or(EngineError::resource_limit("creation plan"))?;
            let retained = estimate
                .checked_add(extra)
                .ok_or(EngineError::resource_limit("creation plan"))?;
            if retained > options.execution.retained_bytes {
                return Err(EngineError::budget_limit(
                    "retained creation plan",
                    retained,
                    options.execution.retained_bytes,
                    options.execution.retained_bytes,
                ));
            }
            // Release temporary scan allocations before admitting the recovery
            // metadata. Cached sources are optional when the final count grows.
            drop((pool, ahead_buffers, _ahead_memory, buffer, _scratch));
            if resident.as_ref().is_some_and(|r| {
                r.bytes() > options.execution.retained_bytes - retained
                    || extra > options.execution.memory.available()
            }) {
                kept.clear();
                drop(resident.take());
            }
            reservation.grow_by(extra)?;
        }
        let last = options
            .first_recovery
            .checked_add(options.recovery_count)
            .ok_or(EngineError::InvalidState(
                "creation recovery range overflow",
            ))?;
        let field = settled_field(&options, blocks.len() as u64, cohorts, last)?;
        if blocks.is_empty() && options.recovery_count != 0 {
            return Err(EngineError::InvalidState(
                "recovery requested for a set with no blocks",
            ));
        }
        let requirements = CreationRequirements {
            blocks: blocks.len() as u64,
            source_bytes,
            reused_blocks: reused,
            scratch_bytes: options
                .block_size
                .checked_mul(options.recovery_count)
                .ok_or(EngineError::resource_limit("recovery scratch size"))?,
            metadata_bytes: 0,
            output_sizes: Vec::new(),
            field,
            cohorts,
            codec: options.codec,
            recovery_count: options.recovery_count,
        };
        let mut plan = Self {
            access,
            options,
            files,
            directories: directories.to_vec(),
            blocks,
            metadata: Vec::new(),
            external: Vec::new(),
            id: InputSetId::ZERO,
            root: [0; 16],
            matrix: [0; 16],
            volumes: Vec::new(),
            data_volumes: Vec::new(),
            repeat_metadata: true,
            requirements,
            resident: std::sync::RwLock::new(resident.map(|reservation| ResidentSources {
                sources: kept,
                _reservation: reservation,
            })),
            held,
            _reservation: reservation,
        };
        plan.build_metadata()?;
        plan.plan_volumes()?;
        Ok(plan)
    }

    /// Exact metadata, volume and scratch requirements before writing.
    #[must_use]
    pub fn requirements(&self) -> &CreationRequirements {
        &self.requirements
    }

    /// Planned destination names in the same order as `requirements().output_sizes`.
    /// Each yielded path is caller-owned; no files or directories are created.
    ///
    /// A recovery carrier is named for the rows it holds, not for the global
    /// recovery indices those rows expand to: `vol<first row>+<rows>`. An
    /// interleaved set therefore names its carriers the same way a
    /// non-interleaved one does, and a carrier of a set with `C` cohorts holds
    /// `rows * C` Recovery Data packets. Both numbers are zero padded to the
    /// width the largest of each reaches, so a set's names sort as text.
    pub fn output_paths<'a>(&'a self, stem: &'a Path) -> impl Iterator<Item = PathBuf> + 'a {
        self.output_suffixes().map(move |end| suffix(stem, &end))
    }

    /// [`Self::output_paths`] as names, for outputs that are not paths:
    /// `stem` followed by each output's suffix, in the same order.
    #[must_use]
    pub fn output_names(&self, stem: &str) -> Vec<String> {
        self.output_suffixes()
            .map(|end| format!("{stem}{end}"))
            .collect()
    }

    /// What each output's name adds to the stem.
    fn output_suffixes(&self) -> impl Iterator<Item = String> + '_ {
        let (recovery_start, recovery_count) = number_widths(&self.volumes);
        let (data_start, data_count) = number_widths(&self.data_volumes);
        std::iter::once(".par3".to_owned())
            .chain(self.volumes.iter().map(move |(first, count)| {
                format!(".vol{first:0recovery_start$}+{count:0recovery_count$}.par3")
            }))
            .chain(self.data_volumes.iter().map(move |(first, count)| {
                format!(".part{first:0data_start$}+{count:0data_count$}.par3")
            }))
    }

    /// Opaque identifier shared by every packet the plan will emit.
    #[must_use]
    pub fn input_set_id(&self) -> InputSetId {
        self.id
    }

    /// Choose how many metadata copies each carrier holds, and lay the
    /// carriers out again for it: a size-limited layout fits more payload
    /// packets in a carrier with fewer copies, so the carriers, their sizes
    /// and their names can change. [`MetadataCopies::Reference`] is what a
    /// plan starts with. On an error the plan keeps its earlier layout.
    pub fn set_metadata_copies(&mut self, copies: MetadataCopies) -> EngineResult<()> {
        let repeat = match copies {
            MetadataCopies::Reference => true,
            MetadataCopies::Once => false,
        };
        let earlier = (
            std::mem::take(&mut self.volumes),
            std::mem::take(&mut self.data_volumes),
            std::mem::take(&mut self.requirements.output_sizes),
            self.repeat_metadata,
        );
        self.repeat_metadata = repeat;
        if let Err(error) = self.plan_volumes() {
            (
                self.volumes,
                self.data_volumes,
                self.requirements.output_sizes,
                self.repeat_metadata,
            ) = earlier;
            return Err(error);
        }
        Ok(())
    }

    /// The most bytes, by file length, that [`Self::execute`] holds at once
    /// in the recovery spool and the staged outputs together, for a caller
    /// whose scratch folder and outputs share one filesystem. It is exact
    /// when the rows are spooled to a file (at most
    /// `requirements().scratch_bytes` of it), and an upper bound when they
    /// stay in memory. The spool gives back each recovery carrier's rows once
    /// that carrier is staged, so the figure is below the spool and the
    /// outputs added up. Installing the outputs links the staged files and
    /// copies nothing; filesystem block rounding is not counted.
    #[must_use]
    pub fn peak_disk_bytes(&self) -> u64 {
        let sizes = &self.requirements.output_sizes;
        let mut held = 0u64;
        let mut peak = self.requirements.scratch_bytes;
        for number in self.writing_order(OutputOrder::SpoolShrinks) {
            held = held.saturating_add(sizes[number]);
            let spool = match (number, self.spool_start(number)) {
                // The index goes first, beside the whole spool.
                (0, _) => self.requirements.scratch_bytes,
                (_, Some(start)) => {
                    let (_, rows) = self.volumes[number - 1];
                    start.saturating_add(
                        rows.saturating_mul(self.requirements.cohorts)
                            .saturating_mul(self.options.block_size),
                    )
                }
                (_, None) => 0,
            };
            peak = peak.max(held.saturating_add(spool));
        }
        peak
    }

    /// The order execution writes its outputs in: the index, the recovery
    /// carriers, last first when that is what `order` asks, then the data
    /// carriers.
    fn writing_order(&self, order: OutputOrder) -> impl Iterator<Item = usize> + use<> {
        let recovery = self.volumes.len();
        let total = self.requirements.output_sizes.len();
        (0..total).map(move |at| match order {
            OutputOrder::SpoolShrinks if (1..=recovery).contains(&at) => recovery + 1 - at,
            OutputOrder::SpoolShrinks | OutputOrder::Named => at,
        })
    }

    /// Where recovery carrier `number`'s rows start in the spool, or `None`
    /// for an output that is not a recovery carrier.
    fn spool_start(&self, number: usize) -> Option<u64> {
        let (first_row, _) = *self.volumes.get(number.checked_sub(1)?)?;
        Some(
            (first_row * self.requirements.cohorts - self.options.first_recovery)
                * self.options.block_size,
        )
    }

    // Assemble a single embedded file from the original body and optional ZIP
    // footer views. The appended footer aliases its existing protected chunks.
    pub(crate) fn embedded_layout(&mut self) -> EngineResult<u64> {
        if self.options.codec != CreationCodec::Cauchy
            || self.options.store_data
            || self.options.recovery_count == 0
            || self.files.is_empty()
            || self.files.len() > 2
        {
            return Err(EngineError::Unsupported("embedded creation geometry"));
        }
        let footer = self
            .files
            .iter()
            .position(|file| file.source == SourceId(1))
            .map(|index| self.files.remove(index));
        if self.files.len() != 1 || self.files[0].source != SourceId(0) {
            return Err(EngineError::InvalidState("embedded source views"));
        }
        let duplicate = footer
            .as_ref()
            .map(|file| file.packet.chunks.clone())
            .unwrap_or_default();
        self.files[0]
            .packet
            .chunks
            .extend(duplicate.iter().cloned());
        let gap = self.files[0].packet.chunks.len();
        self.files[0]
            .packet
            .chunks
            .push(ChunkDescription::Unprotected { length: 1 });
        self.files[0].packet.chunks.extend(duplicate);
        self.files[0].packet.quick_rolling_hash = 0;
        self.files[0].packet.fingerprint = [0; 16];
        self.build_metadata()?;
        let metadata_size = self.requirements.metadata_bytes;
        let packet_bytes = self
            .options
            .block_size
            .checked_add(88)
            .and_then(|size| size.checked_mul(self.options.recovery_count))
            .and_then(|size| size.checked_add(metadata_size))
            .ok_or(EngineError::resource_limit("embedded packet bytes"))?;
        self.files[0].packet.chunks[gap] = ChunkDescription::Unprotected {
            length: packet_bytes,
        };
        let size = self.options.execution.stripe_bytes.min(64 << 10);
        let _memory = self
            .options
            .execution
            .memory
            .reserve_as(MemoryCategory::OutputStaging, size)?;
        let mut buffer = vec![0; size];
        let mut hash = FingerprintHasher::new();
        let mut feed = |source: SourceId, snapshot: SourceSnapshot| -> EngineResult<()> {
            let mut at = 0;
            while at < snapshot.len {
                self.options.execution.cancel.check()?;
                let take = (snapshot.len - at).min(size as u64) as usize;
                read_exact_at(
                    &self.options.execution.diagnostics,
                    self.access.as_ref(),
                    source,
                    at,
                    &mut buffer[..take],
                )?;
                hash.update(&buffer[..take]);
                at += take as u64;
            }
            ensure_snapshot(self.access.as_ref(), source, snapshot)
        };
        feed(self.files[0].source, self.files[0].snapshot)?;
        if let Some(footer) = &footer {
            feed(footer.source, footer.snapshot)?;
        }
        // The reference concatenates protected chunks for the file hash.
        // Embedded packet bytes contribute neither bytes nor zero padding.
        if let Some(footer) = &footer {
            let mut at = 0;
            while at < footer.snapshot.len {
                self.options.execution.cancel.check()?;
                let take = (footer.snapshot.len - at).min(size as u64) as usize;
                read_exact_at(
                    &self.options.execution.diagnostics,
                    self.access.as_ref(),
                    footer.source,
                    at,
                    &mut buffer[..take],
                )?;
                hash.update(&buffer[..take]);
                at += take as u64;
            }
            ensure_snapshot(self.access.as_ref(), footer.source, footer.snapshot)?;
        }
        self.files[0].packet.fingerprint = hash.finalize();
        self.build_metadata()?;
        if self.requirements.metadata_bytes != metadata_size {
            return Err(EngineError::InvalidState(
                "embedded metadata length changed",
            ));
        }
        self.options.volumes = VolumeLayout::Uniform(self.options.recovery_count);
        self.repeat_metadata = false;
        self.volumes.clear();
        self.data_volumes.clear();
        self.requirements.output_sizes.clear();
        self.plan_volumes()?;
        self.requirements.source_bytes =
            self.files[0]
                .packet
                .chunks
                .iter()
                .try_fold(0u64, |total, chunk| {
                    total
                        .checked_add(chunk.length())
                        .ok_or(EngineError::resource_limit("embedded file length"))
                })?;
        Ok(packet_bytes)
    }

    /// Assemble one embedded file per host from its body view and an optional
    /// tail view, planned in that order as `SourceId(2k)` and `SourceId(2k+1)`.
    /// Each file becomes `body, gap, tail`: the gap is one unprotected chunk
    /// holding a format prefix of `prefix(k, carrier)` bytes and then host `k`'s
    /// carrier, which is the whole metadata and `counts[k]` recovery packets,
    /// taken in host order from one contiguous recovery range. The file
    /// fingerprint covers the body and the tail, so it is the fingerprint of
    /// the host as it was before insertion. Returns each host's gap as
    /// `(prefix, carrier)` lengths.
    pub(crate) fn embedded_set_layout(
        &mut self,
        tails: &[bool],
        counts: &[u64],
        prefix: &dyn Fn(usize, u64) -> u64,
    ) -> EngineResult<Vec<(u64, u64)>> {
        if self.options.codec != CreationCodec::Cauchy
            || self.options.store_data
            || tails.len() != counts.len()
            || tails.is_empty()
            || counts.iter().sum::<u64>() != self.options.recovery_count
            || self.options.recovery_count == 0
        {
            return Err(EngineError::Unsupported("embedded creation geometry"));
        }
        let mut views: BTreeMap<SourceId, PlannedFile> = std::mem::take(&mut self.files)
            .into_iter()
            .map(|file| (file.source, file))
            .collect();
        let mut tail_views = Vec::new();
        for (host, &tail) in tails.iter().enumerate() {
            let mut file = views
                .remove(&SourceId(2 * host as u64))
                .ok_or(EngineError::InvalidState("embedded source views"))?;
            let tail = if tail {
                Some(
                    views
                        .remove(&SourceId(2 * host as u64 + 1))
                        .ok_or(EngineError::InvalidState("embedded source views"))?,
                )
            } else {
                None
            };
            // The quick hash covers the first 16 KiB of the host, which is
            // the body only when the body reaches that far.
            if file.snapshot.len < 16 * 1024 {
                file.packet.quick_rolling_hash = 0;
            }
            file.packet
                .chunks
                .push(ChunkDescription::Unprotected { length: 1 });
            if let Some(tail) = &tail {
                file.packet
                    .chunks
                    .extend(tail.packet.chunks.iter().cloned());
            }
            tail_views.push(tail);
            self.files.push(file);
        }
        if !views.is_empty() {
            return Err(EngineError::InvalidState("embedded source views"));
        }
        let size = self.options.execution.stripe_bytes.min(64 << 10);
        let _memory = self
            .options
            .execution
            .memory
            .reserve_as(MemoryCategory::OutputStaging, size)?;
        let mut buffer = vec![0; size];
        for (file, tail) in self.files.iter_mut().zip(&tail_views) {
            let Some(tail) = tail else { continue };
            // The fingerprint of body and tail together needs the body again.
            let mut hash = FingerprintHasher::new();
            for (source, snapshot) in [(file.source, file.snapshot), (tail.source, tail.snapshot)] {
                let mut at = 0;
                while at < snapshot.len {
                    self.options.execution.cancel.check()?;
                    let take = (snapshot.len - at).min(size as u64) as usize;
                    read_exact_at(
                        &self.options.execution.diagnostics,
                        self.access.as_ref(),
                        source,
                        at,
                        &mut buffer[..take],
                    )?;
                    hash.update(&buffer[..take]);
                    at += take as u64;
                }
                ensure_snapshot(self.access.as_ref(), source, snapshot)?;
            }
            file.packet.fingerprint = hash.finalize();
        }
        self.build_metadata()?;
        let metadata_size = self.requirements.metadata_bytes;
        let packet = self
            .options
            .block_size
            .checked_add(88)
            .ok_or(EngineError::resource_limit("embedded packet bytes"))?;
        let mut gaps = Vec::with_capacity(counts.len());
        for (host, (file, &count)) in self.files.iter_mut().zip(counts).enumerate() {
            let carrier = packet
                .checked_mul(count)
                .and_then(|bytes| bytes.checked_add(metadata_size))
                .ok_or(EngineError::resource_limit("embedded packet bytes"))?;
            let lead = prefix(host, carrier);
            let gap = file
                .packet
                .chunks
                .iter_mut()
                .find(|chunk| matches!(chunk, ChunkDescription::Unprotected { .. }))
                .expect("planned gap");
            *gap = ChunkDescription::Unprotected {
                length: lead
                    .checked_add(carrier)
                    .ok_or(EngineError::resource_limit("embedded gap"))?,
            };
            gaps.push((lead, carrier));
        }
        self.build_metadata()?;
        if self.requirements.metadata_bytes != metadata_size {
            return Err(EngineError::InvalidState(
                "embedded metadata length changed",
            ));
        }
        self.repeat_metadata = false;
        self.volumes.clear();
        self.data_volumes.clear();
        self.requirements.output_sizes.clear();
        let mut first = self.options.first_recovery;
        for &count in counts {
            self.volumes.push((first, count));
            self.requirements
                .output_sizes
                .push(packet * count + metadata_size);
            first += count;
        }
        self.requirements.source_bytes = self
            .files
            .iter()
            .flat_map(|file| file.packet.chunks.iter())
            .try_fold(0u64, |total, chunk| total.checked_add(chunk.length()))
            .ok_or(EngineError::resource_limit("embedded file length"))?;
        Ok(gaps)
    }

    /// Encode once and write host `k`'s carrier, its metadata and then its
    /// recovery packets, to `outs[k]`, after `before(k)` has run. Sources are
    /// checked as [`Self::execute`] checks them.
    pub(crate) fn write_embedded_set<W: Write>(
        &self,
        outs: &mut [W],
        scratch_directory: &Path,
        mut before: impl FnMut(usize, &mut W) -> EngineResult<()>,
        mut after: impl FnMut(usize, &mut W) -> EngineResult<()>,
    ) -> EngineResult<()> {
        let _progress = self
            .options
            .execution
            .stage(crate::runtime::Stage::Create)?;
        if self.volumes.len() != outs.len() || !self.data_volumes.is_empty() {
            return Err(EngineError::InvalidState("embedded carrier layout"));
        }
        for file in &self.files {
            ensure_snapshot(self.access.as_ref(), file.source, file.snapshot)?;
        }
        let mut spool = self.encode(CreationScratch::Directory(scratch_directory))?;
        for (index, out) in outs.iter_mut().enumerate() {
            before(index, out)?;
            self.write_output(index + 1, &mut spool, out)?;
            after(index, out)?;
        }
        drop(spool);
        for file in &self.files {
            ensure_snapshot(self.access.as_ref(), file.source, file.snapshot)?;
        }
        Ok(())
    }

    /// Each embedded file's fingerprint, in host order.
    pub(crate) fn embedded_fingerprints(&self) -> Vec<[u8; 16]> {
        self.files
            .iter()
            .map(|file| file.packet.fingerprint)
            .collect()
    }

    /// Execute into explicit local output and scratch directories. Existing
    /// destinations are never replaced. Every carrier is staged and authenticated
    /// before installation; scratch storage is removed after success.
    ///
    /// Outputs are flushed from application buffers but never synchronized
    /// to storage: no storage barrier is issued. A caller that
    /// needs durability synchronizes the returned paths, and their parent
    /// directories if it wants the installation itself to survive a crash.
    ///
    /// A cancel through [`ExecutionOptions::cancel`] is honoured until the
    /// outputs start to be installed: the call returns
    /// [`EngineError::Cancelled`] and leaves no output, no staged
    /// temporary beside the outputs and no spool in `scratch_directory`. A
    /// cancel after the first output is installed is not honoured: the call
    /// installs the rest and returns `Ok`.
    ///
    /// Progress, through [`ExecutionOptions::progress`]: the
    /// [`Stage::Encode`](crate::runtime::Stage::Encode) scopes count
    /// recovery bytes, one scope per cohort, together
    /// `requirements().scratch_bytes`; a
    /// [`Stage::Carrier`](crate::runtime::Stage::Carrier) scope then counts
    /// the bytes written to the staged outputs and ends at the sum of
    /// `requirements().output_sizes`; the enclosing
    /// [`Stage::Create`](crate::runtime::Stage::Create) scope counts the
    /// outputs installed. An encode the budget refuses beside the plan's
    /// kept sources runs again from the start in a new scope.
    pub fn execute(&self, stem: &Path, scratch_directory: &Path) -> EngineResult<Vec<PathBuf>> {
        // One for a source, one for the spool, one for the output.
        let (mut progress, _paths) =
            self.begin_set(stem, CreationScratch::Directory(scratch_directory), 3)?;
        let destinations: Vec<_> = self.output_paths(stem).collect();
        self.write_set(
            LocalTarget::new(&destinations, &self.options.execution),
            CreationScratch::Directory(scratch_directory),
            &mut progress,
        )?;
        Ok(destinations)
    }

    /// Execute into `output`, returning the names of the files it was given,
    /// in the order of [`Self::output_names`]. The set, its carriers and
    /// their bytes are those [`Self::execute`] writes.
    ///
    /// Each file is written front to back, its packets proven as they are
    /// written, one file at a time. `output` is committed once every file is
    /// finished and no source has changed; any failure before that, a cancel
    /// included, aborts it: see [`CreationOutput`]. A cancel is not honoured
    /// once the commit has begun. Progress is reported as [`Self::execute`]
    /// reports it, with the outputs counted together when the commit returns.
    pub fn execute_to(
        &self,
        stem: &str,
        output: &dyn CreationOutput,
        scratch: CreationScratch<'_>,
    ) -> EngineResult<Vec<String>> {
        let (mut progress, _paths) = self.begin_set(Path::new(stem), scratch, 0)?;
        let names = self.output_names(stem);
        self.write_set(CallerTarget::new(output, &names), scratch, &mut progress)?;
        Ok(names)
    }

    /// Execute into `sink`: every carrier in the order of
    /// [`Self::output_names`], each front to back. A sink cannot undo what it
    /// was given, and the sources are checked for a last time after the last
    /// carrier, so after an error the carriers it holds are not a set.
    pub fn write_carriers(
        &self,
        stem: &str,
        sink: &mut dyn CarrierSink,
        scratch: CreationScratch<'_>,
    ) -> EngineResult<()> {
        let (mut progress, _paths) = self.begin_set(Path::new(stem), scratch, 0)?;
        let names = self.output_names(stem);
        self.write_set(SinkTarget::new(sink, &names), scratch, &mut progress)
    }

    /// Open an execution: its progress scope, the checks that come before
    /// anything is named, and the room its output names take.
    fn begin_set(
        &self,
        stem: &Path,
        scratch: CreationScratch<'_>,
        handles: usize,
    ) -> EngineResult<(crate::runtime::StageGuard, Reservation)> {
        let progress = self
            .options
            .execution
            .stage(crate::runtime::Stage::Create)?;
        if self.options.execution.open_handles < handles {
            return Err(EngineError::resource_limit(
                "creation requires three open handles",
            ));
        }
        for file in &self.files {
            ensure_snapshot(self.access.as_ref(), file.source, file.snapshot)?;
        }
        let paths = self.options.execution.memory.reserve_as(
            MemoryCategory::OutputStaging,
            self.path_cost(stem, scratch)?,
        )?;
        Ok((progress, paths))
    }

    /// Encode, write every output through `target`, and commit it.
    fn write_set<T: CarrierTarget>(
        &self,
        mut target: T,
        scratch: CreationScratch<'_>,
        progress: &mut crate::runtime::StageGuard,
    ) -> EngineResult<()> {
        target.prepare()?;
        let mut spool = self.encode_sources(scratch)?;
        // Sources kept for the data carriers give way to what writing needs.
        if self.options.execution.memory.available() < self.writing_floor(scratch) {
            self.release_resident();
        }
        // Bytes handed to the outputs, ending at the sum of
        // `requirements().output_sizes`.
        let mut writing = self
            .options
            .execution
            .stage(crate::runtime::Stage::Carrier)?;
        // The spool is scratch this process reads back and deletes; nothing
        // makes it durable. Written last first, recovery carriers let a
        // spooled file give back each carrier's rows, the end of what it
        // holds, once that carrier is staged; see `Self::peak_disk_bytes`.
        for number in self.writing_order(T::ORDER) {
            self.options.execution.cancel.check()?;
            let buffer_size = self.options.execution.stripe_bytes.min(64 << 10);
            let _output_buffer = self
                .options
                .execution
                .memory
                .reserve_as(MemoryCategory::OutputStaging, buffer_size)?;
            // The writer's index of the metadata packets it may meet.
            let _claims = self
                .options
                .execution
                .memory
                .reserve_as(MemoryCategory::OutputStaging, self.claim_bytes())?;
            let len = self.requirements.output_sizes[number];
            target.begin(number, len)?;
            // Packets are authenticated as the buffer hands them to the
            // output, so a carrier is never read back. A streamed payload is
            // read twice, once to hash and once to write; this is what proves
            // the second read wrote what the first one hashed.
            let mut out = std::io::BufWriter::with_capacity(
                buffer_size,
                crate::ingest::AuthenticatingWriter::new(
                    CountedWrites {
                        inner: &mut target,
                        progress: &mut writing,
                    },
                    self.id,
                    self.options.execution.clone(),
                )
                .with_known(&self.metadata)
                .with_streamed(self.external_headers()),
            );
            // An output that failed is not written to again: taking the
            // buffer apart drops what it holds, where dropping it whole would
            // try to write that.
            if let Err(error) = self.write_output(number, &mut spool, &mut out) {
                drop(out.into_parts());
                return Err(error);
            }
            match out.into_inner() {
                // An output starts empty and is written from its start, so
                // the bytes counted are its length.
                Ok(out) => out.finish(len)?,
                Err(error) => {
                    let (error, out) = error.into_parts();
                    drop(out.into_parts());
                    return Err(error.into());
                }
            }
            target.finish()?;
            if T::ORDER == OutputOrder::SpoolShrinks
                && let RecoverySpool::File { file, .. } = &mut spool
                && let Some(start) = self.spool_start(number)
            {
                file.set_len(start)?;
            }
        }
        drop(writing);
        drop(spool);
        self.release_resident();
        for file in &self.files {
            ensure_snapshot(self.access.as_ref(), file.source, file.snapshot)?;
        }
        // The last point a cancel is honoured. Once the first output is
        // published the rest follow: stopping part way would leave a partial
        // set at the destinations, so a cancel from here on is not honoured
        // and the call completes, as `par2-rs` creation does.
        self.options.execution.cancel.check()?;
        publish_checkpoint(&self.options.execution.cancel);
        target.commit(progress)
    }

    /// [`Self::encode`], from the resident sources when the plan kept them.
    /// An encode the budget refuses beside them runs again reading the
    /// sources, so keeping them never refuses a creation. They stay only
    /// while data carriers still need their blocks.
    fn encode_sources(&self, scratch: CreationScratch<'_>) -> EngineResult<RecoverySpool<'_>> {
        if let Some(held) = &self.held {
            return Ok(RecoverySpool::Held(&held.rows));
        }
        let spool = match self.encode(scratch) {
            Err(EngineError::ResourceLimit(_)) if self.release_resident() => self.encode(scratch),
            spool => spool,
        }?;
        if self.data_volumes.is_empty() {
            self.release_resident();
        }
        Ok(spool)
    }

    /// Drop the resident sources, returning whether there were any.
    fn release_resident(&self) -> bool {
        self.resident
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .is_some()
    }

    /// Encode the recovery rows into a spool: resident when they fit the
    /// budget, otherwise a file where `scratch` allows one.
    fn encode(&self, scratch: CreationScratch<'_>) -> EngineResult<RecoverySpool<'_>> {
        // A pass owes a check of every source it read, so the owed set can
        // hold one entry per source.
        let _owed = if self.options.recovery_count == 0 {
            None
        } else {
            Some(
                self.options
                    .execution
                    .memory
                    .reserve_as(MemoryCategory::Caches, self.owed_bytes())?,
            )
        };
        Ok(match self.options.codec {
            _ if self.options.recovery_count == 0 => RecoverySpool::Memory {
                rows: Vec::new(),
                _reservation: self
                    .options
                    .execution
                    .memory
                    .reserve_as(MemoryCategory::OutputStaging, 0)?,
            },
            CreationCodec::Cauchy => {
                // What building the field really peaks at, quoted by the
                // field itself rather than guessed, so creation and repair
                // refuse the same budget for the same set.
                let _field = self.options.execution.memory.reserve_as(
                    MemoryCategory::CodecTables,
                    crate::gf::construction_cost(&self.requirements.field),
                )?;
                match crate::gf::for_set(&self.requirements.field)? {
                    crate::gf::AnyField::Gf8(field) => self.encode_cauchy(field, scratch)?,
                    crate::gf::AnyField::Gf16(field) => self.encode_cauchy(field, scratch)?,
                }
            }
            CreationCodec::FftAuto => {
                return Err(EngineError::InvalidState("unresolved FFT geometry"));
            }
            CreationCodec::Fft { capacity_log2, .. } => {
                let cohorts = self.requirements.cohorts;
                let geometry =
                    FftGeometry::new((self.blocks.len() as u64).div_ceil(cohorts), capacity_log2)?;
                let codec = FftCodec::new(geometry, self.options.execution.clone())?;
                let admitted = self
                    .recovery_spool(codec.encode_stripe_bytes(self.options.block_size), scratch)?;
                let (codec, mut spool) = match admitted {
                    Some(spool) => (codec, spool),
                    None => {
                        // The rows come first, and the codec sizes its pool
                        // and stripes to the room they leave.
                        drop(codec);
                        let spool = self.resident_rows(self.owed_bytes())?;
                        (
                            FftCodec::new(geometry, self.options.execution.clone())?,
                            spool,
                        )
                    }
                };
                let end = self.options.first_recovery + self.options.recovery_count;
                for cohort in 0..cohorts.min(self.options.recovery_count) {
                    let cohort = (cohort + self.options.first_recovery) % cohorts;
                    let first = self.options.first_recovery
                        + (cohort + cohorts - self.options.first_recovery % cohorts) % cohorts;
                    if first >= end {
                        continue;
                    }
                    let count = (end - first).div_ceil(cohorts);
                    // Reads are settled before the next spool write, so a
                    // write never precedes a check of the bytes before it.
                    let owed = OwedChecks::default();
                    codec.encode_shared(
                        self.options.block_size,
                        (first / cohorts) as usize,
                        count as usize,
                        |index, offset, out| {
                            let global = cohort + index as u64 * cohorts;
                            if global >= self.blocks.len() as u64 {
                                out.fill(0);
                                Ok(())
                            } else {
                                self.read_block(global as usize, offset, out, Some(&owed))
                            }
                        },
                        |index, offset, bytes| {
                            let global = cohort + index as u64 * cohorts;
                            owed.settle(self.access.as_ref())?;
                            spool.write(
                                (global - self.options.first_recovery) * self.options.block_size
                                    + offset,
                                bytes,
                            )
                        },
                    )?;
                    owed.settle(self.access.as_ref())?;
                }
                spool
            }
        })
    }

    /// Write output `number` — the index, a recovery volume or a data volume —
    /// to `out`, whole: its metadata and then its packets.
    fn write_output(
        &self,
        number: usize,
        spool: &mut RecoverySpool<'_>,
        out: &mut impl Write,
    ) -> EngineResult<()> {
        for packet in &self.metadata {
            out.write_all(packet)?;
        }
        for run in &self.external {
            self.write_external(run, out)?;
        }
        // The first copy is authenticated now, before a payload buffer is
        // taken beside it; every later copy is compared, not retained.
        out.flush()?;
        // After the first copy, a carrier repeats the metadata after the
        // Creator packet as the reference spreads it: after each of its
        // `units` rows or blocks, cycling through the packets.
        let common = self.metadata.get(1..).unwrap_or_default();
        let repeats = |units: u64| {
            MetadataRepeats::counted(
                common.len() + self.external.len(),
                units,
                self.repeat_metadata,
            )
        };
        let write_common = |index: usize, out: &mut _| match common.get(index) {
            Some(packet) => Write::write_all(out, packet),
            None => self.write_external(&self.external[index - common.len()], out),
        };
        // A payload held whole is read once, then hashed and written from
        // the same bytes; without room for one it streams twice, as it
        // always did. Resident recovery rows are already whole.
        let mut whole = (number > self.volumes.len()
            || (number > 0 && matches!(spool, RecoverySpool::File { .. })))
        .then(|| self.whole_payload())
        .flatten();
        if number > 0 && number <= self.volumes.len() {
            // The carrier holds whole rows: every cohort's recovery index
            // for each of its rows, which is one contiguous run of global
            // indices because a row's indices are adjacent.
            let (first_row, rows) = self.volumes[number - 1];
            let cohorts = self.requirements.cohorts;
            let first = first_row * cohorts;
            let count = rows * cohorts;
            let mut repeats = repeats(rows);
            for index in first..first + count {
                // Resident rows are written without a read that would check.
                self.options.execution.cancel.check()?;
                let mut prefix = Vec::with_capacity(40);
                prefix.extend_from_slice(&self.root);
                prefix.extend_from_slice(&self.matrix);
                prefix.extend_from_slice(&index.to_le_bytes());
                let at = (index - self.options.first_recovery) * self.options.block_size;
                let resident = match spool {
                    RecoverySpool::Held(rows) => Some(*rows),
                    RecoverySpool::Memory { rows, .. } => Some(rows.as_slice()),
                    RecoverySpool::File { .. } => None,
                };
                if let Some(rows) = resident {
                    let at = at as usize;
                    self.write_resident(
                        out,
                        PacketType::RecoveryData,
                        &prefix,
                        &rows[at..at + self.options.block_size as usize],
                    )?;
                } else if let RecoverySpool::File { file, .. } = spool {
                    self.write_payload(
                        out,
                        PacketType::RecoveryData,
                        &prefix,
                        whole.as_mut().map(|(body, _)| body.as_mut_slice()),
                        |offset, bytes| {
                            file.seek(SeekFrom::Start(at + offset))?;
                            file.read_exact(bytes)?;
                            Ok(())
                        },
                    )?;
                }
                if (index - first + 1).is_multiple_of(cohorts) {
                    repeats
                        .after_each((index - first + 1) / cohorts, |at| write_common(at, out))?;
                }
            }
        } else if number > self.volumes.len() {
            let (first, count) = self.data_volumes[number - self.volumes.len() - 1];
            let mut repeats = repeats(count);
            for index in first..first + count {
                self.write_payload(
                    out,
                    PacketType::Data,
                    &index.to_le_bytes(),
                    whole.as_mut().map(|(body, _)| body.as_mut_slice()),
                    |offset, bytes| self.read_block(index as usize, offset, bytes, None),
                )?;
                repeats.after_each(index - first + 1, |at| write_common(at, out))?;
            }
        }
        Ok(())
    }

    /// The header of the External Data packet for blocks `first..end`, its
    /// hash taken over the body [`Self::write_external`] writes.
    fn external_run(&self, first: usize, end: usize) -> ExternalRun {
        let length = (HEADER_SIZE + 8 + CHECKSUM_PAIR_LEN * (end - first)) as u64;
        let mut hasher = FingerprintHasher::new();
        hasher.update(&length.to_le_bytes());
        hasher.update(self.id.as_bytes());
        hasher.update(&PacketType::ExternalData.signature());
        self.external_body(first, end, |bytes| {
            hasher.update(bytes);
            Ok(())
        })
        .expect("hashing does not fail");
        let mut header = Vec::with_capacity(HEADER_SIZE);
        PacketHeader {
            hash: hasher.finalize(),
            length,
            input_set_id: self.id,
            packet_type: PacketType::ExternalData,
        }
        .write(&mut header);
        ExternalRun {
            header: header.try_into().expect("a whole header"),
            first,
            end,
        }
    }

    /// The headers of the External Data packets, which carriers write from
    /// the plan's checksums rather than from held bytes; see
    /// `AuthenticatingWriter::with_streamed`.
    pub(crate) fn external_headers(&self) -> impl Iterator<Item = [u8; HEADER_SIZE]> + '_ {
        self.external.iter().map(|run| run.header)
    }

    /// One External Data packet, header and body, to `out`.
    fn write_external(&self, run: &ExternalRun, out: &mut impl Write) -> std::io::Result<()> {
        out.write_all(&run.header)?;
        self.external_body(run.first, run.end, |bytes| out.write_all(bytes))
    }

    /// The body of the External Data packet for blocks `first..end`, as the
    /// packet serialises it, handed to `emit` a few kilobytes at a time.
    fn external_body(
        &self,
        first: usize,
        end: usize,
        mut emit: impl FnMut(&[u8]) -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        let mut chunk = [0u8; 8 + CHECKSUM_PAIR_LEN * 170];
        chunk[..8].copy_from_slice(&(first as u64).to_le_bytes());
        let mut used = 8;
        for checksum in &self.blocks.checksums[first..end] {
            if used + CHECKSUM_PAIR_LEN > chunk.len() {
                emit(&chunk[..used])?;
                used = 0;
            }
            chunk[used..used + 8].copy_from_slice(&checksum.rolling_hash.to_le_bytes());
            chunk[used + 8..used + CHECKSUM_PAIR_LEN].copy_from_slice(&checksum.fingerprint);
            used += CHECKSUM_PAIR_LEN;
        }
        emit(&chunk[..used])
    }

    /// Write the one carrier an embedded plan places inside its archive, the
    /// metadata and every recovery packet, to `out` instead of to a file.
    /// Sources are checked as [`Self::execute`] checks them.
    pub(crate) fn write_embedded(
        &self,
        out: &mut impl Write,
        scratch_directory: &Path,
    ) -> EngineResult<()> {
        let mut progress = self
            .options
            .execution
            .stage(crate::runtime::Stage::Create)?;
        if self.volumes.len() != 1 || !self.data_volumes.is_empty() {
            return Err(EngineError::InvalidState("embedded carrier layout"));
        }
        if self.options.execution.open_handles < 3 {
            return Err(EngineError::resource_limit(
                "creation requires three open handles",
            ));
        }
        for file in &self.files {
            ensure_snapshot(self.access.as_ref(), file.source, file.snapshot)?;
        }
        let mut spool = self.encode_sources(CreationScratch::Directory(scratch_directory))?;
        self.write_output(1, &mut spool, out)?;
        drop(spool);
        self.release_resident();
        for file in &self.files {
            ensure_snapshot(self.access.as_ref(), file.source, file.snapshot)?;
        }
        progress.advance(1);
        Ok(())
    }

    /// The whole-file fingerprint of an embedded plan's protected bytes.
    pub(crate) fn embedded_fingerprint(&self) -> [u8; 16] {
        self.files[0].packet.fingerprint
    }

    /// Read one stripe of an input block. Each piece read is checked against
    /// its snapshot afterwards, or, given `owed`, recorded there for the
    /// caller to settle before writing anything derived from it. A resident
    /// source is copied from the bytes the plan hashed, and execution checks
    /// its snapshot before and after.
    fn read_block(
        &self,
        index: usize,
        offset: u64,
        out: &mut [u8],
        owed: Option<&OwedChecks>,
    ) -> EngineResult<()> {
        out.fill(0);
        // A shared lock: the encoder reads the rows of a chunk side by side.
        let resident = self
            .resident
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for piece in self.blocks.pieces(index) {
            let start = offset.max(piece.offset);
            let end = (offset + out.len() as u64).min(piece.offset + piece.length);
            if start >= end {
                continue;
            }
            if let Some(bytes) = resident
                .as_ref()
                .and_then(|resident| resident.sources.get(&piece.source))
            {
                let at = (piece.at + start - piece.offset) as usize;
                out[(start - offset) as usize..(end - offset) as usize]
                    .copy_from_slice(&bytes[at..at + (end - start) as usize]);
                continue;
            }
            // Only a check after the read vouches for the bytes; a failed
            // read is reported as the change that caused it, if one did.
            if let Err(error) = read_exact_at(
                &self.options.execution.diagnostics,
                self.access.as_ref(),
                piece.source,
                piece.at + start - piece.offset,
                &mut out[(start - offset) as usize..(end - offset) as usize],
            ) {
                ensure_snapshot(self.access.as_ref(), piece.source, piece.snapshot)?;
                return Err(error);
            }
            match owed {
                Some(owed) => owed.owe(piece.source, piece.snapshot),
                None => ensure_snapshot(self.access.as_ref(), piece.source, piece.snapshot)?,
            }
        }
        Ok(())
    }

    fn encode_cauchy<F: MulAccBatch + Sync>(
        &self,
        field: F,
        scratch: CreationScratch<'_>,
    ) -> EngineResult<RecoverySpool<'_>> {
        use rayon::prelude::*;
        let mut progress = self
            .options
            .execution
            .stage(crate::runtime::Stage::Encode)?;
        let count = usize::try_from(self.options.recovery_count)
            .map_err(|_| EngineError::resource_limit("Cauchy output count"))?;
        let unit = F::SYMBOL_BYTES;
        let stripe = cauchy_stripe(
            self.options.execution.stripe_bytes,
            self.options.block_size,
            unit,
        )?;
        // Rows and workers meet once per group of source stripes, so a worker
        // is only worth its fork and join with enough arithmetic behind it.
        const MIN_WORKER_BYTES: usize = 1 << 20;
        // Resident rows can accumulate where they are written from, so beside
        // them the encode needs at least only a row table and one source
        // stripe (staging and grouping below are taken only from spare room), and
        // every row is in the one batch that walks the source once. They are
        // admitted only with room for the pool that single pass asks for, so
        // holding them never narrows the workers either.
        let admitted = self.recovery_spool(
            count
                .saturating_mul(64)
                .saturating_add(stripe)
                .saturating_add(crate::runtime::WorkerPool::unnarrowed_bytes(
                    &self.options.execution,
                    count.saturating_mul(stripe) / MIN_WORKER_BYTES,
                )),
            scratch,
        )?;
        let mut spool = match admitted {
            Some(spool) => spool,
            None => self.resident_rows(
                self.owed_bytes()
                    .saturating_add(crate::gf::construction_cost(&self.requirements.field)),
            )?,
        };
        let resident_rows = matches!(spool, RecoverySpool::Memory { .. });
        let per_row = if resident_rows { 64 } else { stripe + 64 };
        // Rows that fit beside a group of `sources` source stripes, each also
        // given a stripe buffer to accumulate in when `staged` asks for one.
        let rows_that_fit = |sources: usize, staged: bool| {
            count.min(
                self.options
                    .execution
                    .memory
                    .available()
                    .saturating_sub(stripe.saturating_mul(sources))
                    / (per_row + if staged { stripe } else { 0 }),
            )
        };
        let serial = rows_that_fit(1, false);
        if serial == 0 {
            return Err(EngineError::resource_limit("Cauchy encoding buffers"));
        }
        // Recovery rows are independent, so each group of source stripes is
        // spread over the batch's rows by a worker pool. Every batch is one
        // more walk over the source, so the pool is admitted only into what is
        // left after a batch wide enough for the serial pass count; workers
        // never cost a read. If the batch still comes out narrower, the stacks
        // go back.
        let passes = count.div_ceil(serial);
        let rows_per_pass = count.div_ceil(passes);
        let headroom = rows_per_pass * per_row + stripe;
        let work = |group: usize| {
            rows_per_pass.saturating_mul(stripe).saturating_mul(group) / MIN_WORKER_BYTES
        };
        // Two optional widenings, both taken only from what is left once that
        // batch and a pool as wide as the work asks for are set aside, plus a
        // stripe of slack, so neither ever costs a read, a row or a worker.
        //
        // Staging: a resident row is a block-sized stride from the next, so a
        // pass that accumulated in place would spread its working set over
        // slices a power of two apart. Rows accumulate instead in one
        // contiguous run of stripe buffers, as spooled rows always have, and
        // each finished stripe is copied home once per pass. A block no wider
        // than the stripe is already contiguous and is left in place.
        //
        // Grouping: workers meet once per group of source stripes rather than
        // once per stripe, and fold the whole group into each row with one
        // grouped multiply-accumulate.
        //
        // Staging is preferred, then the widest group. With room for neither,
        // this is the in-place walk one stripe at a time, admitted as before.
        let stageable = resident_rows && self.options.block_size > stripe as u64;
        let available = self.options.execution.memory.available();
        let widest = crate::gf::BATCH_SOURCES.min(self.blocks.len()).max(1);
        let fits = |staged: bool, group: usize| {
            headroom
                .saturating_add(if staged { rows_per_pass * stripe } else { 0 })
                .saturating_add((group - 1).saturating_mul(stripe))
                .saturating_add(crate::runtime::SOURCE_GROUP_SLACK)
                .saturating_add(crate::runtime::WorkerPool::unnarrowed_bytes(
                    &self.options.execution,
                    work(group),
                ))
                <= available
        };
        let (mut staged, mut group) = [true, false]
            .into_iter()
            .filter(|&staged| stageable || !staged)
            .flat_map(|staged| (1..=widest).rev().map(move |group| (staged, group)))
            .find(|&(staged, group)| (staged || group > 1) && fits(staged, group))
            .unwrap_or((false, 1));
        let extra = |staged: bool, group: usize| {
            (group - 1) * stripe + if staged { rows_per_pass * stripe } else { 0 }
        };
        let mut pool = crate::runtime::WorkerPool::for_work(
            &self.options.execution,
            work(group),
            headroom + extra(staged, group),
        )?;
        let mut batch = rows_that_fit(group, staged);
        if batch < rows_per_pass && (pool.is_some() || group > 1 || staged) {
            if pool.is_some() {
                pool = None;
                let wanted = self.options.execution.workers;
                self.options.execution.diagnostics.note_workers(1, wanted);
            }
            (staged, group) = (false, 1);
            batch = rows_that_fit(1, false);
        }
        if batch == 0 {
            return Err(EngineError::resource_limit("Cauchy encoding buffers"));
        }
        let _memory = self.options.execution.memory.reserve_as(
            MemoryCategory::CodecScratch,
            batch * (per_row + if staged { stripe } else { 0 }) + stripe * group,
        )?;
        tracing::debug!(group, batch, staged, "PAR3 Cauchy encode admitted");
        let (mut resident, mut file) = match &mut spool {
            RecoverySpool::Held(_) => {
                return Err(EngineError::InvalidState("rows already encoded"));
            }
            RecoverySpool::Memory { rows, .. } => (Some(rows), None),
            RecoverySpool::File { file, .. } => (None, Some(file)),
        };
        // Spooled rows, and staged resident ones, accumulate here, one
        // contiguous stripe per row.
        let mut rows = vec![
            0;
            if resident.is_none() || staged {
                batch * stripe
            } else {
                0
            }
        ];
        let mut sources = vec![vec![0; stripe]; group];
        // A stripe pass reads every block before writing any row, so each
        // source is checked once per pass, after its last read.
        let owed = OwedChecks::default();
        for first in (0..count).step_by(batch) {
            let amount = batch.min(count - first);
            let mut offset = 0;
            while offset < self.options.block_size {
                let take = (self.options.block_size - offset).min(stripe as u64) as usize;
                // An unstaged resident row's stripe is accumulated in place;
                // any other in its stripe buffer, copied home or written out
                // once it is complete.
                let at = offset as usize;
                let mut active: Vec<&mut [u8]> = match resident.as_deref_mut() {
                    Some(resident) if !staged => resident
                        .chunks_exact_mut(self.options.block_size as usize)
                        .skip(first)
                        .take(amount)
                        .map(|row| &mut row[at..at + take])
                        .collect(),
                    _ => rows
                        .chunks_exact_mut(stripe)
                        .take(amount)
                        .map(|row| &mut row[..take])
                        .collect(),
                };
                for row in &mut active {
                    row.fill(0);
                }
                // The whole walk over the source runs inside the pool, so each
                // block's rows fork from a worker that joins the arithmetic
                // instead of from a caller parked on every block. The reads
                // are the same reads, in the same order, on one thread.
                let parallel = pool.is_some();
                let mut accumulate = || -> EngineResult<()> {
                    let mut start = 0;
                    while start < self.blocks.len() {
                        let end = (start + group).min(self.blocks.len());
                        for (source, block) in sources.iter_mut().zip(start..end) {
                            self.options.execution.cancel.check()?;
                            self.read_block(block, offset, &mut source[..take], Some(&owed))?;
                        }
                        let mut inputs: [&[u8]; crate::gf::BATCH_SOURCES] =
                            [&[]; crate::gf::BATCH_SOURCES];
                        for (input, source) in inputs.iter_mut().zip(&sources[..end - start]) {
                            *input = &source[..take];
                        }
                        let inputs = &inputs[..end - start];
                        let apply = |(index, row): (usize, &mut &mut [u8])| -> EngineResult<()> {
                            let recovery = self.options.first_recovery + (first + index) as u64;
                            let mut factors = [F::Symbol::default(); crate::gf::BATCH_SOURCES];
                            for (factor, block) in factors.iter_mut().zip(start..end) {
                                *factor = crate::cauchy::element(&field, block as u64, recovery)?;
                            }
                            // A group of one, the one-stripe walk, calls the
                            // single-source kernel itself: inlined through the
                            // batch fallback it compiles to a slower loop.
                            if let [input] = inputs {
                                field.mul_acc(&mut row[..take], input, factors[0]);
                            } else {
                                field.mul_acc_batch(
                                    &mut row[..take],
                                    inputs,
                                    &factors[..end - start],
                                );
                            }
                            Ok(())
                        };
                        // Each task owns disjoint rows and reads the shared
                        // stripes, so the bytes are the same for any worker
                        // count and any group width.
                        if parallel {
                            active.par_iter_mut().enumerate().try_for_each(apply)?;
                        } else {
                            active.iter_mut().enumerate().try_for_each(apply)?;
                        }
                        start = end;
                    }
                    Ok(())
                };
                match &pool {
                    Some(pool) => pool.pool().install(accumulate)?,
                    None => accumulate()?,
                }
                // Every block was read before any row leaves this pass, so
                // each source is checked once per pass.
                owed.settle(self.access.as_ref())?;
                drop(active);
                for index in 0..amount {
                    let home = (first + index) as u64 * self.options.block_size + offset;
                    // Empty when unstaged resident rows were filled in place.
                    let row = rows
                        .get(index * stripe..index * stripe + take)
                        .unwrap_or(&[]);
                    if let Some(file) = file.as_mut() {
                        file.seek(SeekFrom::Start(home))?;
                        file.write_all(row)?;
                    } else if let Some(resident) = resident.as_deref_mut().filter(|_| staged) {
                        let home = home as usize;
                        resident[home..home + take].copy_from_slice(row);
                    }
                    progress.advance(take as u64);
                    self.options.execution.cancel.check()?;
                }
                offset += take as u64;
            }
        }
        Ok(spool)
    }

    /// Keep every recovery row in memory when all of them fit beside what the
    /// encode (`encode` bytes) and then the carrier stage will reserve, so no
    /// scratch file is made and no payload is written out and read back.
    /// Otherwise spool them to a scratch file, or return `None` where
    /// `scratch` allows no file: the caller then takes [`Self::resident_rows`]
    /// and encodes in the room they leave. Decided once, before the encode,
    /// and never revisited part-way.
    fn recovery_spool(
        &self,
        encode: usize,
        scratch: CreationScratch<'_>,
    ) -> EngineResult<Option<RecoverySpool<'_>>> {
        let memory = &self.options.execution.memory;
        // Resident sources never push the rows out to a scratch file: rows
        // that would fit without them are kept, and the sources read again.
        loop {
            if let Ok(bytes) = usize::try_from(self.requirements.scratch_bytes)
                && bytes
                    .checked_add(encode)
                    .and_then(|need| need.checked_add(self.carrier_stage_bytes()))
                    .is_some_and(|need| need <= memory.available())
                && let Ok(reservation) = memory.reserve_as(MemoryCategory::OutputStaging, bytes)
            {
                tracing::debug!(bytes, "PAR3 recovery rows held resident");
                return Ok(Some(RecoverySpool::Memory {
                    rows: vec![0; bytes],
                    _reservation: reservation,
                }));
            }
            if !self.release_resident() {
                break;
            }
        }
        let scratch_directory = match scratch {
            CreationScratch::Directory(directory) => directory,
            CreationScratch::Memory => return Ok(None),
        };
        let path = crate::session_repair::ScratchFile::new(
            &scratch_directory.join("recovery-spool"),
            &self.options.execution,
        )?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open_budgeted(path.path(), &self.options.execution)?;
        file.set_len(self.requirements.scratch_bytes)?;
        Ok(Some(RecoverySpool::File { file, _path: path }))
    }

    /// Every recovery row in memory, whatever that leaves the encode, or a
    /// refusal when they do not fit beside what writing the carriers takes at
    /// the least. `held` is what the encode has reserved and gives back
    /// before the carriers are written.
    fn resident_rows(&self, held: usize) -> EngineResult<RecoverySpool<'_>> {
        const ROWS: &str = "resident recovery rows";
        let memory = &self.options.execution.memory;
        let bytes = usize::try_from(self.requirements.scratch_bytes)
            .map_err(|_| EngineError::resource_limit(ROWS))?;
        let need = bytes.saturating_add(self.writing_floor(CreationScratch::Memory));
        let available = memory.available().saturating_add(held);
        if need > available {
            return Err(EngineError::budget_limit(
                ROWS,
                need,
                memory.limit(),
                available,
            ));
        }
        let reservation = memory.reserve_as(MemoryCategory::OutputStaging, bytes)?;
        tracing::debug!(bytes, "PAR3 recovery rows held resident");
        Ok(RecoverySpool::Memory {
            rows: vec![0; bytes],
            _reservation: reservation,
        })
    }

    /// What the carrier stage reserves at its peak while resident rows are
    /// still held. Writing takes the staging buffer and a streamed packet's
    /// stripe. Authentication runs as metadata is written, beside the staging
    /// buffer alone, and takes the widest metadata packet twice over (wire
    /// copy and parsed body, each with its bookkeeping); the second term was
    /// sized for a scanner reading the carrier back and still bounds that.
    fn carrier_stage_bytes(&self) -> usize {
        let stripe = self.options.execution.stripe_bytes.min(64 << 10);
        let packet = self.metadata.iter().map(Vec::len).max().unwrap_or(0);
        let writing = stripe.saturating_mul(2).saturating_add(512);
        let scanning = packet
            .saturating_add(512)
            .saturating_mul(2)
            .saturating_add(3 * (64 << 10));
        writing.max(scanning).saturating_add(self.claim_bytes())
    }

    /// The least the carrier stage reserves for one output: its buffer, the
    /// writer's index of the metadata, and the larger of a metadata packet
    /// held for authentication and a streamed payload's stripe. Rows that can
    /// only be in memory are written from there.
    fn writing_floor(&self, scratch: CreationScratch<'_>) -> usize {
        let stripe = self.options.execution.stripe_bytes.min(64 << 10);
        let packet = self.metadata.iter().map(Vec::len).max().unwrap_or(0);
        let streamed = match scratch {
            _ if self.held.is_some() => 0,
            CreationScratch::Memory if self.data_volumes.is_empty() => 0,
            CreationScratch::Memory | CreationScratch::Directory(_) => {
                usize::try_from(self.options.block_size).unwrap_or(usize::MAX)
            }
        };
        writing_floor_bytes(stripe, self.claim_bytes(), packet, streamed)
    }

    /// What the authenticating writer's index of the metadata packets takes:
    /// one ordered-map entry per packet, nodes included.
    fn claim_bytes(&self) -> usize {
        (self.metadata.len() + self.external.len()).saturating_mul(CLAIM_BYTES)
    }

    /// The owed source checks of one encode pass: at most one entry per
    /// source.
    fn owed_bytes(&self) -> usize {
        self.files.len().saturating_mul(OWED_BYTES)
    }

    /// What [`Self::execute`] reserves for its destination and staging paths.
    fn path_cost(&self, stem: &Path, scratch: CreationScratch<'_>) -> EngineResult<usize> {
        let output_count = self
            .volumes
            .len()
            .checked_add(self.data_volumes.len())
            .and_then(|n| n.checked_add(1))
            .ok_or(EngineError::resource_limit("output paths"))?;
        stem.as_os_str()
            .len()
            .checked_mul(4)
            .and_then(|n| n.checked_add(scratch.path_len().checked_mul(2)?))
            .and_then(|n| n.checked_add(1024))
            .and_then(|n| n.checked_mul(output_count))
            .ok_or(EngineError::resource_limit("output paths"))
    }

    /// The memory [`Self::execute`] will reserve from the plan's budget for
    /// `stem` and `scratch_directory`, before it runs. See
    /// [`CreationMemory`].
    ///
    /// An FFT plan builds the transform tables once here, under a
    /// reservation of their size, to size the encoder's stripes exactly as
    /// the encoder does; a budget without room for them refuses the call.
    pub fn memory_requirements(
        &self,
        stem: &Path,
        scratch_directory: &Path,
    ) -> EngineResult<CreationMemory> {
        self.memory_for(stem, CreationScratch::Directory(scratch_directory))
    }

    /// [`Self::memory_requirements`] for [`Self::execute_to`] and
    /// [`Self::write_carriers`] with the same `stem` and `scratch`. Under
    /// [`CreationScratch::Memory`] every recovery row is part of both
    /// figures. What an output or a sink allocates itself is not counted.
    pub fn memory_requirements_to(
        &self,
        stem: &str,
        scratch: CreationScratch<'_>,
    ) -> EngineResult<CreationMemory> {
        self.memory_for(Path::new(stem), scratch)
    }

    fn memory_for(
        &self,
        stem: &Path,
        scratch: CreationScratch<'_>,
    ) -> EngineResult<CreationMemory> {
        let execution = &self.options.execution;
        let plan = self._reservation.bytes();
        let resident = self
            .resident
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map_or(0, |resident| resident._reservation.bytes());
        let retained = plan.saturating_add(resident);
        let paths = self.path_cost(stem, scratch)?;
        let stripe = execution.stripe_bytes.min(64 << 10);
        let block = usize::try_from(self.options.block_size).unwrap_or(usize::MAX);
        // One output at a time: its buffer, a payload held whole or a
        // streamed one's stripe, and the authenticating writer.
        let writing = stripe
            .saturating_add(block.max(stripe.saturating_add(512)))
            .saturating_add(self.carrier_stage_bytes());
        let count = usize::try_from(self.options.recovery_count).unwrap_or(usize::MAX);
        let held = self.held.as_ref();
        let (encoding, rows) = if let Some(held) = held {
            // Encoded when the plan was built, and part of what it retains.
            (0, held.rows.len())
        } else if count == 0 {
            (0, 0)
        } else {
            let encoding = match self.options.codec {
                CreationCodec::FftAuto => {
                    return Err(EngineError::InvalidState("unresolved FFT geometry"));
                }
                CreationCodec::Cauchy => {
                    // The field, every row with a stripe buffer to stage in
                    // and its bookkeeping, the widest group of source
                    // stripes, and a pool as wide as the workers allow.
                    let unit = if self.requirements.field.size == 2 {
                        2
                    } else {
                        1
                    };
                    let stripe = stripe.min(block) / unit * unit;
                    crate::gf::construction_cost(&self.requirements.field)
                        .saturating_add(count.saturating_mul(stripe.saturating_mul(2) + 64))
                        .saturating_add(
                            crate::gf::BATCH_SOURCES
                                .min(self.blocks.len())
                                .max(1)
                                .saturating_mul(stripe),
                        )
                        .saturating_add(crate::runtime::WorkerPool::unnarrowed_bytes(
                            execution,
                            usize::MAX,
                        ))
                }
                CreationCodec::Fft { capacity_log2, .. } => {
                    let geometry = FftGeometry::new(
                        (self.blocks.len() as u64).div_ceil(self.requirements.cohorts),
                        capacity_log2,
                    )?;
                    crate::fft::encode_peak_bytes(geometry, execution, self.options.block_size)?
                }
            };
            // Rows are kept in memory only when they fit beside what
            // writing takes; the most room they could find is the budget
            // less the plan's metadata, since kept sources give way to them.
            let room = execution
                .memory
                .limit()
                .saturating_sub(plan)
                .saturating_sub(paths)
                .saturating_sub(self.owed_bytes());
            let rows = usize::try_from(self.requirements.scratch_bytes).ok();
            let rows = match scratch {
                CreationScratch::Memory => rows.unwrap_or(usize::MAX),
                CreationScratch::Directory(_) => rows
                    .filter(|&rows| rows.saturating_add(self.carrier_stage_bytes()) <= room)
                    .unwrap_or(0),
            };
            (self.owed_bytes().saturating_add(encoding), rows)
        };
        let peak = retained
            .saturating_add(paths)
            .saturating_add(rows)
            .saturating_add(encoding.max(writing))
            .min(execution.memory.limit());
        let floor = Floor {
            stripe,
            files: self.files.len(),
            plan,
            paths,
            claims: self.claim_bytes(),
            widest: self.metadata.iter().map(Vec::len).max().unwrap_or(0),
            sliding: sliding_window_bytes(&self.options),
            owed: self.owed_bytes(),
            resident: match scratch {
                _ if held.is_some() => Some(ResidentFloor {
                    rows,
                    streams: false,
                }),
                CreationScratch::Memory => Some(ResidentFloor {
                    rows,
                    streams: !self.data_volumes.is_empty(),
                }),
                CreationScratch::Directory(_) => None,
            },
            codec: match self.options.codec {
                _ if count == 0 || held.is_some() => CodecFloor::None,
                CreationCodec::Fft { capacity_log2, .. } => CodecFloor::Fft(FftGeometry::new(
                    (self.blocks.len() as u64).div_ceil(self.requirements.cohorts),
                    capacity_log2,
                )?),
                _ => CodecFloor::Cauchy(self.requirements.field),
            },
        };
        Ok(CreationMemory {
            retained_bytes: retained.saturating_add(held.map_or(0, |held| held.rows.len())),
            peak_bytes: peak,
            minimum_bytes: floor
                .minimum(execution, self.options.block_size)?
                .max(held.map_or(0, |held| held.build_floor)),
        })
    }

    /// One payload-sized buffer, if the budget has room for it now.
    fn whole_payload(&self) -> Option<(Vec<u8>, Reservation)> {
        let size = usize::try_from(self.options.block_size).ok()?;
        let reservation = self
            .options
            .execution
            .memory
            .reserve_as(MemoryCategory::OutputStaging, size)
            .ok()?;
        Some((vec![0; size], reservation))
    }

    fn write_payload(
        &self,
        out: &mut impl Write,
        kind: PacketType,
        prefix: &[u8],
        whole: Option<&mut [u8]>,
        mut read: impl FnMut(u64, &mut [u8]) -> EngineResult<()>,
    ) -> EngineResult<()> {
        if let Some(body) = whole {
            self.options.execution.cancel.check()?;
            read(0, body)?;
            return self.write_resident(out, kind, prefix, body);
        }
        let size = self.options.execution.stripe_bytes.min(64 << 10);
        let _buffer = self
            .options
            .execution
            .memory
            .reserve_as(MemoryCategory::OutputStaging, size + 512)?;
        let mut bytes = vec![0; size];
        let (mut header, mut encoded, mut hash) = self.payload_header(kind, prefix);
        let mut offset = 0;
        while offset < self.options.block_size {
            self.options.execution.cancel.check()?;
            let take = (self.options.block_size - offset).min(size as u64) as usize;
            read(offset, &mut bytes[..take])?;
            hash.update(&bytes[..take]);
            offset += take as u64;
        }
        header.hash = hash.finalize();
        encoded.clear();
        header.write(&mut encoded);
        out.write_all(&encoded)?;
        out.write_all(prefix)?;
        let mut offset = 0;
        while offset < self.options.block_size {
            self.options.execution.cancel.check()?;
            let take = (self.options.block_size - offset).min(size as u64) as usize;
            read(offset, &mut bytes[..take])?;
            out.write_all(&bytes[..take])?;
            offset += take as u64;
        }
        Ok(())
    }

    /// Write one payload packet whose body is already in memory: hashed and
    /// written from the same bytes.
    fn write_resident(
        &self,
        out: &mut impl Write,
        kind: PacketType,
        prefix: &[u8],
        body: &[u8],
    ) -> EngineResult<()> {
        let (mut header, mut encoded, mut hash) = self.payload_header(kind, prefix);
        hash.update(body);
        header.hash = hash.finalize();
        encoded.clear();
        header.write(&mut encoded);
        out.write_all(&encoded)?;
        out.write_all(prefix)?;
        out.write_all(body)?;
        Ok(())
    }

    /// A payload packet's header before its hash is known, its encoding, and
    /// the packet hash fed with what precedes the body: the header fields
    /// after the hash, then the prefix.
    fn payload_header(
        &self,
        kind: PacketType,
        prefix: &[u8],
    ) -> (PacketHeader, Vec<u8>, FingerprintHasher) {
        let header = PacketHeader {
            hash: [0; 16],
            length: 48 + prefix.len() as u64 + self.options.block_size,
            input_set_id: self.id,
            packet_type: kind,
        };
        let mut encoded = Vec::with_capacity(48);
        header.write(&mut encoded);
        let mut hash = FingerprintHasher::new();
        hash.update(&encoded[24..]);
        hash.update(prefix);
        (header, encoded, hash)
    }

    fn build_metadata(&mut self) -> EngineResult<()> {
        let start = StartPacket {
            parent_input_set_id: InputSetId::ZERO,
            parent_root_hash: [0; 16],
            block_size: self.options.block_size,
            galois_field: self.requirements.field,
            legacy_random: None,
        };
        // Every directory the set describes is an ancestor of a file name or
        // a name the caller listed, ordered the way the reference lists them:
        // a directory after the directories beneath it. The Directory packets
        // go out in this order too.
        let directories = crate::create::directory_names(
            self.files.iter().map(|file| file.name.as_str()),
            &self.directories,
        );
        self.id = crate::create::input_set_id(
            self.files.iter().map(|file| crate::create::SetIdFile {
                name: &file.name,
                size: file
                    .packet
                    .chunks
                    .iter()
                    .map(ChunkDescription::length)
                    .sum(),
                fingerprint: &file.packet.fingerprint,
                chunks: &file.packet.chunks,
            }),
            directories.iter().map(String::as_str),
            self.options.block_size,
            &start.to_body_bytes(),
        );
        let mut packets = vec![
            Packet::new(
                self.id,
                PacketBody::Creator(CreatorPacket::new(&self.options.creator)),
            ),
            Packet::new(self.id, PacketBody::Start(start)),
        ];
        if self.options.recovery_count != 0 {
            let body = match self.options.codec {
                CreationCodec::FftAuto => {
                    return Err(EngineError::InvalidState("unresolved FFT geometry"));
                }
                CreationCodec::Cauchy => PacketBody::CauchyMatrix(CauchyMatrixPacket {
                    range: BlockRange { first: 0, end: 0 },
                    recovery_block_hint: 0,
                }),
                CreationCodec::Fft {
                    capacity_log2,
                    interleave,
                } => PacketBody::FftMatrix(FftMatrixPacket {
                    range: BlockRange { first: 0, end: 0 },
                    max_recovery_blocks_log2: capacity_log2,
                    interleave,
                    interleave_len: if interleave == 0 {
                        0
                    } else {
                        (64 - interleave.leading_zeros()).div_ceil(8) as u8
                    },
                }),
            };
            let packet = Packet::new(self.id, body);
            self.matrix = packet.hash();
            packets.push(packet);
        }
        let mut children: BTreeMap<String, Vec<Fingerprint>> = BTreeMap::new();
        // Two inputs can describe themselves identically — empty files of one
        // name in different directories — and then share one packet, as the
        // reference does: each parent lists the hash, the packet goes out once.
        let mut written = std::collections::BTreeSet::new();
        for file in &self.files {
            let packet = Packet::new(self.id, PacketBody::File(file.packet.clone()));
            let parent = parent(&file.name);
            children
                .entry(parent.to_owned())
                .or_default()
                .push(packet.hash());
            if written.insert(packet.hash()) {
                packets.push(packet);
            }
        }
        for directory in directories {
            let packet = Packet::new(
                self.id,
                PacketBody::Directory(DirectoryPacket {
                    name: directory.rsplit('/').next().expect("directory").to_owned(),
                    option_hashes: Vec::new(),
                    children: sorted_children(children.remove(&directory)),
                }),
            );
            children
                .entry(parent(&directory).to_owned())
                .or_default()
                .push(packet.hash());
            if written.insert(packet.hash()) {
                packets.push(packet);
            }
        }
        let root = Packet::new(
            self.id,
            PacketBody::Root(RootPacket {
                lowest_unused_block_index: self.blocks.len() as u64,
                attributes: 0,
                option_hashes: Vec::new(),
                children: sorted_children(children.remove("")),
            }),
        );
        self.root = root.hash();
        packets.push(root);
        self.metadata = packets
            .into_iter()
            .map(|packet| packet.to_bytes())
            .collect();
        // One External Data packet per run of checksummed blocks, as the
        // reference writes them. Their bodies are the checksums the plan
        // already holds, so only each header is kept; the body is written
        // from the checksums every time a copy goes out.
        self.external = self
            .blocks
            .checksum_runs()
            .into_iter()
            .map(|(first, end)| self.external_run(first, end))
            .collect();
        self.requirements.metadata_bytes = self
            .metadata
            .iter()
            .map(|packet| packet.len() as u64)
            .chain(self.external.iter().map(ExternalRun::len))
            .sum();
        Ok(())
    }

    /// Lay the payload packets out into carriers.
    ///
    /// Recovery carriers are cut by row, not by global recovery index: a row is
    /// one recovery index in each of the set's cohorts, so a carrier of `rows`
    /// rows holds `rows * cohorts` Recovery Data packets and is named for its
    /// rows. A row is indivisible — a cohort's share of a row cannot be
    /// recovered without the others being addressable under the same name — so
    /// the requested recovery range has to be a whole number of rows, and a
    /// carrier size limit that cannot fit one whole row is refused rather than
    /// quietly rounded down to a partial one. With a single cohort a row is a
    /// recovery index and the arithmetic collapses to the plain case.
    ///
    /// Data carriers are cut by block; blocks are never interleaved.
    fn plan_volumes(&mut self) -> EngineResult<()> {
        if let VolumeLayout::SizeLimited(bytes) = self.options.volumes
            && bytes < self.requirements.metadata_bytes
        {
            return Err(EngineError::resource_limit(
                "volume limit is smaller than metadata",
            ));
        }
        let cohorts = self.requirements.cohorts;
        if !self.options.first_recovery.is_multiple_of(cohorts)
            || !self.options.recovery_count.is_multiple_of(cohorts)
        {
            return Err(EngineError::InvalidState(
                "interleaved recovery range is not a whole number of rows",
            ));
        }
        self.requirements
            .output_sizes
            .push(self.requirements.metadata_bytes);
        let metadata_bytes = self.requirements.metadata_bytes;
        let common_bytes = metadata_bytes
            - self
                .metadata
                .first()
                .map_or(0, |packet| packet.len() as u64);
        let repeat = self.repeat_metadata;
        for (extra, per_unit, mut first, mut remaining, volumes) in [
            (
                88,
                cohorts,
                self.options.first_recovery / cohorts,
                self.options.recovery_count / cohorts,
                &mut self.volumes,
            ),
            (
                56,
                1,
                0,
                if self.options.store_data {
                    self.blocks.len() as u64
                } else {
                    0
                },
                &mut self.data_volumes,
            ),
        ] {
            let packet = self
                .options
                .block_size
                .checked_add(extra)
                .ok_or(EngineError::resource_limit("payload packet size"))?;
            // A carrier of `count` units: the payload, one metadata copy,
            // and the further copies spread between its units.
            let carrier = |count: u64| -> Option<u64> {
                let copies = if repeat {
                    common_bytes.checked_mul(metadata_repeats(count))?
                } else {
                    0
                };
                packet
                    .checked_mul(count)?
                    .checked_mul(per_unit)?
                    .checked_add(metadata_bytes)?
                    .checked_add(copies)
            };
            // Both layout limits are stated in payload packets, so they are
            // divided down into whole units before anything is cut. A size
            // limit takes the most units whose carrier, repeated metadata
            // included, still fits; carriers only grow with their unit count.
            let cap = match self.options.volumes {
                VolumeLayout::Variable => u64::MAX,
                VolumeLayout::Uniform(count) => count / per_unit,
                VolumeLayout::SizeLimited(bytes) => {
                    let (mut low, mut high) =
                        (0, bytes.saturating_sub(metadata_bytes) / packet / per_unit);
                    while low < high {
                        let middle = low + (high - low).div_ceil(2);
                        if carrier(middle).is_some_and(|size| size <= bytes) {
                            low = middle;
                        } else {
                            high = middle - 1;
                        }
                    }
                    low
                }
            };
            if cap == 0 && remaining != 0 {
                return Err(EngineError::resource_limit(
                    "volume cannot hold one payload packet",
                ));
            }
            // Held at exactly one entry per carrier, as the plan charges.
            if self.options.volumes != VolumeLayout::Variable && cap != 0 {
                let carriers = usize::try_from(remaining.div_ceil(cap))
                    .map_err(|_| EngineError::resource_limit("volume count"))?;
                volumes.reserve_exact(carriers);
                self.requirements.output_sizes.reserve_exact(carriers);
            }
            let mut growth = 1u64;
            while remaining != 0 {
                self.options.execution.cancel.check()?;
                let count = remaining.min(if self.options.volumes == VolumeLayout::Variable {
                    growth
                } else {
                    cap
                });
                volumes.push((first, count));
                self.requirements
                    .output_sizes
                    .push(carrier(count).ok_or(EngineError::resource_limit("volume size"))?);
                first += count;
                remaining -= count;
                growth = growth.saturating_mul(2);
            }
        }
        Ok(())
    }
}

/// Where packed tails may go, in the order the reference searches them.
///
/// Without deduplication (`-d0`) the reference puts a tail behind the first
/// earlier tail, in placement order, that is still the last one in its block
/// and leaves room for it. A block only grows at its end, so a tail with
/// another placed behind it closes for good. With deduplication (`-d1` and
/// `-d2`) it instead takes the first block, by block index, with room for the
/// tail. Either way a tail opens a new block only when nothing fits.
///
/// The slots — one per placed tail, or one per block — sit under a max tree
/// of their spare room, so the first one that fits is found in logarithmic
/// time rather than by scanning; a closed slot or a full block has no room.
/// The tree and the slot list stay under 48 bytes per placed tail or block,
/// inside the per-file charge without deduplication (one tail per file) and
/// inside [`DEDUPLICATED_BLOCK_BYTES`] per block with it.
#[derive(Default)]
struct TailSlots {
    /// Leaves from `tree.len() / 2`, one per slot; each inner node holds the
    /// larger of its children.
    tree: Vec<u64>,
    /// Each placement-order slot's block; unused when slots are blocks.
    blocks: Vec<usize>,
    /// Slots are blocks, searched by block index (`-d1` and `-d2`).
    by_block: bool,
}

impl TailSlots {
    /// Slots searched by block index, as the reference's deduplicating modes do.
    fn by_block() -> Self {
        Self {
            by_block: true,
            ..Self::default()
        }
    }

    /// The block of the first slot with at least `length` bytes spare. In
    /// placement order that slot closes: the tail about to go there becomes its
    /// block's last.
    fn take(&mut self, length: u64) -> Option<usize> {
        if self.tree.get(1).is_none_or(|&room| room < length) {
            return None;
        }
        let mut node = 1;
        while node < self.tree.len() / 2 {
            node = if self.tree[2 * node] >= length {
                2 * node
            } else {
                2 * node + 1
            };
        }
        let slot = node - self.tree.len() / 2;
        if self.by_block {
            return Some(slot);
        }
        self.set(slot, 0);
        Some(self.blocks[slot])
    }

    /// Record a tail just placed in `block`, leaving `room` bytes behind it.
    fn place(&mut self, block: usize, room: u64) {
        let slot = if self.by_block {
            block
        } else {
            self.blocks.push(block);
            self.blocks.len() - 1
        };
        let leaves = self.tree.len() / 2;
        if slot >= leaves {
            let grown = (slot + 1).next_power_of_two().max(16);
            let mut tree = vec![0; 2 * grown];
            tree[grown..grown + leaves].copy_from_slice(&self.tree[leaves..]);
            for node in (1..grown).rev() {
                tree[node] = tree[2 * node].max(tree[2 * node + 1]);
            }
            self.tree = tree;
        }
        self.set(slot, room);
    }

    fn set(&mut self, slot: usize, room: u64) {
        let mut node = slot + self.tree.len() / 2;
        self.tree[node] = room;
        while node > 1 {
            node /= 2;
            self.tree[node] = self.tree[2 * node].max(self.tree[2 * node + 1]);
        }
    }
}

/// A Directory or Root packet's children, in the order the reference writes
/// them.
fn sorted_children(children: Option<Vec<Fingerprint>>) -> Vec<Fingerprint> {
    let mut children = children.unwrap_or_default();
    crate::create::sort_children(&mut children);
    children
}

/// Refuse a source name the engine would later refuse to repair.
///
/// This is the same rule table the repair destination applies, run before a
/// byte of the set is produced, so par3-rs never writes a set it would have to
/// refuse on the way back out.
fn validate_name(name: &str) -> EngineResult<()> {
    crate::paths::validate_relative_path(name)?;
    Ok(())
}
/// How wide the two numbers in a carrier name are written, zero padded: the
/// width of the last carrier's starting number and the width of the largest
/// count any carrier reaches.
fn number_widths(volumes: &[(u64, u64)]) -> (usize, usize) {
    let decimal = |value: u64| value.to_string().len();
    let start = volumes.last().map_or(0, |(first, _)| *first);
    let count = volumes.iter().map(|(_, count)| *count).max().unwrap_or(0);
    (decimal(start), decimal(count))
}

fn suffix(stem: &Path, suffix: &str) -> PathBuf {
    let mut name = stem.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}
fn parent(name: &str) -> &str {
    name.rsplit_once('/').map_or("", |(parent, _)| parent)
}
fn append_full(chunks: &mut Vec<ChunkDescription>, index: u64, size: u64) {
    if let Some(ChunkDescription::Protected {
        length,
        first_block_index: Some(first),
        tail: ChunkTail::None,
    }) = chunks.last_mut()
        && *first + *length / size == index
    {
        *length += size;
        return;
    }
    chunks.push(ChunkDescription::Protected {
        length: size,
        first_block_index: Some(index),
        tail: ChunkTail::None,
    });
}
fn append_tail(chunks: &mut Vec<ChunkDescription>, length: u64, tail: ChunkTail, size: u64) {
    if let Some(ChunkDescription::Protected {
        length: previous,
        tail: previous_tail,
        ..
    }) = chunks.last_mut()
        && previous.is_multiple_of(size)
        && matches!(previous_tail, ChunkTail::None)
    {
        *previous += length;
        *previous_tail = tail;
        return;
    }
    chunks.push(ChunkDescription::Protected {
        length,
        first_block_index: None,
        tail,
    });
}
#[allow(clippy::too_many_arguments)]
fn find_shift(
    access: &dyn SourceAccess,
    source: SourceId,
    snapshot: SourceSnapshot,
    start: u64,
    size: u64,
    locators: &BTreeMap<u64, Vec<Fingerprint>>,
    filter: &CrcFilter,
    rolling: &SlidingCrc,
    options: &ExecutionOptions,
) -> EngineResult<Option<u64>> {
    let window = usize::try_from(size)
        .map_err(|_| EngineError::resource_limit("sliding deduplication window"))?;
    let stripe = options.stripe_bytes.min(64 << 10);
    let _memory = options.memory.reserve_as(
        MemoryCategory::Caches,
        window
            .checked_add(stripe)
            .and_then(|n| n.checked_add(4096))
            .ok_or(EngineError::resource_limit("sliding deduplication buffers"))?,
    )?;
    let mut sliding = SlidingWindow::new(window);
    let mut input = vec![0; stripe];
    sliding.start(rolling, |ring| {
        read_exact_at(&options.diagnostics, access, source, start, ring)
    })?;
    let maximum = (snapshot.len - start - size).min(size - 1);
    let mut shift = 0;
    let mut buffered = 0;
    let mut consumed = 0;
    let mut candidate = filter.contains(sliding.crc(rolling));
    loop {
        if candidate && let Some(hashes) = locators.get(&sliding.crc(rolling)) {
            let mut hash = FingerprintHasher::new();
            for piece in sliding.pieces(&input[..buffered], consumed) {
                hash.update(piece);
            }
            if hashes.contains(&hash.finalize()) {
                ensure_snapshot(access, source, snapshot)?;
                return Ok(Some(shift + consumed as u64));
            }
        }
        if let Some(used) = sliding.scan(rolling, &input[..buffered], consumed, |value| {
            filter.contains(value)
        }) {
            consumed = used;
            candidate = true;
            continue;
        }
        sliding.push(&input[..buffered]);
        shift += buffered as u64;
        if shift == maximum {
            break;
        }
        options.cancel.check()?;
        buffered = (maximum - shift).min(stripe as u64) as usize;
        read_exact_at(
            &options.diagnostics,
            access,
            source,
            start + size + shift,
            &mut input[..buffered],
        )?;
        consumed = 0;
        candidate = false;
    }
    ensure_snapshot(access, source, snapshot)?;
    Ok(None)
}

/// Hash file and chunk coordinates together without finalizing fragment hashes.
struct PlanningReader<'a> {
    access: &'a dyn SourceAccess,
    source: SourceId,
    snapshot: SourceSnapshot,
    options: &'a ExecutionOptions,
    input: WalkInput,
    position: u64,
    file_hash: FingerprintHasher,
    quick_crc: RollingHasher,
    /// The whole source, filled as it is read, when the plan keeps it.
    keep: Option<Vec<u8>>,
    /// Set only while a pool is held; otherwise the walk reads through
    /// `window`.
    ahead: Option<HashAhead<'a>>,
    /// The serial walk's read window, filled as [`fill_ahead`] fills a
    /// read-ahead buffer, so a pool changes no read.
    window: &'a mut [u8],
    /// File offset of `window[0]` and bytes of it filled.
    window_at: u64,
    window_len: usize,
    block_size: u64,
    /// Given every byte once it is hashed, when the build also encodes.
    tap: Option<Tap<'a>>,
    /// Unset for a build that has only the lengths, whose hashes are of
    /// nothing.
    reads: bool,
}

/// How the walk reads a source front to back.
enum WalkInput {
    /// Through the provider: its forward reader while that lasts, then
    /// positioned reads.
    Provider(Option<Box<dyn Read + Send>>),
    /// Through a reader that is all there is.
    Once(ForwardReader),
}

/// Copy bytes just read at `start` into the kept source, if there is one.
fn keep_read(keep: &mut Option<Vec<u8>>, start: u64, bytes: &[u8]) {
    if let Some(keep) = keep {
        keep[start as usize..start as usize + bytes.len()].copy_from_slice(bytes);
    }
}

/// Fill `out` from `start`, through the forward reader while it lasts and,
/// where there is a provider, positionally after it. Hashes nothing.
fn fetch(
    access: &dyn SourceAccess,
    source: SourceId,
    options: &ExecutionOptions,
    input: &mut WalkInput,
    start: u64,
    out: &mut [u8],
) -> EngineResult<()> {
    let forward = match input {
        WalkInput::Provider(forward) => forward,
        WalkInput::Once(stream) => return stream.fill(options, start, out),
    };
    let mut done = 0;
    while done < out.len() {
        options.cancel.check()?;
        let Some(reader) = forward.as_mut() else {
            break;
        };
        let read = options
            .diagnostics
            .read(reader.as_mut(), &mut out[done..])?;
        if read > out.len() - done {
            return Err(EngineError::InvalidState("invalid source read length"));
        }
        if read == 0 {
            *forward = None;
            break;
        }
        done += read;
    }
    if done < out.len() {
        read_exact_at(
            &options.diagnostics,
            access,
            source,
            start + done as u64,
            &mut out[done..],
        )?;
    }
    Ok(())
}

/// Planning with an admitted worker pool: the chunk walk is fixed in advance
/// (every chunk is a block, the last one short), so the reader reads ahead of
/// it in sequential reads that run across chunk boundaries, filling
/// parallel-hash buffers. The pool hashes one buffer, file hash and chunk hashes side by
/// side, while the calling thread computes its CRCs and reads the next one.
/// Finished chunks wait here until the walk asks for them, at most two
/// buffers' worth, each charged with its buffer.
struct HashAhead<'a> {
    pool: &'a rayon::ThreadPool,
    /// One or two buffers; reads overlap hashing only with two.
    buffers: &'a mut [Vec<u8>],
    block_size: u64,
    /// The largest single read.
    stripe: usize,
    /// A buffer read and not yet hashed: index, file offset and length.
    filled: Option<(usize, u64, usize)>,
    /// File offset of the next read.
    read: u64,
    /// Bytes of the file hashed so far.
    hashed: u64,
    chunk_hash: FingerprintHasher,
    chunk_crc: RollingHasher,
    /// Finished chunks as `(offset, fingerprint, rolling hash)`.
    ready: VecDeque<(u64, Fingerprint, u64)>,
    /// The file's inline tail, once it has been read.
    inline: Option<(u64, Vec<u8>)>,
    /// A read that failed ahead of the walk, returned when the walk gets there.
    failed: Option<EngineError>,
    /// Under [`ReadStrategy::Positioned`] and [`ReadStrategy::Prefetch`], the
    /// buffers' reads are issued by pool workers at their offsets; otherwise
    /// this thread reads them in order.
    ///
    /// [`ReadStrategy::Positioned`]: crate::runtime::ReadStrategy::Positioned
    /// [`ReadStrategy::Prefetch`]: crate::runtime::ReadStrategy::Prefetch
    positioned: Option<PositionedReads>,
}

impl<'a> HashAhead<'a> {
    fn new(
        pool: &'a rayon::ThreadPool,
        buffers: &'a mut [Vec<u8>],
        block_size: u64,
        stripe: usize,
        positioned: Option<PositionedReads>,
    ) -> Self {
        Self {
            pool,
            buffers,
            block_size,
            stripe,
            filled: None,
            read: 0,
            hashed: 0,
            chunk_hash: FingerprintHasher::new(),
            chunk_crc: RollingHasher::new(),
            ready: VecDeque::new(),
            inline: None,
            failed: None,
            positioned,
        }
    }
}

/// How the hash pass reads one source with several workers, under
/// [`ReadStrategy::Positioned`] and [`ReadStrategy::Prefetch`]. Each buffer's
/// reads are the sequential reader's, at the same offsets and sizes
/// ([`fill_ahead`]); up to `readers` pool workers take them in file order and
/// read each at its offset straight into the buffer, so no buffer is added.
///
/// [`ReadStrategy::Positioned`]: crate::runtime::ReadStrategy::Positioned
/// [`ReadStrategy::Prefetch`]: crate::runtime::ReadStrategy::Prefetch
struct PositionedReads {
    readers: usize,
    /// Readahead advice in file order, under Prefetch.
    advice: Option<crate::evidence::Advice>,
    /// The bookkeeping of one buffer's reads, [`BufferReads`].
    _reads: crate::runtime::Reservation,
}

impl PositionedReads {
    /// The plan for reading `source` with several workers into buffers of
    /// `buffer` bytes, or `None` when the sequential reader reads it: under
    /// [`ReadStrategy::Sequential`], for an access without
    /// [`SourceAccess::positioned_reads`], when the pool or the strategy
    /// admits fewer than two readers, when the budget has no room for the
    /// bookkeeping of a buffer's reads, and under
    /// [`ReadStrategy::Prefetch`] when the access gives no advice or its
    /// first advice fails. The sources this is asked about are those the
    /// hash pass hashes on a pool.
    ///
    /// [`ReadStrategy::Sequential`]: crate::runtime::ReadStrategy::Sequential
    /// [`ReadStrategy::Prefetch`]: crate::runtime::ReadStrategy::Prefetch
    fn plan(
        access: &dyn SourceAccess,
        source: SourceId,
        len: u64,
        (buffer, stripe): (usize, usize),
        pool: &crate::runtime::WorkerPool,
        options: &ExecutionOptions,
    ) -> EngineResult<Option<Self>> {
        let Some(readers) = options.read_strategy.readers() else {
            return Ok(None);
        };
        let readers = readers.min(options.workers).min(pool.current_num_threads());
        if readers < 2 || !access.positioned_reads(source) {
            return Ok(None);
        }
        let reads = match options.memory.reserve_as(
            MemoryCategory::SourceScratch,
            BufferReads::bookkeeping_bytes(buffer, stripe),
        ) {
            Ok(reservation) => reservation,
            Err(EngineError::ResourceLimit(_)) => return Ok(None),
            Err(error) => return Err(error),
        };
        let advice = match options.read_strategy.ahead() {
            Some(ahead) => {
                match crate::evidence::Advice::start(options, access, source, len, stripe, ahead)? {
                    Some(advice) => Some(advice),
                    None => return Ok(None),
                }
            }
            None => None,
        };
        Ok(Some(Self {
            readers,
            advice,
            _reads: reads,
        }))
    }
}

/// One buffer's reads for [`PositionedReads`]: [`fill_ahead`]'s reads, as
/// disjoint parts of the buffer, taken by readers in file order.
struct BufferReads<'b> {
    queue: std::sync::Mutex<std::vec::IntoIter<(usize, u64, &'b mut [u8])>>,
    results: Vec<std::sync::Mutex<Option<EngineResult<()>>>>,
    stop: std::sync::atomic::AtomicBool,
    /// File offset of the buffer and bytes it is filled with.
    start: u64,
    filled: usize,
}

impl<'b> BufferReads<'b> {
    /// Most bytes the reads of a `buffer`-byte buffer in `stripe`-byte reads
    /// take to plan and track: each read's size, its queue entry and its
    /// result. One buffer's reads are planned at a time.
    fn bookkeeping_bytes(buffer: usize, stripe: usize) -> usize {
        let reads = (buffer / stripe.max(1)).saturating_add(1);
        reads.saturating_mul(
            std::mem::size_of::<(u64, usize)>()
                + std::mem::size_of::<(usize, u64, &mut [u8])>()
                + std::mem::size_of::<std::sync::Mutex<Option<EngineResult<()>>>>(),
        )
    }

    /// Plan the reads [`fill_ahead`] would make into `buffer` from `*read`,
    /// advancing `*read` past them as it does.
    fn plan(
        buffer: &'b mut [u8],
        read: &mut u64,
        len: u64,
        block_size: u64,
        stripe: usize,
    ) -> EngineResult<Self> {
        let start = *read;
        let mut sizes = Vec::new();
        let filled = fill_ahead(
            &mut |at, out: &mut [u8]| {
                sizes.push((at, out.len()));
                Ok(())
            },
            buffer,
            read,
            len,
            block_size,
            stripe,
        )?;
        let mut parts = Vec::with_capacity(sizes.len());
        let mut rest = &mut buffer[..filled];
        for (index, (at, size)) in sizes.into_iter().enumerate() {
            let (part, tail) = rest.split_at_mut(size);
            parts.push((index, at, part));
            rest = tail;
        }
        Ok(Self {
            results: (0..parts.len())
                .map(|_| std::sync::Mutex::new(None))
                .collect(),
            queue: std::sync::Mutex::new(parts.into_iter()),
            stop: std::sync::atomic::AtomicBool::new(false),
            start,
            filled,
        })
    }

    /// Readers to start: the plan's, at most one per read.
    fn readers(&self, positioned: &PositionedReads) -> usize {
        positioned.readers.min(self.results.len())
    }

    /// Take reads in file order until none are left or one has failed.
    fn run(
        &self,
        access: &dyn SourceAccess,
        source: SourceId,
        options: &ExecutionOptions,
        advice: Option<&crate::evidence::Advice>,
    ) {
        use std::sync::atomic::Ordering;
        while !self.stop.load(Ordering::Relaxed) {
            let next = self
                .queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .next();
            let Some((index, at, out)) = next else {
                break;
            };
            if let Some(advice) = advice {
                advice.through(options, access, source, at + out.len() as u64);
            }
            let result = options
                .cancel
                .check()
                .and_then(|()| read_exact_at(&options.diagnostics, access, source, at, out));
            if result.is_err() {
                self.stop.store(true, Ordering::Relaxed);
            }
            *self.results[index]
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(result);
        }
    }

    /// The buffer's offset and length once every read is in, or the error of
    /// the lowest failing read, as the sequential reader would meet it first.
    fn finish(self) -> EngineResult<(u64, usize)> {
        for result in self.results {
            match result
                .into_inner()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
            {
                Some(Ok(())) => {}
                Some(Err(error)) => return Err(error),
                None => return Err(EngineError::InvalidState("creation read not taken")),
            }
        }
        Ok((self.start, self.filled))
    }
}

/// The chunks `filled` bytes at file offset `start` cover, as `(chunk offset,
/// chunk length, range in the buffer)`. Chunks are blocks; the last is short.
fn ahead_segments(
    start: u64,
    filled: usize,
    len: u64,
    block_size: u64,
) -> impl Iterator<Item = (u64, u64, std::ops::Range<usize>)> {
    let end = start + filled as u64;
    let mut at = start;
    std::iter::from_fn(move || {
        if at >= end {
            return None;
        }
        let chunk = at / block_size * block_size;
        let length = (len - chunk).min(block_size);
        let stop = end.min(chunk + length);
        let segment = (
            chunk,
            length,
            (at - start) as usize..(stop - start) as usize,
        );
        at = stop;
        Some(segment)
    })
}

/// Whether the walk reads the chunk of `length` as an inline tail rather
/// than hashing it as a block: a tail shorter than [`TAIL_HASH_LEN`]. A full
/// block shorter than that is still a block.
fn inline_tail(length: u64, block_size: u64) -> bool {
    length < TAIL_HASH_LEN as u64 && length != block_size
}

/// Read forward from `*read` into `buffer` while reads fit, at most `stripe`
/// bytes each. Reads run across chunk boundaries, since the hash step splits
/// a buffer into its chunks, but stop at an inline tail, which is read whole
/// in one read so that it lands in one buffer. A buffer narrower than the
/// tail (the serial walk's window under a stripe below the tail's length)
/// takes it in parts, a buffer at a time; the pool's buffers always hold it.
fn fill_ahead(
    fetch: &mut impl FnMut(u64, &mut [u8]) -> EngineResult<()>,
    buffer: &mut [u8],
    read: &mut u64,
    len: u64,
    block_size: u64,
    stripe: usize,
) -> EngineResult<usize> {
    let last = len.saturating_sub(1) / block_size * block_size;
    let tail = if inline_tail(len - last, block_size) {
        last
    } else {
        len
    };
    let mut filled = 0;
    while *read < len && filled < buffer.len() {
        let room = (buffer.len() - filled) as u64;
        let end = if *read < tail {
            tail.min(*read + (stripe as u64).min(room))
        } else if filled == 0 {
            len.min(*read + room)
        } else {
            len
        };
        let take = (end - *read) as usize;
        if take as u64 > room {
            break;
        }
        fetch(*read, &mut buffer[filled..filled + take])?;
        filled += take;
        *read += take as u64;
    }
    Ok(filled)
}

impl PlanningReader<'_> {
    fn read(&mut self, start: u64, out: &mut [u8]) -> EngineResult<()> {
        if !self.reads {
            return Ok(());
        }
        if start != self.position {
            return Err(EngineError::InvalidState(
                "creation hash frontier is discontinuous",
            ));
        }
        if self.ahead.is_some() {
            return self.read_inline_ahead(start, out);
        }
        let mut done = 0;
        self.consume(out.len(), |bytes| {
            out[done..done + bytes.len()].copy_from_slice(bytes);
            done += bytes.len();
        })
    }

    /// Pass the next `want` bytes of the source to `each`, in order, through
    /// the window, refilling it whenever the walk has used it up. Every byte
    /// passed on goes into the file hash, the quick CRC and the kept source.
    fn consume(&mut self, mut want: usize, mut each: impl FnMut(&[u8])) -> EngineResult<()> {
        while want != 0 {
            let used = (self.position - self.window_at) as usize;
            if used == self.window_len {
                let (access, source, options) = (self.access, self.source, self.options);
                let input = &mut self.input;
                let stripe = self.window.len();
                let mut next = self.window_at + self.window_len as u64;
                self.window_at = next;
                self.window_len = 0;
                self.window_len = fill_ahead(
                    &mut |at, out| fetch(access, source, options, input, at, out),
                    self.window,
                    &mut next,
                    self.snapshot.len,
                    self.block_size,
                    stripe,
                )?;
                if self.window_len == 0 {
                    return Err(EngineError::InvalidState(
                        "creation hash frontier is discontinuous",
                    ));
                }
                continue;
            }
            let take = want.min(self.window_len - used);
            let bytes = &self.window[used..used + take];
            keep_read(&mut self.keep, self.position, bytes);
            self.file_hash.update(bytes);
            let quick = (QUICK_HASH_LEN as u64)
                .saturating_sub(self.position)
                .min(take as u64) as usize;
            self.quick_crc.update(&bytes[..quick]);
            each(bytes);
            if let Some(tap) = &mut self.tap {
                tap.write(self.position, bytes)?;
            }
            self.position += take as u64;
            want -= take;
        }
        Ok(())
    }

    /// Read the file's inline tail. As with a chunk, a failed read, whether
    /// made here or read ahead on a pool, is reported as the change behind
    /// it, if any.
    fn read_inline(&mut self, start: u64, out: &mut [u8]) -> EngineResult<()> {
        if let Err(error) = self.read(start, out) {
            ensure_snapshot(self.access, self.source, self.snapshot)?;
            return Err(error);
        }
        Ok(())
    }

    fn hash_chunk(
        &mut self,
        start: u64,
        length: u64,
        crc_length: u64,
    ) -> EngineResult<(Fingerprint, u64)> {
        if !self.reads {
            return Ok(([0; 16], 0));
        }
        // Planning writes nothing: the check after the file's last chunk
        // vouches for every chunk hash, and execution checks again before
        // reading. A failed read is reported as the change behind it, if any.
        let mut progress = self.options.stage(crate::runtime::Stage::Verify)?;
        if self.ahead.is_some() {
            return self.hash_chunk_ahead(start, length, crc_length, &mut progress);
        }
        if start != self.position {
            return Err(EngineError::InvalidState(
                "creation hash frontier is discontinuous",
            ));
        }
        let mut hash = FingerprintHasher::new();
        let mut crc = RollingHasher::new();
        let mut offset = 0u64;
        let want =
            usize::try_from(length).map_err(|_| EngineError::resource_limit("creation chunk"))?;
        let consumed = self.consume(want, |bytes| {
            hash.update(bytes);
            let crc_take = crc_length.saturating_sub(offset).min(bytes.len() as u64) as usize;
            crc.update(&bytes[..crc_take]);
            progress.advance(bytes.len() as u64);
            offset += bytes.len() as u64;
        });
        if let Err(error) = consumed {
            ensure_snapshot(self.access, self.source, self.snapshot)?;
            return Err(error);
        }
        Ok((hash.finalize(), crc.finalize()))
    }

    /// [`Self::hash_chunk`] with a pool: step the read-ahead until the chunk
    /// at `start` is finished. The walk must ask for the chunks it derived.
    fn hash_chunk_ahead(
        &mut self,
        start: u64,
        length: u64,
        crc_length: u64,
        progress: &mut crate::runtime::StageGuard,
    ) -> EngineResult<(Fingerprint, u64)> {
        let block_size = self.ahead.as_ref().map_or(1, |ahead| ahead.block_size);
        let full = length == block_size;
        if start != self.position
            || !start.is_multiple_of(block_size)
            || length != (self.snapshot.len - start).min(block_size)
            || crc_length != if full { length } else { TAIL_HASH_LEN as u64 }
        {
            return Err(EngineError::InvalidState(
                "creation hash frontier is discontinuous",
            ));
        }
        let mut reported = start;
        loop {
            let ahead = self.ahead.as_mut().expect("pooled planning");
            let done = ahead.hashed.clamp(start, start + length);
            if done > reported {
                progress.advance(done - reported);
                reported = done;
            }
            if let Some(&(at, fingerprint, rolling)) = ahead.ready.front() {
                if at != start {
                    return Err(EngineError::InvalidState(
                        "creation hash frontier is discontinuous",
                    ));
                }
                ahead.ready.pop_front();
                self.position += length;
                return Ok((fingerprint, rolling));
            }
            if let Err(error) = self.step() {
                ensure_snapshot(self.access, self.source, self.snapshot)?;
                return Err(error);
            }
        }
    }

    /// [`Self::read`] with a pool, which the walk calls only for the file's
    /// inline tail.
    fn read_inline_ahead(&mut self, start: u64, out: &mut [u8]) -> EngineResult<()> {
        loop {
            let ahead = self.ahead.as_mut().expect("pooled planning");
            if let Some((at, bytes)) = ahead.inline.take() {
                if at != start || bytes.len() != out.len() {
                    return Err(EngineError::InvalidState(
                        "creation hash frontier is discontinuous",
                    ));
                }
                out.copy_from_slice(&bytes);
                self.position += out.len() as u64;
                return Ok(());
            }
            self.step()?;
        }
    }

    /// Hash the oldest buffer read ahead: the pool runs the file hash and the
    /// chunk hashes side by side while this thread takes the CRCs and, with a
    /// second buffer, reads the next one: on this thread in the serial walk's
    /// order, or, under [`PositionedReads`], the same reads issued by pool
    /// workers at their offsets. BLAKE3 gives the same digest however
    /// its input is split, so the hashes are the serial walk's.
    fn step(&mut self) -> EngineResult<()> {
        let (access, source, options, len) =
            (self.access, self.source, self.options, self.snapshot.len);
        let (input, keep) = (&mut self.input, &mut self.keep);
        let read = |input: &mut WalkInput, keep: &mut Option<Vec<u8>>, at: u64, out: &mut [u8]| {
            fetch(access, source, options, input, at, out)?;
            keep_read(keep, at, out);
            Ok(())
        };
        let file_hash = &mut self.file_hash;
        let quick_crc = &mut self.quick_crc;
        let tap = &mut self.tap;
        let ahead = self.ahead.as_mut().expect("pooled planning");
        if let Some(error) = ahead.failed.take() {
            return Err(error);
        }
        let (block_size, stripe) = (ahead.block_size, ahead.stripe);
        let (index, start, filled) = match (ahead.filled.take(), &ahead.positioned) {
            (Some(filled), _) => filled,
            (None, Some(positioned)) => {
                let reads = BufferReads::plan(
                    &mut ahead.buffers[0],
                    &mut ahead.read,
                    len,
                    block_size,
                    stripe,
                )?;
                ahead.pool.in_place_scope(|scope| {
                    for _ in 0..reads.readers(positioned) {
                        let reads = &reads;
                        scope.spawn(move |_| {
                            reads.run(access, source, options, positioned.advice.as_ref());
                        });
                    }
                });
                let (start, filled) = reads.finish()?;
                keep_read(keep, start, &ahead.buffers[0][..filled]);
                (0, start, filled)
            }
            (None, None) => {
                let start = ahead.read;
                let buffer = &mut ahead.buffers[0];
                let filled = fill_ahead(
                    &mut |at, out| read(input, keep, at, out),
                    buffer,
                    &mut ahead.read,
                    len,
                    block_size,
                    stripe,
                )?;
                (0, start, filled)
            }
        };
        if filled == 0 {
            return Err(EngineError::InvalidState(
                "creation hash frontier is discontinuous",
            ));
        }
        let (low, high) = ahead.buffers.split_at_mut(1);
        let (current, mut spare) = if index == 0 {
            (&low[0], high.first_mut())
        } else {
            (&high[0], Some(&mut low[0]))
        };
        // Under a positioned shape the next buffer's reads are planned here
        // and issued by pool workers beside the hash; otherwise this thread
        // reads them in order while the pool hashes.
        let positioned = ahead.positioned.as_ref();
        let spare_reads = match positioned {
            Some(_) if ahead.read < len => spare
                .take()
                .map(|buffer| BufferReads::plan(buffer, &mut ahead.read, len, block_size, stripe)),
            _ => None,
        };
        let data = &current[..filled];
        let mut chunk_hash = std::mem::take(&mut ahead.chunk_hash);
        let mut fingerprints = Vec::new();
        let mut finished = Vec::new();
        let mut next = None;
        let mut encoded = Ok(());
        ahead.pool.in_place_scope(|scope| {
            // The reads go to the pool first: tasks from this thread are taken
            // in the order given, so idle workers start the reads and the rest
            // take the hash.
            if let (Some(positioned), Some(Ok(reads))) = (positioned, &spare_reads) {
                for _ in 0..reads.readers(positioned) {
                    scope.spawn(move |_| {
                        reads.run(access, source, options, positioned.advice.as_ref());
                    });
                }
            }
            scope.spawn(|_| {
                rayon::join(
                    || file_hash.update_admitted(data, true),
                    || {
                        use rayon::prelude::*;
                        // Only the first segment can continue a chunk begun
                        // in an earlier buffer, and only the last can stop
                        // short of its chunk's end; both go through the
                        // carried hash. Every chunk between starts and ends
                        // here, so those are hashed side by side, in order.
                        let segments: Vec<_> =
                            ahead_segments(start, filled, len, block_size).collect();
                        let ends = |(chunk, length, range): &(u64, u64, std::ops::Range<usize>)| {
                            start + range.end as u64 == chunk + length
                        };
                        let head = segments
                            .first()
                            .is_some_and(|(chunk, _, range)| start + range.start as u64 != *chunk)
                            as usize;
                        let tail = (segments.len() > head
                            && segments.last().is_some_and(|segment| !ends(segment)))
                            as usize;
                        for segment in &segments[..head] {
                            chunk_hash.update_admitted(&data[segment.2.clone()], true);
                            if ends(segment) {
                                fingerprints.push(chunk_hash.finalize());
                                chunk_hash = FingerprintHasher::new();
                            }
                        }
                        fingerprints.par_extend(
                            segments[head..segments.len() - tail].par_iter().map(
                                |(_, _, range)| {
                                    let block = &data[range.clone()];
                                    // A block below the split size is hashed on
                                    // this worker, by the wide kernel where the
                                    // target has one.
                                    if block.len() < crate::hash::PARALLEL_HASH_BYTES {
                                        return crate::fingerprint(block);
                                    }
                                    let mut hash = FingerprintHasher::new();
                                    hash.update_admitted(block, true);
                                    hash.finalize()
                                },
                            ),
                        );
                        for segment in &segments[segments.len() - tail..] {
                            chunk_hash.update_admitted(&data[segment.2.clone()], true);
                        }
                    },
                );
                // Encoded after it is hashed, so the workers do one and then
                // the other while the next buffer is read.
                if let Some(tap) = tap {
                    encoded = tap.write(start, data);
                }
            });
            if ahead.read < len
                && let Some(spare) = spare
            {
                let at = ahead.read;
                next = Some(
                    fill_ahead(
                        &mut |at, out| read(input, keep, at, out),
                        spare,
                        &mut ahead.read,
                        len,
                        block_size,
                        stripe,
                    )
                    .map(|filled| (at, filled)),
                );
            }
            let quick = (QUICK_HASH_LEN as u64)
                .saturating_sub(start)
                .min(filled as u64) as usize;
            quick_crc.update(&data[..quick]);
            for (chunk, length, range) in ahead_segments(start, filled, len, block_size) {
                let crc_length = if length == block_size {
                    length
                } else {
                    TAIL_HASH_LEN as u64
                };
                let offset = start + range.start as u64 - chunk;
                let take = crc_length.saturating_sub(offset).min(range.len() as u64) as usize;
                ahead
                    .chunk_crc
                    .update(&data[range.start..range.start + take]);
                if start + range.end as u64 == chunk + length {
                    if inline_tail(length, block_size) {
                        ahead.inline = Some((chunk, data[range].to_vec()));
                    }
                    finished.push((chunk, length, ahead.chunk_crc.finalize()));
                    ahead.chunk_crc = RollingHasher::new();
                }
            }
        });
        if let Some(reads) = spare_reads {
            next = Some(
                reads
                    .and_then(BufferReads::finish)
                    .inspect(|&(at, filled)| {
                        keep_read(keep, at, &ahead.buffers[1 - index][..filled]);
                    }),
            );
        }
        encoded?;
        ahead.chunk_hash = chunk_hash;
        for ((chunk, length, rolling), fingerprint) in finished.into_iter().zip(fingerprints) {
            if !inline_tail(length, block_size) {
                ahead.ready.push_back((chunk, fingerprint, rolling));
            }
        }
        ahead.hashed = start + filled as u64;
        match next {
            Some(Ok((at, filled))) => ahead.filled = Some((1 - index, at, filled)),
            Some(Err(error)) => ahead.failed = Some(error),
            None => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cauchy_stripe_reads_the_block_size_at_full_width() {
        // A block of 4 GiB or more is wider than any stripe, never narrower.
        assert_eq!(cauchy_stripe(1 << 20, 1 << 32, 2).unwrap(), 64 << 10);
        assert_eq!(cauchy_stripe(1 << 20, (1 << 32) + 6, 4).unwrap(), 64 << 10);
        assert_eq!(cauchy_stripe(1 << 20, 6, 4).unwrap(), 4);
        assert!(matches!(
            cauchy_stripe(1 << 20, 2, 4),
            Err(EngineError::ResourceLimit(_))
        ));
    }

    fn geometry(blocks: u64, first: u64, count: u64) -> (i8, u64, u64) {
        match fft_geometry_for(blocks, first, count).unwrap() {
            (
                CreationCodec::Fft {
                    capacity_log2,
                    interleave,
                },
                count,
            ) => (capacity_log2, interleave, count),
            other => panic!("{other:?}"),
        }
    }

    /// Reads of `len` bytes in `block_size` chunks through one-mebibyte
    /// buffers, as `(offset, length)` per read.
    fn ahead_reads(len: u64, block_size: u64, stripe: usize) -> Vec<(u64, usize)> {
        let mut reads = Vec::new();
        let mut buffer = vec![0; 1 << 20];
        let mut read = 0;
        while read < len {
            let filled = fill_ahead(
                &mut |at, out: &mut [u8]| {
                    reads.push((at, out.len()));
                    Ok(())
                },
                &mut buffer,
                &mut read,
                len,
                block_size,
                stripe,
            )
            .unwrap();
            assert!(filled > 0);
        }
        reads
    }

    /// The read-ahead reads a sequential read at a time across chunk
    /// boundaries, covers the file once in order, and reads an inline tail
    /// whole in one read of its own.
    #[test]
    fn read_ahead_spans_chunks_and_keeps_an_inline_tail_whole() {
        let block = 716_800u64;
        for (len, stripe) in [
            (20 * block, 1 << 20),
            (20 * block + 39, 1 << 20),
            (20 * block + 40, 1 << 20),
            (3 * block + 7, 4096),
            ((1 << 20) * 3 + 5, 1 << 20),
        ] {
            let reads = ahead_reads(len, block, stripe);
            let mut at = 0;
            for &(offset, length) in &reads {
                assert_eq!(offset, at);
                assert!(length > 0 && length <= stripe.max(39));
                at += length as u64;
            }
            assert_eq!(at, len);
            let last = (len - 1) / block * block;
            if inline_tail(len - last, block) {
                assert_eq!(*reads.last().unwrap(), (last, (len - last) as usize));
            }
            if stripe == 1 << 20 && len >= 3 << 20 {
                assert_eq!(
                    reads.len() as u64,
                    len.div_ceil(1 << 20) + u64::from(len % block == 39)
                );
            }
        }
    }

    fn refused(blocks: u64, first: u64, count: u64) -> bool {
        matches!(
            fft_geometry_for(blocks, first, count),
            Err(EngineError::Unsupported(_))
        )
    }

    /// The automatic FFT geometry at its edges: the smallest capacity, one
    /// cohort while the field holds it, and refusal only where no cohort
    /// count does.
    #[test]
    fn automatic_fft_geometry_edges() {
        // (blocks, first, count) -> (capacity_log2, interleave, count)
        for (request, expected) in [
            ((1024, 0, 0), (0, 0, 0)),
            ((1024, 0, 1), (0, 0, 1)),
            ((1024, 0, 103), (7, 0, 103)),
            ((1024, 0, 128), (7, 0, 128)),
            ((1024, 0, 129), (8, 0, 129)),
            // Recovery equal to, and several times, the input count.
            ((100, 0, 100), (7, 0, 100)),
            ((4, 0, 12), (4, 0, 12)),
            ((1, 0, 1000), (10, 0, 1000)),
            // The largest one-cohort geometries.
            ((32768, 0, 32768), (15, 0, 32768)),
            ((1, 0, 32768), (15, 0, 32768)),
            ((65535, 0, 1), (0, 0, 1)),
            // Past the field, the fewest cohorts, completed to whole rows.
            ((32769, 0, 32768), (14, 1, 32768)),
            ((65536, 0, 1), (0, 1, 2)),
            ((2, 0, 65536), (15, 1, 65536)),
            ((131_072, 0, 13_108), (13, 2, 13_110)),
            // A first index keeps to a row of the chosen cohort count.
            ((32769, 4, 32760), (14, 1, 32760)),
            ((1024, 1000, 24), (10, 0, 24)),
        ] {
            assert_eq!(
                geometry(request.0, request.1, request.2),
                expected,
                "{request:?}"
            );
        }
        assert!(refused(0, 0, 0));
        assert!(refused(0, 0, 1));
        assert!(refused(1, 0, 32769));
        assert!(refused(2, 0, 65537));
        assert!(refused(3, 0, u64::MAX));
        assert!(refused(1, u64::MAX, 1));
        // A first index inside every row the fitting cohort counts would cut.
        assert!(refused(65536, 1, 1));
    }

    /// Whatever the request, the chosen geometry holds it, fits the field,
    /// and one cohort fewer would not.
    #[test]
    fn automatic_fft_geometry_is_minimal() {
        for blocks in [
            1u64, 2, 3, 255, 256, 1000, 40_000, 65_535, 65_536, 200_001, 10_000_000,
        ] {
            for percent in [0u64, 1, 5, 10, 50, 100, 300] {
                let count = (blocks * percent).div_ceil(100);
                let (log2, interleave, rounded) = geometry(blocks, 0, count);
                let cohorts = interleave + 1;
                let capacity = 1u64 << log2;
                let fits = |cohorts: u64, capacity: u64| {
                    blocks.div_ceil(cohorts) + capacity <= 65536
                        && capacity * cohorts >= count
                        && capacity <= FFT_MAX_COHORT_CAPACITY
                };
                assert!(fits(cohorts, capacity), "{blocks} {percent}%");
                assert!(rounded >= count && rounded - count < cohorts);
                assert!(rounded.is_multiple_of(cohorts));
                if log2 > 0 {
                    assert!(capacity / 2 * cohorts < rounded, "{blocks} {percent}%");
                }
                if cohorts > 1 {
                    let fewer = cohorts - 1;
                    let rows = count.div_ceil(fewer).max(1).next_power_of_two();
                    assert!(!fits(fewer, rows), "{blocks} {percent}%");
                }
            }
        }
    }

    /// A source that vanishes when its inline tail is read: the read fails
    /// with `NotFound` and the source has no snapshot from then on.
    struct VanishingTail {
        inner: crate::source::MemorySourceAccess,
        tail_at: u64,
        gone: std::sync::atomic::AtomicBool,
    }

    impl SourceAccess for VanishingTail {
        fn snapshot(&self, source: SourceId) -> std::io::Result<Option<SourceSnapshot>> {
            if self.gone.load(std::sync::atomic::Ordering::SeqCst) {
                return Ok(None);
            }
            self.inner.snapshot(source)
        }
        fn read_at(&self, source: SourceId, offset: u64, out: &mut [u8]) -> std::io::Result<usize> {
            if offset >= self.tail_at {
                self.gone.store(true, std::sync::atomic::Ordering::SeqCst);
                return Err(std::io::ErrorKind::NotFound.into());
            }
            self.inner.read_at(source, offset, out)
        }
        fn next_available(
            &self,
            source: SourceId,
            offset: u64,
        ) -> std::io::Result<Option<std::ops::Range<u64>>> {
            self.inner.next_available(source, offset)
        }
    }

    /// A source rewritten while the hash pass reads it: from the first read
    /// at or past `from`, its snapshot names a new generation, and, when
    /// `truncate` is set, it ends at `from`.
    struct Rewritten {
        inner: crate::source::MemorySourceAccess,
        from: u64,
        truncate: bool,
        changed: std::sync::atomic::AtomicBool,
        advice: bool,
    }

    impl SourceAccess for Rewritten {
        fn snapshot(&self, source: SourceId) -> std::io::Result<Option<SourceSnapshot>> {
            let snapshot = self.inner.snapshot(source)?;
            if !self.changed.load(std::sync::atomic::Ordering::SeqCst) {
                return Ok(snapshot);
            }
            Ok(snapshot.map(|snapshot| SourceSnapshot {
                len: if self.truncate {
                    self.from
                } else {
                    snapshot.len
                },
                generation: snapshot.generation + 1,
            }))
        }
        fn read_at(&self, source: SourceId, offset: u64, out: &mut [u8]) -> std::io::Result<usize> {
            if offset >= self.from {
                self.changed
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                if self.truncate {
                    return Ok(0);
                }
            }
            self.inner.read_at(source, offset, out)
        }
        fn next_available(
            &self,
            source: SourceId,
            offset: u64,
        ) -> std::io::Result<Option<std::ops::Range<u64>>> {
            self.inner.next_available(source, offset)
        }
        fn positioned_reads(&self, _source: SourceId) -> bool {
            true
        }
        fn advise(&self, _source: SourceId, _offset: u64, _len: u64) -> std::io::Result<bool> {
            Ok(self.advice)
        }
    }

    /// A source rewritten or cut short part-way through the hash pass is
    /// reported as changed under every read shape, read by pool workers or
    /// by one reader.
    #[test]
    fn a_source_changed_during_the_hash_pass_is_reported_under_every_shape() {
        use crate::runtime::ReadStrategy;
        let len = (20 << 20) + 17;
        let bytes: Vec<u8> = (0..len).map(|i| (i * 131 + i / 977) as u8).collect();
        for strategy in [
            ReadStrategy::Sequential,
            ReadStrategy::positioned(),
            ReadStrategy::prefetch(),
        ] {
            for (from, truncate) in [(5 << 20, false), (5 << 20, true), (len - 17, false)] {
                let label = format!("{strategy:?} from {from} truncate {truncate}");
                let mut inner = crate::source::MemorySourceAccess::default();
                inner.insert(SourceId(1), 1, bytes.clone().into());
                let mut options = CreationOptions {
                    block_size: 1 << 20,
                    recovery_count: 2,
                    ..CreationOptions::default()
                };
                options.execution.workers = 4;
                options.execution.read_strategy = strategy;
                let execution = options.execution.clone();
                let result = CreationPlan::build(
                    Arc::new(Rewritten {
                        inner,
                        from,
                        truncate,
                        changed: false.into(),
                        advice: true,
                    }),
                    &[CreationSource {
                        name: "fixture.bin".into(),
                        source: SourceId(1),
                    }],
                    options,
                );
                assert!(
                    matches!(result, Err(EngineError::SourceChanged(SourceId(1)))),
                    "{label}: {:?}",
                    result.err()
                );
                // Advice is given only by the pool's readers.
                let advised = execution.diagnostics.source_advice() > 0;
                assert_eq!(
                    advised,
                    matches!(strategy, ReadStrategy::Prefetch { .. }),
                    "{label}"
                );
            }
        }
    }

    #[test]
    fn an_inline_tail_whose_source_vanished_is_reported_as_changed() {
        // A source large enough for a planning pool, one byte block per
        // buffer, so the 17-byte inline tail is read ahead on its own while
        // the last block is hashed; the failure waits for the walk to reach
        // the tail. The serial walk reads the tail itself.
        let block_size = 1u64 << 20;
        let large = crate::hash::PARALLEL_SOURCE_BYTES;
        let bytes: Vec<u8> = (0..large + 17).map(|i| (i * 131 + i / 977) as u8).collect();
        for workers in [1, 4] {
            let mut inner = crate::source::MemorySourceAccess::default();
            inner.insert(SourceId(1), 1, bytes.clone().into());
            let mut options = CreationOptions {
                block_size,
                recovery_count: 2,
                ..CreationOptions::default()
            };
            options.execution.workers = workers;
            let execution = options.execution.clone();
            let result = CreationPlan::build(
                Arc::new(VanishingTail {
                    inner,
                    tail_at: large,
                    gone: false.into(),
                }),
                &[CreationSource {
                    name: "fixture.bin".into(),
                    source: SourceId(1),
                }],
                options,
            );
            assert!(
                matches!(result, Err(EngineError::SourceChanged(SourceId(1)))),
                "{workers} workers: {:?}",
                result.err()
            );
            let stacks = execution
                .diagnostics
                .memory()
                .unwrap()
                .category(crate::runtime::MemoryCategory::WorkerStacks)
                .peak;
            assert_eq!(stacks > 0, workers > 1, "{workers} workers: planning pool");
        }
    }

    #[test]
    fn a_tail_goes_behind_the_first_placed_tail_with_room() {
        let mut slots = TailSlots::default();
        // Blocks 0 and 1 each take a tail, leaving 100 and 300 bytes spare.
        slots.place(0, 100);
        slots.place(1, 300);
        // 80 bytes fit behind the first tail placed, though block 1 is newer
        // and roomier; that tail is now closed behind the new one.
        assert_eq!(slots.take(80), Some(0));
        slots.place(0, 20);
        assert_eq!(slots.take(50), Some(1));
        slots.place(1, 250);
        // Only the newest tail in each block is open.
        assert_eq!(slots.take(260), None);
        // Block 0's open tail was placed before block 1's, so it is first.
        assert_eq!(slots.take(20), Some(0));
        slots.place(0, 0);
        assert_eq!(slots.take(20), Some(1));
        slots.place(1, 230);
        // The tree grows past its first sixteen leaves without losing any.
        for block in 2..40 {
            slots.place(block, block as u64);
        }
        assert_eq!(slots.take(200), Some(1));
        // Block 1's new tail is the newest placed, behind blocks 2 to 39.
        slots.place(1, 30);
        assert_eq!(slots.take(39), Some(39));
        assert_eq!(slots.take(5), Some(5));
        assert_eq!(slots.take(30), Some(30));
        assert_eq!(slots.take(39), None);
    }

    #[test]
    fn a_deduplicating_tail_goes_into_the_first_block_by_index_with_room() {
        let mut slots = TailSlots::by_block();
        // Block 1 took a tail first, then block 0's room was set later; the
        // lower index still wins, and a block stays open after taking a tail.
        slots.place(1, 500);
        slots.place(0, 100);
        assert_eq!(slots.take(90), Some(0));
        slots.place(0, 10);
        assert_eq!(slots.take(90), Some(1));
        slots.place(1, 410);
        assert_eq!(slots.take(10), Some(0));
        assert_eq!(slots.take(411), None);
        // Blocks never given room, such as whole-data blocks, have none, and
        // the tree grows to a far block index without losing any.
        slots.place(100, 700);
        assert_eq!(slots.take(600), Some(100));
        assert_eq!(slots.take(400), Some(1));
        slots.place(1, 0);
        assert_eq!(slots.take(400), Some(100));
    }

    #[test]
    fn a_carrier_repeats_its_metadata_once_per_doubling() {
        // Rows in a carrier against the copies the reference writes in all.
        for (units, copies) in [
            (1, 1),
            (2, 2),
            (4, 3),
            (8, 4),
            (15, 4),
            (16, 5),
            (32, 6),
            (40, 6),
            (64, 7),
            (821, 10),
            (2048, 12),
        ] {
            assert_eq!(1 + metadata_repeats(units), copies, "{units} units");
        }
        assert_eq!(metadata_repeats(0), 0);
    }

    #[test]
    fn repeated_packets_cycle_and_spread_between_the_units() {
        let common: Vec<Vec<u8>> = (b'a'..=b'c').map(|byte| vec![byte]).collect();
        let layout = |units: u64| {
            let mut repeats = MetadataRepeats::new(&common, units, true);
            let mut out = Vec::new();
            for done in 1..=units {
                out.push(b'|');
                repeats.after(done, &mut out).unwrap();
            }
            String::from_utf8(out).unwrap()
        };
        // `|` stands for a unit's payload packets.
        assert_eq!(layout(1), "|");
        assert_eq!(layout(2), "|a|bc");
        assert_eq!(layout(4), "|a|bc|a|bc");
        assert_eq!(layout(3), "|a|b|c");
        assert_eq!(layout(5), "|a|b|c|a|bc");
    }

    /// Two sources, a repeat of the first and an odd tail, behind one access.
    fn two_sources() -> (Arc<crate::source::MemorySourceAccess>, Vec<CreationSource>) {
        let mut access = crate::source::MemorySourceAccess::default();
        let mut sources = Vec::new();
        for (index, length) in [(0u64, 90_000u64), (1, 33_333)] {
            let bytes: Vec<u8> = (0..length).map(|i| (i * 131 + i / 977) as u8).collect();
            access.insert(SourceId(index), 1, bytes.into());
            sources.push(CreationSource {
                name: format!("{index}.bin"),
                source: SourceId(index),
            });
        }
        (Arc::new(access), sources)
    }

    /// A cancel raised as the first output is about to be installed is not
    /// honoured: the whole set is installed and execution succeeds.
    #[test]
    fn a_cancel_at_the_first_install_completes_the_set() {
        let (access, sources) = two_sources();
        let mut options = CreationOptions {
            block_size: 4096,
            recovery_count: 16,
            volumes: VolumeLayout::Uniform(4),
            ..CreationOptions::default()
        };
        options.execution.workers = 2;
        let cancel = options.execution.cancel.clone();
        let plan = CreationPlan::build(access, &sources, options).unwrap();
        let tree = crate::test_reference::TempTree::new("cancel-first-install");
        let stem = tree.path().join("set");
        CANCEL_AT_FIRST_PUBLISH.with(|flag| flag.set(true));
        let paths = plan.execute(&stem, tree.path()).unwrap();
        assert!(!CANCEL_AT_FIRST_PUBLISH.with(std::cell::Cell::get));
        assert!(cancel.check().is_err());
        assert_eq!(paths, plan.output_paths(&stem).collect::<Vec<_>>());
        for (path, size) in paths.iter().zip(&plan.requirements().output_sizes) {
            assert_eq!(std::fs::metadata(path).unwrap().len(), *size);
        }
        assert_eq!(
            std::fs::read_dir(tree.path()).unwrap().count(),
            paths.len(),
            "no temporary or spool is left"
        );
    }

    /// Execution never holds more of the budget than
    /// `memory_requirements` states, which never exceeds the limit, across
    /// codecs, fields, row placement, data carriers and worker counts.
    #[test]
    fn execution_stays_within_its_stated_peak() {
        let cases = [
            // (codec, block size, recovery, store data, workers, budget)
            (CreationCodec::Cauchy, 4096, 64, false, 1, None),
            (CreationCodec::Cauchy, 4096, 64, false, 4, Some(400 << 10)),
            (CreationCodec::Cauchy, 64, 300, true, 4, None),
            (CreationCodec::FftAuto, 4096, 64, false, 4, None),
            (CreationCodec::FftAuto, 4096, 64, true, 1, Some(400 << 10)),
            (CreationCodec::FftAuto, 64, 300, false, 4, None),
            (CreationCodec::FftAuto, 64, 300, false, 2, Some(4 << 20)),
        ];
        for (codec, block_size, recovery_count, store_data, workers, budget) in cases {
            let label = format!(
                "{codec:?} {block_size} {recovery_count} {store_data} {workers} {budget:?}"
            );
            let (access, sources) = two_sources();
            let mut options = CreationOptions {
                block_size,
                codec,
                recovery_count,
                store_data,
                volumes: VolumeLayout::Variable,
                ..CreationOptions::default()
            };
            options.execution.workers = workers;
            if let Some(limit) = budget {
                options.execution.memory = crate::runtime::MemoryBudget::new(limit);
            }
            let memory = options.execution.memory.clone();
            let plan = CreationPlan::build(access, &sources, options).unwrap();
            let tree = crate::test_reference::TempTree::new("stated-peak");
            let stem = tree.path().join("set");
            let stated = plan.memory_requirements(&stem, tree.path()).unwrap();
            assert!(
                stated.retained_bytes <= stated.peak_bytes,
                "{label}: {stated:?}"
            );
            assert!(stated.peak_bytes <= memory.limit(), "{label}: {stated:?}");
            memory.reset_peak();
            plan.execute(&stem, tree.path()).unwrap();
            assert!(
                memory.peak() <= stated.peak_bytes,
                "{label}: held {} of a stated {stated:?}",
                memory.peak()
            );
        }
    }
}
