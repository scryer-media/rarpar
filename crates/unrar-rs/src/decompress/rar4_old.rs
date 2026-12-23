//! RAR4 compatibility decoders for pre-RAR29 compressed members.
//!
//! RAR 3.x/4.x use the RAR29 unpacker implemented in `rar4.rs`. Older
//! RAR 2.0/2.6 and RAR 1.5 members use different bitstreams. This module
//! implements the legacy `Unpack20` and `Unpack15` control flow so those
//! members stay out of the RAR29 decoder.

use std::io::{Read, Write};
use std::sync::{Arc, Mutex};

use super::lz::bitstream::{BitRead, BitReader, StreamingBitReader};
use super::lz::huffman::HuffmanTable;
use super::lz::window::{Window, WindowSource};
use super::rar4::{Rar4LzDecoder, rebuild_table};
use crate::error::{RarError, RarResult};

/// Borrow a recycled `StreamingBitReader` input buffer, allocating on first use.
///
/// Both legacy decoders build a fresh reader per member (each member's data
/// area is an independent bitstream) but park the 512 KiB backing allocation
/// in `self.input_buffer` between members. Reuse needs no zeroing; see
/// `StreamingBitReader::with_buffer`.
fn take_input_buffer(slot: &mut Option<Box<[u8]>>) -> Box<[u8]> {
    slot.take()
        .unwrap_or_else(StreamingBitReader::<std::io::Empty>::alloc_buffer)
}

const MAX_DICT_SIZE: u64 = 256 * 1024 * 1024;
const MIN_RAR4_UNPACK_WINDOW: u64 = 0x40000;
const UNPACK_MAX_WRITE: usize = 0x400000;
const OLD_FLUSH_GUARD: usize = 0x1004;

const NC20: usize = 298;
const DC20: usize = 48;
const RC20: usize = 28;
const BC20: usize = 19;
const MC20: usize = 257;
const TABLE20_SIZE: usize = MC20 * 4;

const LDECODE20: [usize; 28] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128,
    160, 192, 224,
];
const LBITS20: [u8; 28] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
];
const DDECODE20: [usize; DC20] = [
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536,
    2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608,
    262144, 327680, 393216, 458752, 524288, 589824, 655360, 720896, 786432, 851968, 917504, 983040,
];
const DBITS20: [u8; DC20] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14, 15, 15, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
];
const SDDECODE20: [usize; 8] = [0, 4, 8, 16, 32, 64, 128, 192];
const SDBITS20: [u8; 8] = [2, 2, 3, 4, 5, 6, 6, 6];

const STARTL1: usize = 2;
const DECL1: [u32; 11] = [
    0x8000, 0xa000, 0xc000, 0xd000, 0xe000, 0xea00, 0xee00, 0xf000, 0xf200, 0xf200, 0xffff,
];
const POSL1: [usize; 13] = [0, 0, 0, 2, 3, 5, 7, 11, 16, 20, 24, 32, 32];

const STARTL2: usize = 3;
const DECL2: [u32; 10] = [
    0xa000, 0xc000, 0xd000, 0xe000, 0xea00, 0xee00, 0xf000, 0xf200, 0xf240, 0xffff,
];
const POSL2: [usize; 13] = [0, 0, 0, 0, 5, 7, 9, 13, 18, 22, 26, 34, 36];

const STARTHF0: usize = 4;
const DECHF0: [u32; 9] = [
    0x8000, 0xc000, 0xe000, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xffff,
];
const POSHF0: [usize; 13] = [0, 0, 0, 0, 0, 8, 16, 24, 33, 33, 33, 33, 33];

const STARTHF1: usize = 5;
const DECHF1: [u32; 8] = [
    0x2000, 0xc000, 0xe000, 0xf000, 0xf200, 0xf200, 0xf7e0, 0xffff,
];
const POSHF1: [usize; 13] = [0, 0, 0, 0, 0, 0, 4, 44, 60, 76, 80, 80, 127];

const STARTHF2: usize = 5;
const DECHF2: [u32; 8] = [
    0x1000, 0x2400, 0x8000, 0xc000, 0xfa00, 0xffff, 0xffff, 0xffff,
];
const POSHF2: [usize; 13] = [0, 0, 0, 0, 0, 0, 2, 7, 53, 117, 233, 0, 0];

const STARTHF3: usize = 6;
const DECHF3: [u32; 7] = [0x800, 0x2400, 0xee00, 0xfe80, 0xffff, 0xffff, 0xffff];
const POSHF3: [usize; 13] = [0, 0, 0, 0, 0, 0, 0, 2, 16, 218, 251, 0, 0];

const STARTHF4: usize = 8;
const DECHF4: [u32; 6] = [0xff00, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff];
const POSHF4: [usize; 13] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 0, 0, 0];

pub(crate) enum Rar4Decoder {
    V15(Box<Rar15Decoder>),
    V20(Box<Rar20Decoder>),
    V29(Box<Rar4LzDecoder>),
}

/// Borrows of the `Unpack` members that outlive an unpack-version switch.
///
/// Field for field this is unrar's `Window` + `OldDist`/`OldDistPtr`/
/// `LastDist`/`LastLength` block (unpack.hpp:296-310), which lives once per
/// `Unpack` object and is therefore shared by methods 15, 20/26 and 29.
pub(crate) struct Rar4SharedLzState<'a> {
    /// `Window`, together with the `UnpPtr`/`WrPtr`/`FirstWinDone` cursors that
    /// rarpar keeps inside it.
    pub(crate) window: &'a mut Window,
    /// `OldDist[4]`. Method 29 indexes it directly and shifts it in
    /// `InsertOldDist`; methods 15 and 20 address it through `OldDistPtr`.
    pub(crate) old_dist: &'a mut [usize; 4],
    /// `OldDistPtr`, written only by `CopyString15`/`CopyString20`.
    pub(crate) old_dist_ptr: &'a mut usize,
    /// `LastDist`, read only by the 1.5/2.0 decoders.
    pub(crate) last_dist: &'a mut usize,
    /// `LastLength`.
    pub(crate) last_length: &'a mut usize,
}

impl Rar4SharedLzState<'_> {
    /// Exchange the shared block with another decoder's.
    ///
    /// A swap rather than a move: the incoming decoder was just built and its
    /// own freshly allocated window goes back to the outgoing one, which is
    /// about to be dropped.
    fn swap_with(&mut self, other: &mut Rar4SharedLzState<'_>) {
        std::mem::swap(self.window, other.window);
        std::mem::swap(self.old_dist, other.old_dist);
        std::mem::swap(self.old_dist_ptr, other.old_dist_ptr);
        std::mem::swap(self.last_dist, other.last_dist);
        std::mem::swap(self.last_length, other.last_length);
    }
}

impl Rar4Decoder {
    #[cfg(test)]
    pub(crate) fn new(version: u8, dict_size: usize, method: u8) -> RarResult<Self> {
        Self::new_in(version, dict_size, method, &WindowSource::default())
    }

    /// Build the decoder for `version`, its window coming from `source`.
    pub(crate) fn new_in(
        version: u8,
        dict_size: usize,
        method: u8,
        source: &WindowSource,
    ) -> RarResult<Self> {
        let dict_size = old_rar_window_size(dict_size);
        match version {
            13..=15 => Ok(Self::V15(Box::new(Rar15Decoder::try_new_in(
                dict_size, source,
            )?))),
            20 | 26 => Ok(Self::V20(Box::new(Rar20Decoder::try_new_in(
                dict_size, source,
            )?))),
            29 => Ok(Self::V29(Box::new(Rar4LzDecoder::try_new_in(
                dict_size, source,
            )?))),
            _ => Err(RarError::UnsupportedCompression { method, version }),
        }
    }

    /// Prepare this decoder for the next member of the archive.
    ///
    /// `solid` is the **per-file** effective flag, not the archive flag: unrar
    /// dispatches on `FileHead.Solid` for RAR 2.0+ members (extract.cpp:917-922)
    /// and re-runs the full `UnpInitData*(false)` reset for a non-solid member
    /// even inside a solid archive.
    pub(crate) fn prepare_member(&mut self, solid: bool, dict_size: usize) -> RarResult<()> {
        let dict_size = old_rar_window_size(dict_size);
        match self {
            Self::V15(decoder) => decoder.prepare_member(solid, dict_size),
            Self::V20(decoder) => decoder.prepare_member(solid, dict_size),
            Self::V29(decoder) => decoder.prepare_member(solid, dict_size),
        }
    }

    /// The `Unpack` members every RAR4-family unpack method shares.
    ///
    /// unrar serves methods 15, 20/26 and 29 from one `Unpack` object:
    /// `DoUnpack` dispatches into `Unpack15`/`Unpack20`/`Unpack29`
    /// (unpack.cpp:154-190) and all three address the same `Window`, the same
    /// `UnpPtr`/`WrPtr` cursors and the same `OldDist`/`LastDist`/`LastLength`
    /// history. `UnpInitData(true)` deliberately leaves every one of them alone
    /// (unpack.cpp:194-206), so a *solid* member that changes unpack version
    /// keeps reading the previous member's dictionary. This borrow view is what
    /// [`Self::prepare_slot`] hands from the outgoing decoder to the incoming
    /// one to reproduce that.
    fn shared_lz_state(&mut self) -> Rar4SharedLzState<'_> {
        match self {
            Self::V15(decoder) => decoder.shared_lz_state(),
            Self::V20(decoder) => decoder.shared_lz_state(),
            Self::V29(decoder) => decoder.shared_lz_state(),
        }
    }

    /// Prepare a cached decoder slot for the next member, building the decoder
    /// on first use.
    ///
    /// An unpack-version switch (15 ↔ 20/26 ↔ 29) builds the incoming variant —
    /// the enum wraps a boxed per-version decoder, so its per-version tables
    /// necessarily restart — but the dictionary and the distance history move
    /// across with [`Self::shared_lz_state`], which is the part the oracle
    /// shares between methods. Every same-version member, solid or not, takes
    /// the reuse path through [`Self::prepare_member`] and keeps its tables and
    /// PPMd arena as well.
    ///
    /// `max_ppmd_arena_size` is applied to the decoder on every call, so a
    /// cached decoder follows a limit changed between members. A PPMd model
    /// the member continues without a reset header is checked against it
    /// when the member first decodes with that model.
    ///
    /// `window` is where a decoder built here gets its window; a cached
    /// decoder keeps the source it was built with.
    pub(crate) fn prepare_slot<'a>(
        slot: &'a mut Option<Self>,
        solid: bool,
        dict_size: usize,
        version: u8,
        method: u8,
        max_ppmd_arena_size: u64,
        window: &WindowSource,
    ) -> RarResult<&'a mut Self> {
        if slot
            .as_ref()
            .is_some_and(|decoder| !decoder.supports_version(version))
        {
            // Built before the hand-over so an unsupported version leaves the
            // cached decoder untouched. Its fresh window is what the outgoing
            // decoder keeps, and is dropped with it.
            let mut next = Self::new_in(version, dict_size, method, window)?;
            {
                let previous = slot.as_mut().expect("slot is occupied");
                let mut incoming = next.shared_lz_state();
                previous.shared_lz_state().swap_with(&mut incoming);
            }
            *slot = Some(next);
        }

        match slot.as_mut() {
            Some(decoder) => decoder.prepare_member(solid, dict_size)?,
            None => *slot = Some(Self::new_in(version, dict_size, method, window)?),
        }

        let decoder = slot.as_mut().expect("RAR4 decoder prepared above");
        decoder.set_ppmd_arena_limit(max_ppmd_arena_size);
        Ok(decoder)
    }

    /// Set the largest PPMd model arena a block header may declare. Only
    /// unpack version 29 has PPMd blocks; the older decoders ignore it.
    pub(crate) fn set_ppmd_arena_limit(&mut self, bytes: u64) {
        if let Self::V29(decoder) = self {
            decoder.set_ppm_arena_limit(bytes);
        }
    }

    pub(crate) fn supports_version(&self, version: u8) -> bool {
        matches!(
            (self, version),
            (Self::V15(_), 13..=15) | (Self::V20(_), 20 | 26) | (Self::V29(_), 29)
        )
    }

    pub(crate) fn decompress_to_writer<W: Write>(
        &mut self,
        input: &[u8],
        unpacked_size: u64,
        writer: &mut W,
    ) -> RarResult<u64> {
        match self {
            Self::V15(decoder) => decoder.decompress_to_writer(input, unpacked_size, writer),
            Self::V20(decoder) => decoder.decompress_to_writer(input, unpacked_size, writer),
            Self::V29(decoder) => decoder.decompress_to_writer(input, unpacked_size, writer),
        }
    }

    pub(crate) fn decompress_reader_to_writer<R: Read, W: Write>(
        &mut self,
        input: R,
        unpacked_size: u64,
        writer: &mut W,
    ) -> RarResult<u64> {
        match self {
            Self::V15(decoder) => decoder.decompress_reader_to_writer(input, unpacked_size, writer),
            Self::V20(decoder) => decoder.decompress_reader_to_writer(input, unpacked_size, writer),
            Self::V29(decoder) => decoder.decompress_reader_to_writer(input, unpacked_size, writer),
        }
    }

    pub(crate) fn decompress_reader_to_writer_chunked<R: Read, F, W>(
        &mut self,
        input: R,
        unpacked_size: u64,
        first_volume_index: usize,
        shared_transitions: Arc<Mutex<Vec<super::VolumeTransition>>>,
        writer_factory: F,
    ) -> RarResult<Vec<(usize, u64)>>
    where
        W: Write,
        F: FnMut(usize) -> RarResult<W>,
    {
        match self {
            Self::V15(decoder) => decoder.decompress_reader_to_writer_chunked(
                input,
                unpacked_size,
                first_volume_index,
                shared_transitions,
                writer_factory,
            ),
            Self::V20(decoder) => decoder.decompress_reader_to_writer_chunked(
                input,
                unpacked_size,
                first_volume_index,
                shared_transitions,
                writer_factory,
            ),
            Self::V29(decoder) => decoder.decompress_reader_to_writer_chunked(
                input,
                unpacked_size,
                first_volume_index,
                shared_transitions,
                writer_factory,
            ),
        }
    }
}

pub(crate) fn ensure_supported_rar4_version(version: u8, method: u8) -> RarResult<()> {
    match version {
        13..=15 | 20 | 26 | 29 => Ok(()),
        _ => Err(RarError::UnsupportedCompression { method, version }),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn decompress_rar4_to_writer<W: Write>(
    input: &[u8],
    unpacked_size: u64,
    version: u8,
    method: u8,
    dict_size: u64,
    writer: &mut W,
    max_ppmd_arena_size: u64,
    window: &WindowSource,
) -> RarResult<u64> {
    // Checked against the RAR4 maximum of 256 MiB, so it fits a `usize`.
    check_dict_size(dict_size)?;
    let mut decoder = Rar4Decoder::new_in(version, dict_size as usize, method, window)?;
    decoder.set_ppmd_arena_limit(max_ppmd_arena_size);
    decoder.decompress_to_writer(input, unpacked_size, writer)
}

/// One-shot RAR4 decode of a reader into a writer.
///
/// The member extraction paths all go through `RarArchive`'s cached decoder
/// slot now; this remains for the service/subdata path, which is not part of
/// the solid stream and must never disturb the cached decoder.
#[cfg(any(windows, test))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn decompress_rar4_reader_to_writer<R: Read, W: Write>(
    input: R,
    unpacked_size: u64,
    version: u8,
    method: u8,
    dict_size: u64,
    writer: &mut W,
    max_ppmd_arena_size: u64,
    window: &WindowSource,
) -> RarResult<u64> {
    // Checked against the RAR4 maximum of 256 MiB, so it fits a `usize`.
    check_dict_size(dict_size)?;
    let mut decoder = Rar4Decoder::new_in(version, dict_size as usize, method, window)?;
    decoder.set_ppmd_arena_limit(max_ppmd_arena_size);
    decoder.decompress_reader_to_writer(input, unpacked_size, writer)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn decompress_rar4_to_writer_chunked<F, W>(
    input: &[u8],
    unpacked_size: u64,
    version: u8,
    method: u8,
    dict_size: u64,
    first_volume_index: usize,
    boundaries: &[super::VolumeTransition],
    writer_factory: F,
    max_ppmd_arena_size: u64,
    window: &WindowSource,
) -> RarResult<Vec<(usize, u64)>>
where
    W: Write,
    F: FnMut(usize) -> RarResult<W>,
{
    // Checked against the RAR4 maximum of 256 MiB, so it fits a `usize`.
    check_dict_size(dict_size)?;
    let mut decoder = Rar4Decoder::new_in(version, dict_size as usize, method, window)?;
    decoder.set_ppmd_arena_limit(max_ppmd_arena_size);
    match &mut decoder {
        Rar4Decoder::V15(decoder) => decoder.decompress_to_writer_chunked(
            input,
            unpacked_size,
            first_volume_index,
            boundaries,
            writer_factory,
        ),
        Rar4Decoder::V20(decoder) => decoder.decompress_to_writer_chunked(
            input,
            unpacked_size,
            first_volume_index,
            boundaries,
            writer_factory,
        ),
        Rar4Decoder::V29(decoder) => decoder.decompress_to_writer_chunked(
            input,
            unpacked_size,
            first_volume_index,
            boundaries,
            writer_factory,
        ),
    }
}

fn check_dict_size(dict_size: u64) -> RarResult<()> {
    let effective_size = effective_rar4_window_size(dict_size);
    if effective_size > MAX_DICT_SIZE {
        return Err(RarError::DictionaryTooLarge {
            size: effective_size,
            max: MAX_DICT_SIZE,
        });
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// Test-only RAR4 window size, see [`with_rar4_window_size`].
    static WINDOW_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// Run `body` with every RAR4/RAR3 member decoding against a `bytes`-sized
/// dictionary.
///
/// No real archive declares a window below `MIN_RAR4_UNPACK_WINDOW` (256 KiB),
/// which is larger than every fixture member, so the ring never wraps in-suite
/// and the batched literal store's wrap handling would otherwise go untested.
/// Forcing a small window makes it wrap continuously; a size that is not a
/// multiple of eight also puts the ring boundary at every phase relative to the
/// eight-literal batch.
///
/// Output decoded this way does not match the archive's checksum — callers must
/// extract with verification off and compare the bytes themselves.
#[cfg(test)]
pub(crate) fn with_rar4_window_size<T>(bytes: u64, body: impl FnOnce() -> T) -> T {
    struct Restore(Option<u64>);
    impl Drop for Restore {
        fn drop(&mut self) {
            WINDOW_OVERRIDE.with(|cell| cell.set(self.0));
        }
    }

    let _restore = Restore(WINDOW_OVERRIDE.with(std::cell::Cell::get));
    WINDOW_OVERRIDE.with(|cell| cell.set(Some(bytes)));
    body()
}

pub(crate) fn effective_rar4_window_size(dict_size: u64) -> u64 {
    #[cfg(test)]
    if let Some(bytes) = WINDOW_OVERRIDE.with(std::cell::Cell::get) {
        return bytes;
    }
    dict_size.max(MIN_RAR4_UNPACK_WINDOW)
}

fn old_rar_window_size(dict_size: usize) -> usize {
    effective_rar4_window_size(dict_size as u64) as usize
}

fn old_flush_threshold(window: &Window) -> usize {
    window
        .dict_size()
        .saturating_sub(OLD_FLUSH_GUARD)
        .clamp(1, UNPACK_MAX_WRITE)
}

fn copy_match(
    window: &mut Window,
    distance: usize,
    length: usize,
    output_size: u64,
    unpacked_size: u64,
    rar15_zero_distance: bool,
) -> RarResult<u64> {
    // Bounded in u64 before narrowing: 4 GiB or more remaining must not
    // shrink the visible part of a match on a 32-bit target.
    let visible_len = (unpacked_size - output_size).min(length as u64) as usize;
    if rar15_zero_distance {
        window.copy_rar15_with_visible_len(distance, length, visible_len)?;
    } else {
        window.copy_with_visible_len(distance, length, visible_len)?;
    }
    Ok(output_size + visible_len as u64)
}

#[derive(Clone, Copy, Default)]
struct AudioVariables {
    k1: i32,
    k2: i32,
    k3: i32,
    k4: i32,
    k5: i32,
    d1: i32,
    d2: i32,
    d3: i32,
    d4: i32,
    last_delta: i32,
    dif: [u32; 11],
    byte_count: u32,
    last_char: u32,
}

pub(crate) struct Rar20Decoder {
    window: Window,
    old_dist: [usize; 4],
    old_dist_ptr: usize,
    last_dist: usize,
    last_length: usize,
    ld_table: Option<HuffmanTable>,
    dd_table: Option<HuffmanTable>,
    rd_table: Option<HuffmanTable>,
    md_tables: [Option<HuffmanTable>; 4],
    /// Storage for the bit-length table, live only inside a table read.
    bd_table: Option<HuffmanTable>,
    old_table: [u8; TABLE20_SIZE],
    audio_block: bool,
    cur_channel: usize,
    channels: usize,
    channel_delta: i32,
    audio_vars: [AudioVariables; 4],
    tables_read: bool,
    /// Recycled `StreamingBitReader` input buffer (see `take_input_buffer`).
    input_buffer: Option<Box<[u8]>>,
}

impl Rar20Decoder {
    #[cfg(test)]
    fn try_new(dict_size: usize) -> RarResult<Self> {
        Self::try_new_in(dict_size, &WindowSource::default())
    }

    fn try_new_in(dict_size: usize, source: &WindowSource) -> RarResult<Self> {
        Ok(Self {
            window: Window::try_new_in(dict_size, source)?,
            old_dist: [usize::MAX; 4],
            old_dist_ptr: 0,
            last_dist: usize::MAX,
            last_length: 0,
            ld_table: None,
            dd_table: None,
            rd_table: None,
            md_tables: std::array::from_fn(|_| None),
            bd_table: None,
            old_table: [0; TABLE20_SIZE],
            audio_block: false,
            cur_channel: 0,
            channels: 1,
            channel_delta: 0,
            audio_vars: [AudioVariables::default(); 4],
            tables_read: false,
            input_buffer: None,
        })
    }

    /// See [`Rar4Decoder::shared_lz_state`].
    pub(crate) fn shared_lz_state(&mut self) -> Rar4SharedLzState<'_> {
        Rar4SharedLzState {
            window: &mut self.window,
            old_dist: &mut self.old_dist,
            old_dist_ptr: &mut self.old_dist_ptr,
            last_dist: &mut self.last_dist,
            last_length: &mut self.last_length,
        }
    }

    /// Per-member preparation for the RAR 2.x decoder.
    ///
    /// `solid == false` performs `UnpInitData(false)` + `UnpInitData20(false)`
    /// (unpack.cpp:208-219, unpack20.cpp:279-293): distance history, the
    /// `BlockTables` decode tables, the audio state, `UnpOldTable20` and the
    /// per-channel `MD` tables all restart, and the window is re-pointed
    /// without a memset. `solid == true` keeps every one of them.
    pub(crate) fn prepare_member(&mut self, solid: bool, dict_size: usize) -> RarResult<()> {
        if solid {
            return super::rar4::ensure_solid_window_dict(self.window.dict_size(), dict_size);
        }

        self.window.reset_for_reuse(dict_size)?;

        // UnpInitData(false).
        self.old_dist = [usize::MAX; 4];
        self.old_dist_ptr = 0;
        self.last_dist = usize::MAX;
        self.last_length = 0;
        // memset(&BlockTables,0,sizeof(BlockTables)) — the live decode tables.
        self.ld_table = None;
        self.dd_table = None;
        self.rd_table = None;

        // UnpInitData20(false).
        self.tables_read = false;
        self.audio_block = false;
        self.channel_delta = 0;
        self.cur_channel = 0;
        self.channels = 1;
        self.audio_vars = [AudioVariables::default(); 4];
        self.old_table.fill(0);
        self.md_tables = std::array::from_fn(|_| None);
        Ok(())
    }

    fn begin_file_decode(&mut self) {
        self.window.mark_flushed(self.window.total_written());
    }

    fn decompress_to_writer<W: Write>(
        &mut self,
        input: &[u8],
        unpacked_size: u64,
        writer: &mut W,
    ) -> RarResult<u64> {
        let mut reader = BitReader::new(input);
        self.decompress_with_reader(&mut reader, unpacked_size, writer)
    }

    fn decompress_reader_to_writer<R: Read, W: Write>(
        &mut self,
        input: R,
        unpacked_size: u64,
        writer: &mut W,
    ) -> RarResult<u64> {
        // Recycled 512 KiB input buffer, handed back on every exit path.
        let buf = take_input_buffer(&mut self.input_buffer);
        let mut reader = StreamingBitReader::with_buffer(input, buf);
        let result = self.decompress_with_reader(&mut reader, unpacked_size, writer);
        self.input_buffer = Some(reader.into_buffer());
        result
    }

    fn decompress_with_reader<R: BitRead, W: Write>(
        &mut self,
        reader: &mut R,
        unpacked_size: u64,
        writer: &mut W,
    ) -> RarResult<u64> {
        if unpacked_size == 0 {
            return Ok(0);
        }

        self.begin_file_decode();
        if !self.tables_read {
            self.read_tables(reader)?;
        }

        let mut output_size = 0;
        let flush_threshold = old_flush_threshold(&self.window);
        while output_size < unpacked_size {
            if !reader.has_bits() {
                break;
            }
            let prev = output_size;
            output_size = self.decode_symbol(reader, output_size, unpacked_size)?;
            if output_size == prev && !reader.has_bits() {
                break;
            }
            if self.window.unflushed_bytes() as usize >= flush_threshold {
                self.window
                    .flush_to_writer(writer)
                    .map_err(RarError::from)?;
            }
        }

        self.read_last_tables(reader)?;
        self.window
            .flush_to_writer(writer)
            .map_err(RarError::from)?;
        Ok(output_size)
    }

    fn decompress_to_writer_chunked<F, W>(
        &mut self,
        input: &[u8],
        unpacked_size: u64,
        first_volume_index: usize,
        boundaries: &[super::VolumeTransition],
        writer_factory: F,
    ) -> RarResult<Vec<(usize, u64)>>
    where
        W: Write,
        F: FnMut(usize) -> RarResult<W>,
    {
        let mut reader = BitReader::new(input);
        self.decompress_chunked_with_reader(
            &mut reader,
            unpacked_size,
            first_volume_index,
            |idx| Ok(boundaries.get(idx).cloned()),
            writer_factory,
        )
    }

    fn decompress_reader_to_writer_chunked<Rd: Read, F, W>(
        &mut self,
        input: Rd,
        unpacked_size: u64,
        first_volume_index: usize,
        shared_transitions: Arc<Mutex<Vec<super::VolumeTransition>>>,
        writer_factory: F,
    ) -> RarResult<Vec<(usize, u64)>>
    where
        W: Write,
        F: FnMut(usize) -> RarResult<W>,
    {
        // Recycled 512 KiB input buffer, handed back on every exit path.
        let buf = take_input_buffer(&mut self.input_buffer);
        let mut reader = StreamingBitReader::with_buffer(input, buf);
        let result = self.decompress_chunked_with_reader(
            &mut reader,
            unpacked_size,
            first_volume_index,
            |idx| {
                shared_transitions
                    .lock()
                    .map_err(|_| RarError::CorruptArchive {
                        detail: "RAR old-format volume transition state is poisoned".into(),
                    })
                    .map(|guard| guard.get(idx).cloned())
            },
            writer_factory,
        );
        self.input_buffer = Some(reader.into_buffer());
        result
    }

    fn decompress_chunked_with_reader<R: BitRead, F, G, W>(
        &mut self,
        reader: &mut R,
        unpacked_size: u64,
        first_volume_index: usize,
        mut boundary_at: G,
        mut writer_factory: F,
    ) -> RarResult<Vec<(usize, u64)>>
    where
        W: Write,
        F: FnMut(usize) -> RarResult<W>,
        G: FnMut(usize) -> RarResult<Option<super::VolumeTransition>>,
    {
        if unpacked_size == 0 {
            return Ok(Vec::new());
        }

        self.begin_file_decode();
        if !self.tables_read {
            self.read_tables(reader)?;
        }

        let mut chunks = Vec::new();
        let mut current_vol = first_volume_index;
        let mut current_writer = writer_factory(current_vol)?;
        let mut chunk_bytes = 0u64;
        let mut boundary_idx = 0usize;
        let mut pending_boundary_volume = None;
        let mut output_size = 0u64;
        let flush_threshold = old_flush_threshold(&self.window);

        while output_size < unpacked_size {
            if !reader.has_bits() {
                break;
            }
            let prev = output_size;
            output_size = self.decode_symbol(reader, output_size, unpacked_size)?;
            chunk_bytes += output_size - prev;
            // Same stall guard as the non-chunked loop: a table-read symbol
            // produces no output, so without this a drained reader that still
            // reports a byte would spin forever.
            if output_size == prev && !reader.has_bits() {
                break;
            }

            if pending_boundary_volume.is_none()
                && let Some(boundary) = boundary_at(boundary_idx)?
                && reader.byte_position() as u64 >= boundary.compressed_offset
            {
                pending_boundary_volume = Some(boundary.volume_index);
                boundary_idx += 1;
            }

            if pending_boundary_volume.is_some()
                || self.window.unflushed_bytes() as usize >= flush_threshold
            {
                self.window
                    .flush_to_writer(&mut current_writer)
                    .map_err(RarError::from)?;
            }

            if let Some(next_vol) = pending_boundary_volume.take() {
                chunks.push((current_vol, chunk_bytes));
                current_vol = next_vol;
                current_writer = writer_factory(current_vol)?;
                chunk_bytes = 0;
            }
        }

        self.read_last_tables(reader)?;
        self.window
            .flush_to_writer(&mut current_writer)
            .map_err(RarError::from)?;
        if chunk_bytes > 0 || chunks.is_empty() {
            chunks.push((current_vol, chunk_bytes));
        }

        Ok(chunks)
    }

    fn decode_symbol<R: BitRead>(
        &mut self,
        reader: &mut R,
        output_size: u64,
        unpacked_size: u64,
    ) -> RarResult<u64> {
        if self.audio_block {
            let audio_number = self.md_tables[self.cur_channel]
                .as_ref()
                .ok_or_else(|| RarError::CorruptArchive {
                    detail: "RAR20: missing audio Huffman table".into(),
                })?
                .decode(reader)? as usize;
            if audio_number == 256 {
                self.read_tables(reader)?;
                return Ok(output_size);
            }

            let byte = self.decode_audio(audio_number as i32);
            self.window.put_byte(byte);
            // `if (++CurChannel == UnpAudioBlock) CurChannel=0;`
            // (unpack20.cpp:63): a compare-and-reset, not a division. The
            // channel count is not a compile-time constant, so `%` here costs a
            // real integer divide on every decoded audio byte.
            if self.channels != 0 {
                self.cur_channel += 1;
                if self.cur_channel >= self.channels {
                    self.cur_channel = 0;
                }
            }
            return Ok(output_size + 1);
        }

        let number = self
            .ld_table
            .as_ref()
            .ok_or_else(|| RarError::CorruptArchive {
                detail: "RAR20: missing literal/length Huffman table".into(),
            })?
            .decode(reader)? as usize;

        if number < 256 {
            self.window.put_byte(number as u8);
            return Ok(output_size + 1);
        }

        if number > 269 {
            let idx = number - 270;
            let mut length = LDECODE20[idx] + 3;
            if LBITS20[idx] > 0 {
                length += reader.read_bits(LBITS20[idx])? as usize;
            }

            let dist_number = self
                .dd_table
                .as_ref()
                .ok_or_else(|| RarError::CorruptArchive {
                    detail: "RAR20: missing distance Huffman table".into(),
                })?
                .decode(reader)? as usize;
            let mut distance = DDECODE20[dist_number] + 1;
            if DBITS20[dist_number] > 0 {
                distance += reader.read_bits(DBITS20[dist_number])? as usize;
            }

            if distance >= 0x2000 {
                length += 1;
                if distance >= 0x40000 {
                    length += 1;
                }
            }

            return self.copy_string20(distance, length, output_size, unpacked_size);
        }

        if number == 269 {
            self.read_tables(reader)?;
            return Ok(output_size);
        }

        if number == 256 {
            return self.copy_string20(
                self.last_dist,
                self.last_length,
                output_size,
                unpacked_size,
            );
        }

        if number < 261 {
            let cache_idx = (self.old_dist_ptr + 4 - (number - 256)) & 3;
            let distance = self.old_dist[cache_idx];
            let length_number = self
                .rd_table
                .as_ref()
                .ok_or_else(|| RarError::CorruptArchive {
                    detail: "RAR20: missing repeat Huffman table".into(),
                })?
                .decode(reader)? as usize;
            let mut length = LDECODE20[length_number] + 2;
            if LBITS20[length_number] > 0 {
                length += reader.read_bits(LBITS20[length_number])? as usize;
            }
            if distance >= 0x101 {
                length += 1;
                if distance >= 0x2000 {
                    length += 1;
                    if distance >= 0x40000 {
                        length += 1;
                    }
                }
            }
            return self.copy_string20(distance, length, output_size, unpacked_size);
        }

        if number < 270 {
            let idx = number - 261;
            let mut distance = SDDECODE20[idx] + 1;
            if SDBITS20[idx] > 0 {
                distance += reader.read_bits(SDBITS20[idx])? as usize;
            }
            return self.copy_string20(distance, 2, output_size, unpacked_size);
        }

        Err(RarError::CorruptArchive {
            detail: format!("RAR20: invalid symbol {number}"),
        })
    }

    fn copy_string20(
        &mut self,
        distance: usize,
        length: usize,
        output_size: u64,
        unpacked_size: u64,
    ) -> RarResult<u64> {
        self.last_dist = distance;
        self.old_dist[self.old_dist_ptr] = distance;
        self.old_dist_ptr = (self.old_dist_ptr + 1) & 3;
        self.last_length = length;
        copy_match(
            &mut self.window,
            distance,
            length,
            output_size,
            unpacked_size,
            false,
        )
    }

    fn read_tables<R: BitRead>(&mut self, reader: &mut R) -> RarResult<()> {
        let bit_field = reader.peek_16_raw()?;
        self.audio_block = (bit_field & 0x8000) != 0;
        if (bit_field & 0x4000) == 0 {
            self.old_table.fill(0);
        }
        reader.consume_bits(2)?;

        let table_size = if self.audio_block {
            self.channels = (((bit_field >> 12) & 3) + 1) as usize;
            if self.cur_channel >= self.channels {
                self.cur_channel = 0;
            }
            reader.consume_bits(2)?;
            MC20 * self.channels
        } else {
            NC20 + DC20 + RC20
        };

        let mut bit_length = [0u8; BC20];
        for length in &mut bit_length {
            if reader.bits_remaining() < 4 {
                return self.keep_tables_on_truncation();
            }
            *length = reader.read_bits(4)? as u8;
        }
        let bd_table = rebuild_table(&mut self.bd_table, &bit_length).map_err(|err| {
            RarError::CorruptArchive {
                detail: format!("RAR20: invalid bit-length table: {err}"),
            }
        })?;

        let mut table = [0u8; TABLE20_SIZE];
        let mut i = 0usize;
        while i < table_size {
            if reader.bits_remaining() < 1 {
                return self.keep_tables_on_truncation();
            }
            let number = bd_table.decode(reader)? as usize;
            if number < 16 {
                table[i] = ((number as u8).wrapping_add(self.old_table[i])) & 0x0f;
                i += 1;
            } else if number == 16 {
                let mut count = (reader.peek_16_raw()? >> 14) as usize + 3;
                reader.consume_bits(2)?;
                if i == 0 {
                    return Err(RarError::CorruptArchive {
                        detail: "RAR20: repeat-previous code at table start".into(),
                    });
                }
                while count > 0 && i < table_size {
                    table[i] = table[i - 1];
                    i += 1;
                    count -= 1;
                }
            } else {
                let mut count = if number == 17 {
                    let count = (reader.peek_16_raw()? >> 13) as usize + 3;
                    reader.consume_bits(3)?;
                    count
                } else {
                    let count = (reader.peek_16_raw()? >> 9) as usize + 11;
                    reader.consume_bits(7)?;
                    count
                };
                while count > 0 && i < table_size {
                    table[i] = 0;
                    i += 1;
                    count -= 1;
                }
            }
        }

        if self.audio_block {
            for channel in 0..self.channels {
                let start = channel * MC20;
                let end = start + MC20;
                rebuild_table(&mut self.md_tables[channel], &table[start..end]).map_err(|err| {
                    RarError::CorruptArchive {
                        detail: format!("RAR20: invalid audio table: {err}"),
                    }
                })?;
            }
        } else {
            let (ld_lengths, rest) = table.split_at(NC20);
            let (dd_lengths, rest) = rest.split_at(DC20);
            for (slot, lengths, name) in [
                (&mut self.ld_table, ld_lengths, "LD"),
                (&mut self.dd_table, dd_lengths, "DD"),
                (&mut self.rd_table, &rest[..RC20], "RD"),
            ] {
                rebuild_table(slot, lengths).map_err(|err| RarError::CorruptArchive {
                    detail: format!("RAR20: invalid {name} table: {err}"),
                })?;
            }
        }

        self.old_table[..table_size].copy_from_slice(&table[..table_size]);
        self.tables_read = true;
        Ok(())
    }

    /// Handle a table read that ran out of input part-way through.
    ///
    /// `ReadTables20` sets `TablesRead2` *before* checking whether the read
    /// overran the buffer, and on overrun returns success without calling
    /// `MakeDecodeTables` or refreshing `UnpOldTable20` (unpack20.cpp:248-250):
    /// the previously built tables stay live and decoding continues against
    /// them until the loop's own exhaustion check stops it.
    fn keep_tables_on_truncation(&mut self) -> RarResult<()> {
        self.tables_read = true;
        Ok(())
    }

    fn read_last_tables<R: BitRead>(&mut self, reader: &mut R) -> RarResult<()> {
        if !reader.has_exact_bits(40)? {
            return Ok(());
        }

        if self.audio_block {
            let Some(table) = self.md_tables[self.cur_channel].as_ref() else {
                return Ok(());
            };
            if table.decode(reader)? as usize == 256 {
                self.read_tables(reader)?;
            }
        } else {
            let Some(table) = self.ld_table.as_ref() else {
                return Ok(());
            };
            if table.decode(reader)? as usize == 269 {
                self.read_tables(reader)?;
            }
        }

        Ok(())
    }

    fn decode_audio(&mut self, delta: i32) -> u8 {
        let v = &mut self.audio_vars[self.cur_channel];
        v.byte_count = v.byte_count.wrapping_add(1);
        v.d4 = v.d3;
        v.d3 = v.d2;
        v.d2 = v.last_delta - v.d1;
        v.d1 = v.last_delta;

        let predicted = 8u32
            .wrapping_mul(v.last_char)
            .wrapping_add((v.k1 * v.d1) as u32)
            .wrapping_add((v.k2 * v.d2) as u32)
            .wrapping_add((v.k3 * v.d3) as u32)
            .wrapping_add((v.k4 * v.d4) as u32)
            .wrapping_add((v.k5 * self.channel_delta) as u32)
            >> 3
            & 0xff;
        let ch = predicted.wrapping_sub(delta as u32);
        let d = ((delta as i8 as u32) << 3) as i32;

        let samples = [
            d,
            d - v.d1,
            d + v.d1,
            d - v.d2,
            d + v.d2,
            d - v.d3,
            d + v.d3,
            d - v.d4,
            d + v.d4,
            d - self.channel_delta,
            d + self.channel_delta,
        ];
        for (dst, sample) in v.dif.iter_mut().zip(samples) {
            *dst = dst.wrapping_add(sample.unsigned_abs());
        }

        self.channel_delta = (ch.wrapping_sub(v.last_char) as u8) as i8 as i32;
        v.last_delta = self.channel_delta;
        v.last_char = ch;

        if (v.byte_count & 0x1f) == 0 {
            let mut min_dif = v.dif[0];
            let mut num_min_dif = 0usize;
            v.dif[0] = 0;
            for i in 1..v.dif.len() {
                if v.dif[i] < min_dif {
                    min_dif = v.dif[i];
                    num_min_dif = i;
                }
                v.dif[i] = 0;
            }
            match num_min_dif {
                1 if v.k1 >= -16 => v.k1 -= 1,
                2 if v.k1 < 16 => v.k1 += 1,
                3 if v.k2 >= -16 => v.k2 -= 1,
                4 if v.k2 < 16 => v.k2 += 1,
                5 if v.k3 >= -16 => v.k3 -= 1,
                6 if v.k3 < 16 => v.k3 += 1,
                7 if v.k4 >= -16 => v.k4 -= 1,
                8 if v.k4 < 16 => v.k4 += 1,
                9 if v.k5 >= -16 => v.k5 -= 1,
                10 if v.k5 < 16 => v.k5 += 1,
                _ => {}
            }
        }

        ch as u8
    }
}

pub(crate) struct Rar15Decoder {
    window: Window,
    old_dist: [usize; 4],
    old_dist_ptr: usize,
    last_dist: usize,
    last_length: usize,
    ch_set: [u16; 256],
    ch_set_b: [u16; 256],
    ch_set_a: [u16; 256],
    ch_set_c: [u16; 256],
    n_to_pl: [u8; 256],
    n_to_pl_b: [u8; 256],
    n_to_pl_c: [u8; 256],
    avr_plc_b: u32,
    avr_ln1: u32,
    avr_ln2: u32,
    avr_ln3: u32,
    avr_plc: u32,
    max_dist3: usize,
    nhfb: u32,
    nlzb: u32,
    num_huf: u32,
    buf60: usize,
    flags_cnt: i32,
    flag_buf: u16,
    st_mode: bool,
    l_count: u32,
    /// Recycled `StreamingBitReader` input buffer (see `take_input_buffer`).
    input_buffer: Option<Box<[u8]>>,
}

impl Rar15Decoder {
    #[cfg(test)]
    fn try_new(dict_size: usize) -> RarResult<Self> {
        Self::try_new_in(dict_size, &WindowSource::default())
    }

    fn try_new_in(dict_size: usize, source: &WindowSource) -> RarResult<Self> {
        let mut decoder = Self {
            window: Window::try_new_in(dict_size, source)?,
            old_dist: [usize::MAX; 4],
            old_dist_ptr: 0,
            last_dist: usize::MAX,
            last_length: 0,
            ch_set: [0; 256],
            ch_set_b: [0; 256],
            ch_set_a: [0; 256],
            ch_set_c: [0; 256],
            n_to_pl: [0; 256],
            n_to_pl_b: [0; 256],
            n_to_pl_c: [0; 256],
            avr_plc_b: 0,
            avr_ln1: 0,
            avr_ln2: 0,
            avr_ln3: 0,
            avr_plc: 0x3500,
            max_dist3: 0x2001,
            nhfb: 0x80,
            nlzb: 0x80,
            num_huf: 0,
            buf60: 0,
            flags_cnt: 0,
            flag_buf: 0,
            st_mode: false,
            l_count: 0,
            input_buffer: None,
        };
        decoder.init_non_solid_state();
        decoder.init_huff();
        Ok(decoder)
    }

    /// See [`Rar4Decoder::shared_lz_state`].
    pub(crate) fn shared_lz_state(&mut self) -> Rar4SharedLzState<'_> {
        Rar4SharedLzState {
            window: &mut self.window,
            old_dist: &mut self.old_dist,
            old_dist_ptr: &mut self.old_dist_ptr,
            last_dist: &mut self.last_dist,
            last_length: &mut self.last_length,
        }
    }

    /// Per-member preparation for the RAR 1.5 decoder.
    ///
    /// `solid == false` performs `UnpInitData(false)` + `UnpInitData15(false)`
    /// plus the `InitHuff()`/`UnpPtr=0` pair that `Unpack15` itself runs for a
    /// non-solid file (unpack15.cpp:43-49, unpack15.cpp:428-442). `solid ==
    /// true` keeps the adaptive predictors and the shuffled Huffman sets.
    pub(crate) fn prepare_member(&mut self, solid: bool, dict_size: usize) -> RarResult<()> {
        if solid {
            return super::rar4::ensure_solid_window_dict(self.window.dict_size(), dict_size);
        }

        self.window.reset_for_reuse(dict_size)?;
        self.init_non_solid_state();
        self.init_huff();
        Ok(())
    }

    fn init_non_solid_state(&mut self) {
        self.old_dist = [usize::MAX; 4];
        self.old_dist_ptr = 0;
        self.last_dist = usize::MAX;
        self.last_length = 0;
        self.avr_plc_b = 0;
        self.avr_ln1 = 0;
        self.avr_ln2 = 0;
        self.avr_ln3 = 0;
        self.num_huf = 0;
        self.buf60 = 0;
        self.avr_plc = 0x3500;
        self.max_dist3 = 0x2001;
        self.nhfb = 0x80;
        self.nlzb = 0x80;
    }

    fn begin_file_decode(&mut self) {
        // UnpInitData15 clears these for every file, solid or not
        // (unpack15.cpp:438-441).
        self.flags_cnt = 0;
        self.flag_buf = 0;
        self.st_mode = false;
        self.l_count = 0;
        self.window.mark_flushed(self.window.total_written());
    }

    fn decompress_to_writer<W: Write>(
        &mut self,
        input: &[u8],
        unpacked_size: u64,
        writer: &mut W,
    ) -> RarResult<u64> {
        let mut reader = BitReader::new(input);
        self.decompress_with_reader(&mut reader, unpacked_size, writer)
    }

    fn decompress_reader_to_writer<R: Read, W: Write>(
        &mut self,
        input: R,
        unpacked_size: u64,
        writer: &mut W,
    ) -> RarResult<u64> {
        // Recycled 512 KiB input buffer, handed back on every exit path.
        let buf = take_input_buffer(&mut self.input_buffer);
        let mut reader = StreamingBitReader::with_buffer(input, buf);
        let result = self.decompress_with_reader(&mut reader, unpacked_size, writer);
        self.input_buffer = Some(reader.into_buffer());
        result
    }

    fn decompress_with_reader<R: BitRead, W: Write>(
        &mut self,
        reader: &mut R,
        unpacked_size: u64,
        writer: &mut W,
    ) -> RarResult<u64> {
        if unpacked_size == 0 {
            return Ok(0);
        }

        self.begin_file_decode();
        let mut output_size = 0u64;
        if output_size < unpacked_size {
            self.get_flags_buf(reader)?;
            self.flags_cnt = 8;
        }

        let flush_threshold = old_flush_threshold(&self.window);
        while output_size < unpacked_size {
            if !reader.has_bits() {
                break;
            }

            output_size = self.decode_next(reader, output_size, unpacked_size)?;
            if self.window.unflushed_bytes() as usize >= flush_threshold {
                self.window
                    .flush_to_writer(writer)
                    .map_err(RarError::from)?;
            }
        }

        self.window
            .flush_to_writer(writer)
            .map_err(RarError::from)?;
        Ok(output_size)
    }

    fn decompress_to_writer_chunked<F, W>(
        &mut self,
        input: &[u8],
        unpacked_size: u64,
        first_volume_index: usize,
        boundaries: &[super::VolumeTransition],
        writer_factory: F,
    ) -> RarResult<Vec<(usize, u64)>>
    where
        W: Write,
        F: FnMut(usize) -> RarResult<W>,
    {
        let mut reader = BitReader::new(input);
        self.decompress_chunked_with_reader(
            &mut reader,
            unpacked_size,
            first_volume_index,
            |idx| Ok(boundaries.get(idx).cloned()),
            writer_factory,
        )
    }

    fn decompress_reader_to_writer_chunked<Rd: Read, F, W>(
        &mut self,
        input: Rd,
        unpacked_size: u64,
        first_volume_index: usize,
        shared_transitions: Arc<Mutex<Vec<super::VolumeTransition>>>,
        writer_factory: F,
    ) -> RarResult<Vec<(usize, u64)>>
    where
        W: Write,
        F: FnMut(usize) -> RarResult<W>,
    {
        // Recycled 512 KiB input buffer, handed back on every exit path.
        let buf = take_input_buffer(&mut self.input_buffer);
        let mut reader = StreamingBitReader::with_buffer(input, buf);
        let result = self.decompress_chunked_with_reader(
            &mut reader,
            unpacked_size,
            first_volume_index,
            |idx| {
                shared_transitions
                    .lock()
                    .map_err(|_| RarError::CorruptArchive {
                        detail: "RAR old-format volume transition state is poisoned".into(),
                    })
                    .map(|guard| guard.get(idx).cloned())
            },
            writer_factory,
        );
        self.input_buffer = Some(reader.into_buffer());
        result
    }

    fn decompress_chunked_with_reader<R: BitRead, F, G, W>(
        &mut self,
        reader: &mut R,
        unpacked_size: u64,
        first_volume_index: usize,
        mut boundary_at: G,
        mut writer_factory: F,
    ) -> RarResult<Vec<(usize, u64)>>
    where
        W: Write,
        F: FnMut(usize) -> RarResult<W>,
        G: FnMut(usize) -> RarResult<Option<super::VolumeTransition>>,
    {
        if unpacked_size == 0 {
            return Ok(Vec::new());
        }

        self.begin_file_decode();
        self.get_flags_buf(reader)?;
        self.flags_cnt = 8;

        let mut chunks = Vec::new();
        let mut current_vol = first_volume_index;
        let mut current_writer = writer_factory(current_vol)?;
        let mut chunk_bytes = 0u64;
        let mut boundary_idx = 0usize;
        let mut pending_boundary_volume = None;
        let mut output_size = 0u64;
        let flush_threshold = old_flush_threshold(&self.window);

        while output_size < unpacked_size {
            if !reader.has_bits() {
                break;
            }

            let prev = output_size;
            output_size = self.decode_next(reader, output_size, unpacked_size)?;
            chunk_bytes += output_size - prev;

            if pending_boundary_volume.is_none()
                && let Some(boundary) = boundary_at(boundary_idx)?
                && reader.byte_position() as u64 >= boundary.compressed_offset
            {
                pending_boundary_volume = Some(boundary.volume_index);
                boundary_idx += 1;
            }

            if pending_boundary_volume.is_some()
                || self.window.unflushed_bytes() as usize >= flush_threshold
            {
                self.window
                    .flush_to_writer(&mut current_writer)
                    .map_err(RarError::from)?;
            }

            if let Some(next_vol) = pending_boundary_volume.take() {
                chunks.push((current_vol, chunk_bytes));
                current_vol = next_vol;
                current_writer = writer_factory(current_vol)?;
                chunk_bytes = 0;
            }
        }

        self.window
            .flush_to_writer(&mut current_writer)
            .map_err(RarError::from)?;
        if chunk_bytes > 0 || chunks.is_empty() {
            chunks.push((current_vol, chunk_bytes));
        }
        Ok(chunks)
    }

    fn decode_next<R: BitRead>(
        &mut self,
        reader: &mut R,
        output_size: u64,
        unpacked_size: u64,
    ) -> RarResult<u64> {
        if self.st_mode {
            return self.huff_decode(reader, output_size, unpacked_size);
        }

        self.flags_cnt -= 1;
        if self.flags_cnt < 0 {
            self.get_flags_buf(reader)?;
            self.flags_cnt = 7;
        }

        if (self.flag_buf & 0x80) != 0 {
            self.flag_buf <<= 1;
            if self.nlzb > self.nhfb {
                self.long_lz(reader, output_size, unpacked_size)
            } else {
                self.huff_decode(reader, output_size, unpacked_size)
            }
        } else {
            self.flag_buf <<= 1;
            self.flags_cnt -= 1;
            if self.flags_cnt < 0 {
                self.get_flags_buf(reader)?;
                self.flags_cnt = 7;
            }
            if (self.flag_buf & 0x80) != 0 {
                self.flag_buf <<= 1;
                if self.nlzb > self.nhfb {
                    self.huff_decode(reader, output_size, unpacked_size)
                } else {
                    self.long_lz(reader, output_size, unpacked_size)
                }
            } else {
                self.flag_buf <<= 1;
                self.short_lz(reader, output_size, unpacked_size)
            }
        }
    }

    fn short_lz<R: BitRead>(
        &mut self,
        reader: &mut R,
        output_size: u64,
        unpacked_size: u64,
    ) -> RarResult<u64> {
        const SHORT_LEN1: [usize; 16] = [1, 3, 4, 4, 5, 6, 7, 8, 8, 4, 4, 5, 6, 6, 4, 0];
        const SHORT_XOR1: [u32; 15] = [
            0, 0xa0, 0xd0, 0xe0, 0xf0, 0xf8, 0xfc, 0xfe, 0xff, 0xc0, 0x80, 0x90, 0x98, 0x9c, 0xb0,
        ];
        const SHORT_LEN2: [usize; 16] = [2, 3, 3, 3, 4, 4, 5, 6, 6, 4, 4, 5, 6, 6, 4, 0];
        const SHORT_XOR2: [u32; 15] = [
            0, 0x40, 0x60, 0xa0, 0xd0, 0xe0, 0xf0, 0xf8, 0xfc, 0xc0, 0x80, 0x90, 0x98, 0x9c, 0xb0,
        ];

        self.num_huf = 0;
        let mut bit_field = reader.peek_16_raw()?;
        if self.l_count == 2 {
            reader.consume_bits(1)?;
            if bit_field >= 0x8000 {
                return self.copy_string15(
                    self.last_dist,
                    self.last_length,
                    output_size,
                    unpacked_size,
                );
            }
            bit_field <<= 1;
            self.l_count = 0;
        }

        bit_field >>= 8;
        let mut length = 0usize;
        if self.avr_ln1 < 37 {
            loop {
                let len = if length == 1 {
                    self.buf60 + 3
                } else {
                    SHORT_LEN1[length]
                };
                if ((bit_field ^ SHORT_XOR1[length]) & (!(0xffu32 >> len))) == 0 {
                    reader.consume_bits(len as u8)?;
                    break;
                }
                length += 1;
            }
        } else {
            loop {
                let len = if length == 3 {
                    self.buf60 + 3
                } else {
                    SHORT_LEN2[length]
                };
                if ((bit_field ^ SHORT_XOR2[length]) & (!(0xffu32 >> len))) == 0 {
                    reader.consume_bits(len as u8)?;
                    break;
                }
                length += 1;
            }
        }

        if length >= 9 {
            if length == 9 {
                self.l_count += 1;
                return self.copy_string15(
                    self.last_dist,
                    self.last_length,
                    output_size,
                    unpacked_size,
                );
            }
            if length == 14 {
                self.l_count = 0;
                let length = decode_num(reader, STARTL2, &DECL2, &POSL2)? + 5;
                let distance = ((reader.peek_16_raw()? >> 1) | 0x8000) as usize;
                reader.consume_bits(15)?;
                self.last_length = length;
                self.last_dist = distance;
                return self.copy_string15(distance, length, output_size, unpacked_size);
            }

            self.l_count = 0;
            let save_length = length;
            let distance = self.old_dist[(self.old_dist_ptr + 4 - (length - 9)) & 3];
            let mut length = decode_num(reader, STARTL1, &DECL1, &POSL1)? + 2;
            if length == 0x101 && save_length == 10 {
                self.buf60 ^= 1;
                return Ok(output_size);
            }
            if distance > 256 {
                length += 1;
            }
            if distance >= self.max_dist3 {
                length += 1;
            }
            self.insert_old_dist(distance);
            self.last_length = length;
            self.last_dist = distance;
            return self.copy_string15(distance, length, output_size, unpacked_size);
        }

        self.l_count = 0;
        self.avr_ln1 += length as u32;
        self.avr_ln1 -= self.avr_ln1 >> 4;

        let distance_place = decode_num(reader, STARTHF2, &DECHF2, &POSHF2)? & 0xff;
        let mut distance = self.ch_set_a[distance_place] as usize;
        if distance_place > 0 {
            let new_place = distance_place - 1;
            let last_distance = self.ch_set_a[new_place];
            self.ch_set_a[new_place + 1] = last_distance;
            self.ch_set_a[new_place] = distance as u16;
        }
        length += 2;
        distance += 1;
        self.insert_old_dist(distance);
        self.last_length = length;
        self.last_dist = distance;
        self.copy_string15(distance, length, output_size, unpacked_size)
    }

    fn long_lz<R: BitRead>(
        &mut self,
        reader: &mut R,
        output_size: u64,
        unpacked_size: u64,
    ) -> RarResult<u64> {
        self.num_huf = 0;
        self.nlzb += 16;
        if self.nlzb > 0xff {
            self.nlzb = 0x90;
            self.nhfb >>= 1;
        }
        let old_avr2 = self.avr_ln2;

        let bit_field = reader.peek_16_raw()?;
        let mut length = if self.avr_ln2 >= 122 {
            decode_num_from(reader, bit_field, STARTL2, &DECL2, &POSL2)?
        } else if self.avr_ln2 >= 64 {
            decode_num_from(reader, bit_field, STARTL1, &DECL1, &POSL1)?
        } else if bit_field < 0x100 {
            reader.consume_bits(16)?;
            bit_field as usize
        } else {
            let mut len = 0usize;
            while ((bit_field << len) & 0x8000) == 0 {
                len += 1;
            }
            reader.consume_bits((len + 1) as u8)?;
            len
        };

        self.avr_ln2 += length as u32;
        self.avr_ln2 -= self.avr_ln2 >> 5;

        let bit_field = reader.peek_16_raw()?;
        let distance_place = if self.avr_plc_b > 0x28ff {
            decode_num_from(reader, bit_field, STARTHF2, &DECHF2, &POSHF2)?
        } else if self.avr_plc_b > 0x6ff {
            decode_num_from(reader, bit_field, STARTHF1, &DECHF1, &POSHF1)?
        } else {
            decode_num_from(reader, bit_field, STARTHF0, &DECHF0, &POSHF0)?
        };

        self.avr_plc_b += distance_place as u32;
        self.avr_plc_b -= self.avr_plc_b >> 8;
        let mut distance_place = distance_place & 0xff;
        let mut distance;
        let mut new_distance_place;
        loop {
            distance = self.ch_set_b[distance_place] as usize;
            new_distance_place = self.bump_place_b(distance & 0xff);
            distance = distance.wrapping_add(1);
            if (distance & 0xff) == 0 {
                Self::corr_huff(&mut self.ch_set_b, &mut self.n_to_pl_b);
            } else {
                break;
            }
            distance_place &= 0xff;
        }

        self.ch_set_b[distance_place] = self.ch_set_b[new_distance_place];
        self.ch_set_b[new_distance_place] = distance as u16;

        let distance = ((distance & 0xff00) | ((reader.peek_16_raw()? >> 8) as usize)) >> 1;
        reader.consume_bits(7)?;

        let old_avr3 = self.avr_ln3;
        if length != 1 && length != 4 {
            if length == 0 && distance <= self.max_dist3 {
                self.avr_ln3 += 1;
                self.avr_ln3 -= self.avr_ln3 >> 8;
            } else if self.avr_ln3 > 0 {
                self.avr_ln3 -= 1;
            }
        }
        length += 3;
        if distance >= self.max_dist3 {
            length += 1;
        }
        if distance <= 256 {
            length += 8;
        }
        if old_avr3 > 0xb0 || (self.avr_plc >= 0x2a00 && old_avr2 < 0x40) {
            self.max_dist3 = 0x7f00;
        } else {
            self.max_dist3 = 0x2001;
        }

        self.insert_old_dist(distance);
        self.last_length = length;
        self.last_dist = distance;
        self.copy_string15(distance, length, output_size, unpacked_size)
    }

    fn huff_decode<R: BitRead>(
        &mut self,
        reader: &mut R,
        output_size: u64,
        unpacked_size: u64,
    ) -> RarResult<u64> {
        let mut bit_field = reader.peek_16_raw()?;
        let mut byte_place = if self.avr_plc > 0x75ff {
            decode_num_from(reader, bit_field, STARTHF4, &DECHF4, &POSHF4)?
        } else if self.avr_plc > 0x5dff {
            decode_num_from(reader, bit_field, STARTHF3, &DECHF3, &POSHF3)?
        } else if self.avr_plc > 0x35ff {
            decode_num_from(reader, bit_field, STARTHF2, &DECHF2, &POSHF2)?
        } else if self.avr_plc > 0x0dff {
            decode_num_from(reader, bit_field, STARTHF1, &DECHF1, &POSHF1)?
        } else {
            decode_num_from(reader, bit_field, STARTHF0, &DECHF0, &POSHF0)?
        };
        byte_place &= 0xff;

        if self.st_mode {
            if byte_place == 0 && bit_field > 0xfff {
                byte_place = 0x100;
            }
            if byte_place == 0 {
                bit_field = reader.peek_16_raw()?;
                reader.consume_bits(1)?;
                if (bit_field & 0x8000) != 0 {
                    self.num_huf = 0;
                    self.st_mode = false;
                    return Ok(output_size);
                }
                let length = if (bit_field & 0x4000) != 0 { 4 } else { 3 };
                reader.consume_bits(1)?;
                let distance = decode_num(reader, STARTHF2, &DECHF2, &POSHF2)?;
                let distance = (distance << 5) | ((reader.peek_16_raw()? >> 11) as usize);
                reader.consume_bits(5)?;
                return self.copy_string15(distance, length, output_size, unpacked_size);
            }
            byte_place -= 1;
        } else {
            if self.num_huf >= 16 && self.flags_cnt == 0 {
                self.st_mode = true;
            }
            self.num_huf += 1;
        }

        self.avr_plc += byte_place as u32;
        self.avr_plc -= self.avr_plc >> 8;
        self.nhfb += 16;
        if self.nhfb > 0xff {
            self.nhfb = 0x90;
            self.nlzb >>= 1;
        }

        let byte = (self.ch_set[byte_place] >> 8) as u8;
        self.window.put_byte(byte);

        loop {
            let mut cur_byte = self.ch_set[byte_place] as usize;
            let new_byte_place = self.bump_place(cur_byte & 0xff);
            cur_byte = cur_byte.wrapping_add(1);
            if (cur_byte & 0xff) > 0xa1 {
                Self::corr_huff(&mut self.ch_set, &mut self.n_to_pl);
            } else {
                self.ch_set[byte_place] = self.ch_set[new_byte_place];
                self.ch_set[new_byte_place] = cur_byte as u16;
                break;
            }
        }

        Ok((output_size + 1).min(unpacked_size))
    }

    fn get_flags_buf<R: BitRead>(&mut self, reader: &mut R) -> RarResult<()> {
        let flags_place = decode_num(reader, STARTHF2, &DECHF2, &POSHF2)?;
        // `ChSetC` is 256 wide (unpack.hpp), and `DecodeNum` on the HF2 table
        // can return 256. The oracle bails out before touching any state
        // (unpack15.cpp:412), leaving FlagBuf, ChSetC and NToPlC untouched.
        if flags_place >= 256 {
            return Ok(());
        }

        loop {
            let mut flags = self.ch_set_c[flags_place] as usize;
            self.flag_buf = (flags >> 8) as u16;
            let new_flags_place = self.bump_place_c(flags & 0xff);
            flags = flags.wrapping_add(1);
            if (flags & 0xff) == 0 {
                Self::corr_huff(&mut self.ch_set_c, &mut self.n_to_pl_c);
            } else {
                self.ch_set_c[flags_place] = self.ch_set_c[new_flags_place];
                self.ch_set_c[new_flags_place] = flags as u16;
                break;
            }
        }
        Ok(())
    }

    fn init_huff(&mut self) {
        for i in 0..256usize {
            self.ch_set[i] = (i << 8) as u16;
            self.ch_set_b[i] = (i << 8) as u16;
            self.ch_set_a[i] = i as u16;
            self.ch_set_c[i] = ((((!i).wrapping_add(1)) & 0xff) << 8) as u16;
        }
        self.n_to_pl.fill(0);
        self.n_to_pl_b.fill(0);
        self.n_to_pl_c.fill(0);
        Self::corr_huff(&mut self.ch_set_b, &mut self.n_to_pl_b);
    }

    fn corr_huff(char_set: &mut [u16; 256], num_to_place: &mut [u8; 256]) {
        let mut pos = 0usize;
        for i in (0..=7usize).rev() {
            for _ in 0..32 {
                char_set[pos] = (char_set[pos] & !0xff) | i as u16;
                pos += 1;
            }
        }
        num_to_place.fill(0);
        for i in (0..=6usize).rev() {
            num_to_place[i] = ((7 - i) * 32) as u8;
        }
    }

    fn copy_string15(
        &mut self,
        distance: usize,
        length: usize,
        output_size: u64,
        unpacked_size: u64,
    ) -> RarResult<u64> {
        copy_match(
            &mut self.window,
            distance,
            length,
            output_size,
            unpacked_size,
            true,
        )
    }

    fn insert_old_dist(&mut self, distance: usize) {
        self.old_dist[self.old_dist_ptr] = distance;
        self.old_dist_ptr = (self.old_dist_ptr + 1) & 3;
    }

    fn bump_place(&mut self, symbol: usize) -> usize {
        let place = self.n_to_pl[symbol] as usize;
        self.n_to_pl[symbol] = self.n_to_pl[symbol].wrapping_add(1);
        place
    }

    fn bump_place_b(&mut self, symbol: usize) -> usize {
        let place = self.n_to_pl_b[symbol] as usize;
        self.n_to_pl_b[symbol] = self.n_to_pl_b[symbol].wrapping_add(1);
        place
    }

    fn bump_place_c(&mut self, symbol: usize) -> usize {
        let place = self.n_to_pl_c[symbol] as usize;
        self.n_to_pl_c[symbol] = self.n_to_pl_c[symbol].wrapping_add(1);
        place
    }
}

fn decode_num<R: BitRead>(
    reader: &mut R,
    start_pos: usize,
    dec_tab: &[u32],
    pos_tab: &[usize],
) -> RarResult<usize> {
    let num = reader.peek_16_raw()?;
    decode_num_from(reader, num, start_pos, dec_tab, pos_tab)
}

fn decode_num_from<R: BitRead>(
    reader: &mut R,
    num: u32,
    mut start_pos: usize,
    dec_tab: &[u32],
    pos_tab: &[usize],
) -> RarResult<usize> {
    let num = num & 0xfff0;
    let mut i = 0usize;
    while i < dec_tab.len() && dec_tab[i] <= num {
        start_pos += 1;
        i += 1;
    }
    if start_pos >= pos_tab.len() || start_pos > 16 {
        return Err(RarError::CorruptArchive {
            detail: "RAR15: decode table position out of range".into(),
        });
    }
    reader.consume_bits(start_pos as u8)?;
    let prev = if i != 0 { dec_tab[i - 1] } else { 0 };
    Ok(((num - prev) >> (16 - start_pos)) as usize + pos_tab[start_pos])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::RAR_PPMD_MAX_ARENA_SIZE;
    use std::io::Cursor;

    /// A match with exactly 4 GiB of the member still to come is visible in
    /// full. On a 32-bit target the remaining count narrowed before the
    /// minimum became zero and hid the whole match.
    #[test]
    fn match_with_4_gib_remaining_stays_visible() {
        let mut window = Window::new(64);
        window.put_bytes(b"abcd");
        let unpacked_size = 4 + (1u64 << 32);
        let output_size = copy_match(&mut window, 4, 4, 4, unpacked_size, false).unwrap();
        assert_eq!(output_size, 8);
        let mut visible = Vec::new();
        window.flush_to_writer(&mut visible).unwrap();
        assert_eq!(visible, b"abcdabcd");
    }

    #[test]
    fn old_rar_version_gate_matches_rar_behavior_dispatch() {
        assert!(ensure_supported_rar4_version(13, 3).is_ok());
        assert!(ensure_supported_rar4_version(14, 3).is_ok());
        assert!(ensure_supported_rar4_version(15, 3).is_ok());
        assert!(ensure_supported_rar4_version(20, 3).is_ok());
        assert!(ensure_supported_rar4_version(26, 3).is_ok());
        assert!(ensure_supported_rar4_version(29, 3).is_ok());
        assert!(matches!(
            ensure_supported_rar4_version(12, 3),
            Err(RarError::UnsupportedCompression { version: 12, .. })
        ));
        assert!(matches!(
            ensure_supported_rar4_version(30, 3),
            Err(RarError::UnsupportedCompression { version: 30, .. })
        ));
    }

    #[test]
    fn effective_rar4_window_size_applies_rar_behavior_minimum() {
        assert_eq!(effective_rar4_window_size(0), 0x40000);
        assert_eq!(effective_rar4_window_size(128 * 1024), 0x40000);
        assert_eq!(effective_rar4_window_size(512 * 1024), 512 * 1024);
    }

    #[test]
    fn rar20_audio_keeps_rar_behavior_raw_unsigned_last_char_after_underflow() {
        let mut decoder = Rar20Decoder::try_new(0x40000).unwrap();
        assert_eq!(decoder.decode_audio(1), 0xff);
        assert_eq!(decoder.audio_vars[0].last_char, u32::MAX);
        assert_eq!(decoder.audio_vars[0].last_delta, -1);

        assert_eq!(decoder.decode_audio(0), 0xff);
        assert_eq!(decoder.audio_vars[0].last_char, 0xff);
        assert_eq!(decoder.audio_vars[0].last_delta, 0);
    }

    #[test]
    fn rar4_decoder_uses_rar_behavior_minimum_window_for_legacy_methods() {
        match Rar4Decoder::new(20, 128 * 1024, 3).unwrap() {
            Rar4Decoder::V20(decoder) => assert_eq!(decoder.window.dict_size(), 0x40000),
            _ => panic!("expected RAR20 decoder"),
        }

        match Rar4Decoder::new(14, 128 * 1024, 3).unwrap() {
            Rar4Decoder::V15(decoder) => assert_eq!(decoder.window.dict_size(), 0x40000),
            _ => panic!("expected RAR15-family decoder"),
        }

        match Rar4Decoder::new(29, 128 * 1024, 3).unwrap() {
            Rar4Decoder::V29(decoder) => assert_eq!(decoder.window_size(), 0x40000),
            _ => panic!("expected RAR29 decoder"),
        }
    }

    #[test]
    fn rar4_decoder_rejects_future_old_format_unpack_versions_like_rar_behavior() {
        assert!(matches!(
            Rar4Decoder::new(30, 128 * 1024, 3),
            Err(RarError::UnsupportedCompression { version: 30, .. })
        ));
    }

    #[test]
    fn direct_rar4_dictionary_limit_uses_effective_window_size() {
        let mut out = Vec::new();
        let result = decompress_rar4_to_writer(
            &[],
            0,
            29,
            3,
            128 * 1024,
            &mut out,
            RAR_PPMD_MAX_ARENA_SIZE,
            &WindowSource::default(),
        );

        assert!(result.is_ok());

        let result = decompress_rar4_to_writer(
            &[],
            0,
            29,
            3,
            MAX_DICT_SIZE + 1,
            &mut out,
            RAR_PPMD_MAX_ARENA_SIZE,
            &WindowSource::default(),
        );

        assert!(matches!(
            result,
            Err(RarError::DictionaryTooLarge {
                size,
                max: MAX_DICT_SIZE
            }) if size == MAX_DICT_SIZE + 1
        ));
    }

    #[test]
    fn rar15_get_flags_buf_ignores_out_of_range_place_like_rar_behavior() {
        // DecodeNum on the HF2 table yields 256 for this bit field, one past
        // the end of ChSetC (unpack15.cpp:412 guards exactly this).
        let data = [0xff, 0xc0];
        assert_eq!(
            decode_num(&mut BitReader::new(&data), STARTHF2, &DECHF2, &POSHF2).unwrap(),
            256
        );

        let mut decoder = Rar15Decoder::try_new(0x40000).unwrap();
        decoder.flag_buf = 0x5a;
        let expected_ch_set_c = decoder.ch_set_c;
        let expected_n_to_pl_c = decoder.n_to_pl_c;

        let mut reader = BitReader::new(&data);
        decoder.get_flags_buf(&mut reader).unwrap();

        assert_eq!(decoder.flag_buf, 0x5a);
        assert_eq!(decoder.ch_set_c, expected_ch_set_c);
        assert_eq!(decoder.n_to_pl_c, expected_n_to_pl_c);
    }

    #[test]
    fn rar15_non_solid_member_restarts_adaptive_state_like_rar_behavior() {
        let mut decoder = Rar15Decoder::try_new(0x40000).unwrap();
        decoder.window.put_bytes(b"FIRST");
        decoder.avr_plc = 0x1234;
        decoder.avr_ln1 = 40;
        decoder.max_dist3 = 0x7f00;
        decoder.nhfb = 0x11;
        decoder.nlzb = 0x22;
        decoder.old_dist = [1, 2, 3, 4];
        decoder.last_dist = 7;
        decoder.last_length = 9;
        decoder.ch_set[0] = 0xdead;

        decoder.prepare_member(false, 0x40000).unwrap();

        assert_eq!(decoder.window.total_written(), 0);
        assert_eq!(decoder.avr_plc, 0x3500);
        assert_eq!(decoder.avr_ln1, 0);
        assert_eq!(decoder.max_dist3, 0x2001);
        assert_eq!(decoder.nhfb, 0x80);
        assert_eq!(decoder.nlzb, 0x80);
        assert_eq!(decoder.old_dist, [usize::MAX; 4]);
        assert_eq!(decoder.last_dist, usize::MAX);
        assert_eq!(decoder.last_length, 0);
        // InitHuff rebuilds ChSet as `i << 8`.
        assert_eq!(decoder.ch_set[0], 0);
    }

    #[test]
    fn rar15_solid_member_keeps_adaptive_state_like_rar_behavior() {
        let mut decoder = Rar15Decoder::try_new(0x40000).unwrap();
        decoder.window.put_bytes(b"FIRST");
        decoder.avr_plc = 0x1234;
        decoder.ch_set[0] = 0xdead;

        decoder.prepare_member(true, 0x40000).unwrap();

        assert_eq!(decoder.window.total_written(), 5);
        assert_eq!(decoder.avr_plc, 0x1234);
        assert_eq!(decoder.ch_set[0], 0xdead);
    }

    #[test]
    fn rar20_non_solid_member_restarts_tables_like_rar_behavior() {
        let mut decoder = Rar20Decoder::try_new(0x40000).unwrap();
        let mut lengths = vec![0u8; NC20];
        lengths[0] = 1;
        lengths[1] = 1;

        decoder.window.put_bytes(b"FIRST");
        decoder.tables_read = true;
        decoder.audio_block = true;
        decoder.channels = 3;
        decoder.cur_channel = 2;
        decoder.channel_delta = 5;
        decoder.old_table[0] = 9;
        decoder.old_dist = [1, 2, 3, 4];
        decoder.old_dist_ptr = 2;
        decoder.last_dist = 7;
        decoder.last_length = 11;
        decoder.audio_vars[0].k1 = 4;
        decoder.ld_table = Some(HuffmanTable::build(&lengths).unwrap());
        decoder.dd_table = Some(HuffmanTable::build(&lengths).unwrap());
        decoder.rd_table = Some(HuffmanTable::build(&lengths).unwrap());
        decoder.md_tables[0] = Some(HuffmanTable::build(&lengths).unwrap());

        decoder.prepare_member(false, 0x40000).unwrap();

        assert_eq!(decoder.window.total_written(), 0);
        assert!(!decoder.tables_read);
        assert!(!decoder.audio_block);
        assert_eq!(decoder.channels, 1);
        assert_eq!(decoder.cur_channel, 0);
        assert_eq!(decoder.channel_delta, 0);
        assert_eq!(decoder.old_table[0], 0);
        assert_eq!(decoder.old_dist, [usize::MAX; 4]);
        assert_eq!(decoder.old_dist_ptr, 0);
        assert_eq!(decoder.last_dist, usize::MAX);
        assert_eq!(decoder.last_length, 0);
        assert_eq!(decoder.audio_vars[0].k1, 0);
        // memset(&BlockTables,0,sizeof(BlockTables)) plus memset(MD,...).
        assert!(decoder.ld_table.is_none());
        assert!(decoder.dd_table.is_none());
        assert!(decoder.rd_table.is_none());
        assert!(decoder.md_tables.iter().all(Option::is_none));
    }

    #[test]
    fn rar20_solid_member_keeps_tables_like_rar_behavior() {
        let mut decoder = Rar20Decoder::try_new(0x40000).unwrap();
        let mut lengths = vec![0u8; NC20];
        lengths[0] = 1;
        lengths[1] = 1;
        decoder.window.put_bytes(b"FIRST");
        decoder.tables_read = true;
        decoder.old_table[0] = 9;
        decoder.ld_table = Some(HuffmanTable::build(&lengths).unwrap());

        decoder.prepare_member(true, 0x40000).unwrap();

        assert_eq!(decoder.window.total_written(), 5);
        assert!(decoder.tables_read);
        assert_eq!(decoder.old_table[0], 9);
        assert!(decoder.ld_table.is_some());
    }

    #[test]
    fn solid_member_cannot_grow_the_old_format_dictionary_like_rar_behavior() {
        let mut v15 = Rar15Decoder::try_new(0x40000).unwrap();
        assert!(v15.prepare_member(true, 0x80000).is_err());
        v15.prepare_member(false, 0x80000).unwrap();
        assert_eq!(v15.window.dict_size(), 0x80000);

        let mut v20 = Rar20Decoder::try_new(0x40000).unwrap();
        assert!(v20.prepare_member(true, 0x80000).is_err());
        v20.prepare_member(false, 0x80000).unwrap();
        assert_eq!(v20.window.dict_size(), 0x80000);
    }

    #[test]
    fn rar20_truncated_table_read_keeps_the_previous_tables_like_rar_behavior() {
        let mut decoder = Rar20Decoder::try_new(0x40000).unwrap();
        let mut lengths = vec![0u8; NC20];
        lengths[0] = 1;
        lengths[1] = 1;
        decoder.ld_table = Some(HuffmanTable::build(&lengths).unwrap());
        decoder.tables_read = false;

        // Two bytes cover the flag bits and three bit-length nibbles; the input
        // then stops part-way through the remaining sixteen.
        let data = [0x00u8, 0x00];
        let mut reader = BitReader::new(&data);

        decoder.read_tables(&mut reader).unwrap();

        // unpack20.cpp:248-250 sets TablesRead2 before the overrun check and
        // returns success without rebuilding, so the live tables stay.
        assert!(decoder.tables_read);
        assert!(decoder.ld_table.is_some());
    }

    /// A table set read over an earlier one decodes every bit pattern like the
    /// same set read by a new decoder.
    #[test]
    fn rar20_table_set_reuse_leaves_nothing_of_the_earlier_set() {
        // Two flag bits, a bit-length code that gives each plain length its own
        // four bits, then every length in turn.
        fn packed(audio: bool, length_of: impl Fn(usize) -> u8) -> Vec<u8> {
            let mut bits = String::from(if audio { "1000" } else { "00" });
            for symbol in 0..BC20 {
                bits += if symbol < 16 { "0100" } else { "0000" };
            }
            let count = if audio { MC20 } else { NC20 + DC20 + RC20 };
            for symbol in 0..count {
                bits += &format!("{:04b}", length_of(symbol));
            }
            bits.as_bytes()
                .chunks(8)
                .map(|byte| {
                    let value = byte.iter().fold(0, |v, &bit| (v << 1) | (bit - b'0'));
                    value << (8 - byte.len())
                })
                .collect()
        }

        let sets = [
            packed(false, |symbol| 9 + (symbol % 3) as u8),
            packed(true, |symbol| 9 + (symbol % 2) as u8),
            packed(false, |symbol| if symbol % 40 < 4 { 5 } else { 0 }),
            packed(true, |symbol| if symbol < 3 { 2 } else { 0 }),
            packed(false, |symbol| 15 - (symbol % 5) as u8),
        ];
        let mut reused = Rar20Decoder::try_new(0x40000).unwrap();
        for (index, set) in sets.iter().enumerate() {
            let mut fresh = Rar20Decoder::try_new(0x40000).unwrap();
            for decoder in [&mut reused, &mut fresh] {
                decoder.read_tables(&mut BitReader::new(set)).unwrap();
            }
            assert_eq!(reused.audio_block, fresh.audio_block);
            let tables = |decoder: &Rar20Decoder| {
                if decoder.audio_block {
                    vec![decoder.md_tables[0].clone().unwrap()]
                } else {
                    [&decoder.ld_table, &decoder.dd_table, &decoder.rd_table]
                        .map(|table| table.clone().unwrap())
                        .to_vec()
                }
            };
            for (old, new) in tables(&reused).iter().zip(&tables(&fresh)) {
                for bit_field in (0..0x10000).step_by(2) {
                    assert_eq!(old.lookup(bit_field), new.lookup(bit_field), "set {index}");
                }
            }
        }
    }

    #[test]
    fn rar4_decoder_slot_rebuilds_only_on_a_version_switch() {
        let mut slot: Option<Rar4Decoder> = None;

        Rar4Decoder::prepare_slot(
            &mut slot,
            false,
            0x40000,
            29,
            3,
            RAR_PPMD_MAX_ARENA_SIZE,
            &WindowSource::default(),
        )
        .unwrap();
        assert!(matches!(slot, Some(Rar4Decoder::V29(_))));
        if let Some(Rar4Decoder::V29(decoder)) = slot.as_mut() {
            decoder
                .decompress_to_writer(&[], 0, &mut Vec::new())
                .unwrap();
        }

        // Same version: reused in place.
        Rar4Decoder::prepare_slot(
            &mut slot,
            false,
            0x40000,
            29,
            3,
            RAR_PPMD_MAX_ARENA_SIZE,
            &WindowSource::default(),
        )
        .unwrap();
        assert!(matches!(slot, Some(Rar4Decoder::V29(_))));

        // Version switch: the boxed variant has to be rebuilt.
        Rar4Decoder::prepare_slot(
            &mut slot,
            false,
            0x40000,
            20,
            3,
            RAR_PPMD_MAX_ARENA_SIZE,
            &WindowSource::default(),
        )
        .unwrap();
        assert!(matches!(slot, Some(Rar4Decoder::V20(_))));

        Rar4Decoder::prepare_slot(
            &mut slot,
            false,
            0x40000,
            15,
            3,
            RAR_PPMD_MAX_ARENA_SIZE,
            &WindowSource::default(),
        )
        .unwrap();
        assert!(matches!(slot, Some(Rar4Decoder::V15(_))));
    }

    /// A solid unpack-version switch hands the shared `Unpack` block over.
    ///
    /// unrar keeps one `Window` and one `OldDist`/`OldDistPtr`/`LastDist`/
    /// `LastLength` set for methods 15/20/26/29 (unpack.cpp:154-190), and
    /// `UnpInitData(true)` leaves all of them alone (unpack.cpp:194-206). The
    /// round trip below also pins the two members `Unpack29` itself never
    /// reads: they still have to survive a v29 member for the next 1.5/2.0 one.
    #[test]
    fn solid_version_switch_hands_over_the_shared_lz_state() {
        let mut slot: Option<Rar4Decoder> = None;
        Rar4Decoder::prepare_slot(
            &mut slot,
            false,
            0x40000,
            20,
            3,
            RAR_PPMD_MAX_ARENA_SIZE,
            &WindowSource::default(),
        )
        .unwrap();

        let written = {
            let state = slot.as_mut().expect("built above").shared_lz_state();
            state.window.put_bytes(b"carried across the version switch");
            *state.old_dist = [11, 22, 33, 44];
            *state.old_dist_ptr = 2;
            *state.last_dist = 55;
            *state.last_length = 66;
            state.window.total_written()
        };
        assert_ne!(written, 0);

        Rar4Decoder::prepare_slot(
            &mut slot,
            true,
            0x40000,
            29,
            3,
            RAR_PPMD_MAX_ARENA_SIZE,
            &WindowSource::default(),
        )
        .unwrap();
        assert!(matches!(slot, Some(Rar4Decoder::V29(_))));
        {
            let state = slot.as_mut().expect("switched above").shared_lz_state();
            assert_eq!(state.window.total_written(), written);
            assert_eq!(*state.old_dist, [11, 22, 33, 44]);
            assert_eq!(*state.last_length, 66);
        }

        // Switching back restores the two members only 1.5/2.0 look at.
        Rar4Decoder::prepare_slot(
            &mut slot,
            true,
            0x40000,
            15,
            3,
            RAR_PPMD_MAX_ARENA_SIZE,
            &WindowSource::default(),
        )
        .unwrap();
        assert!(matches!(slot, Some(Rar4Decoder::V15(_))));
        {
            let state = slot.as_mut().expect("switched above").shared_lz_state();
            assert_eq!(state.window.total_written(), written);
            assert_eq!(*state.old_dist_ptr, 2);
            assert_eq!(*state.last_dist, 55);
        }

        // A non-solid member after the switch restarts everything, exactly as
        // `UnpInitData(false)` does.
        Rar4Decoder::prepare_slot(
            &mut slot,
            false,
            0x40000,
            29,
            3,
            RAR_PPMD_MAX_ARENA_SIZE,
            &WindowSource::default(),
        )
        .unwrap();
        let state = slot.as_mut().expect("switched above").shared_lz_state();
        assert_eq!(state.window.total_written(), 0);
        assert_eq!(*state.old_dist, [usize::MAX; 4]);
        assert_eq!(*state.last_length, 0);
    }

    #[test]
    fn rar15_decode_num_matches_rar_behavior_table_shape() {
        let data = [0x80, 0x00];
        let mut reader = BitReader::new(&data);
        let value = decode_num(&mut reader, STARTL1, &DECL1, &POSL1).unwrap();
        assert_eq!(value, 2);
        assert_eq!(reader.position(), 3);
    }

    #[test]
    fn rar20_rejects_truncated_table_instead_of_rar29_dispatch() {
        let mut out = Vec::new();
        let result = decompress_rar4_to_writer(
            &[],
            1,
            20,
            3,
            128 * 1024,
            &mut out,
            RAR_PPMD_MAX_ARENA_SIZE,
            &WindowSource::default(),
        );
        assert!(matches!(result, Err(RarError::CorruptArchive { .. })));
    }

    #[test]
    fn rar20_read_last_tables_ignores_short_tail_like_rar_behavior() {
        let mut decoder = Rar20Decoder::try_new(128 * 1024).unwrap();
        let mut ld_lengths = vec![0u8; NC20];
        ld_lengths[269] = 1;
        decoder.ld_table = Some(HuffmanTable::build(&ld_lengths).unwrap());

        let mut reader = BitReader::new(&[0; 4]);

        decoder.read_last_tables(&mut reader).unwrap();

        assert_eq!(reader.position(), 0);
    }

    #[test]
    fn rar20_read_last_tables_ignores_streaming_short_tail_like_rar_behavior() {
        let mut decoder = Rar20Decoder::try_new(128 * 1024).unwrap();
        let mut ld_lengths = vec![0u8; NC20];
        ld_lengths[269] = 1;
        decoder.ld_table = Some(HuffmanTable::build(&ld_lengths).unwrap());

        let cursor = Cursor::new(vec![0; 4]);
        let mut reader = StreamingBitReader::new(cursor);

        decoder.read_last_tables(&mut reader).unwrap();

        assert_eq!(reader.position(), 0);
    }

    #[test]
    fn rar20_read_last_tables_honors_trailing_table_marker() {
        let mut decoder = Rar20Decoder::try_new(128 * 1024).unwrap();
        let mut ld_lengths = vec![0u8; NC20];
        ld_lengths[269] = 1;
        decoder.ld_table = Some(HuffmanTable::build(&ld_lengths).unwrap());

        let mut reader = BitReader::new(&[0; 10]);
        let result = decoder.read_last_tables(&mut reader);

        assert!(result.is_err());
        assert!(reader.position() > 0);
    }
}
