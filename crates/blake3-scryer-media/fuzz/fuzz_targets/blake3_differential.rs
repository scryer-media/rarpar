#![no_main]

//! Every public entry point of `blake3-scryer-media` against the `blake3`
//! crate, over a message of fuzzed length fed in fuzzed pieces.
//!
//! The crate's output must be BLAKE3 whatever the shape of the calls: one
//! shot (`hash`), as a subtree at a byte offset (`subtree`), incrementally
//! with `update` and `update_rayon` mixed in any sizes on pools of one, two
//! and three threads (two of them on small stacks), as a message and as a
//! subtree, and in `Piece`s cut at any bytes, made in any order on a pool and
//! joined by an `Assembler`. After every step the running hasher must also
//! finalize to what the `blake3` crate gives for the bytes fed so far.
//!
//! The input is framed explicitly so a crash artifact stays readable:
//!
//! - byte 0: the message length's bit width, modulo 23 (at most 4 MiB);
//! - bytes 1..4: the length, little-endian, masked to that width;
//! - byte 4: the subtree position: zero for none, else the subtree starts at
//!   that multiple of the smallest power-of-two chunk count holding the
//!   message, times 2^32 more when the top bit is set;
//! - bytes 5..7: the seed of the message bytes;
//! - then three-byte steps `[op, lo, hi]`: a piece of `u16(lo, hi) <<
//!   (op >> 3) % 8` bytes, fed with `update_rayon` when bit 0 of `op` is set
//!   (on pool `(op >> 1) % 4`, where 3 is the calling thread's global pool)
//!   and with `update` otherwise. The pieces also cut the `Piece`s. Whatever
//!   the steps leave goes in one last `update`.
//!
//! The message bytes come from a xorshift stream of the seed, so no two
//! chunks repeat and a lane or chunk mix-up changes the hash.

use std::sync::OnceLock;

use blake3::hazmat::HasherExt;
use blake3_scryer_media::{Assembler, Hasher, Piece};
use libfuzzer_sys::fuzz_target;
use rayon::prelude::*;

const CHUNK: u64 = 1024;
/// What `par3-rs` gives its pool workers.
const SMALL_STACK: usize = 256 * 1024;

fn pools() -> &'static [rayon::ThreadPool] {
    static POOLS: OnceLock<Vec<rayon::ThreadPool>> = OnceLock::new();
    POOLS.get_or_init(|| {
        [(1usize, true), (2, false), (3, true)]
            .into_iter()
            .map(|(threads, small)| {
                let mut builder = rayon::ThreadPoolBuilder::new().num_threads(threads);
                if small {
                    builder = builder.stack_size(SMALL_STACK);
                }
                builder.build().expect("pool")
            })
            .collect()
    })
}

/// Run `f` on pool `index`, or on the calling thread for index 3.
fn on_pool<T: Send>(index: u8, f: impl FnOnce() -> T + Send) -> T {
    match pools().get(usize::from(index)) {
        Some(pool) => pool.install(f),
        None => f(),
    }
}

fn message(len: usize, seed: u16) -> Vec<u8> {
    let mut state = 0x9E37_79B9_7F4A_7C15u64 ^ u64::from(seed) ^ ((len as u64) << 20);
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        })
        .collect()
}

struct Step {
    len: usize,
    rayon: bool,
    pool: u8,
}

fuzz_target!(|data: &[u8]| {
    let Some((header, steps)) = data.split_at_checked(7) else {
        return;
    };
    let bits = u32::from(header[0]) % 23;
    let raw = u32::from_le_bytes([header[1], header[2], header[3], 0]);
    let len = (raw & ((1u32 << bits) - 1)) as usize;
    let chunks = (len as u64).div_ceil(CHUNK).max(1);
    let position = u64::from(header[4] & 0x7F);
    let start = position
        * chunks.next_power_of_two()
        * CHUNK
        * if header[4] & 0x80 != 0 { 1 << 32 } else { 1 };
    let bytes = message(len, u16::from_le_bytes([header[5], header[6]]));

    let mut fed = 0usize;
    let mut plan = Vec::new();
    for step in steps.as_chunks::<3>().0 {
        if fed == len {
            break;
        }
        let op = step[0];
        let size = usize::from(u16::from_le_bytes([step[1], step[2]])) << ((op >> 3) % 8);
        let size = size.min(len - fed);
        plan.push(Step {
            len: size,
            rayon: op & 1 != 0,
            pool: (op >> 1) % 4,
        });
        fed += size;
    }
    if fed < len {
        plan.push(Step {
            len: len - fed,
            rayon: false,
            pool: 3,
        });
    }

    // One shot.
    let root = blake3::hash(&bytes);
    assert_eq!(blake3_scryer_media::hash(&bytes), root, "hash");
    let subtree = (start != 0 && len > 0).then(|| {
        let mut reference = blake3::Hasher::new();
        reference.set_input_offset(start).update(&bytes);
        reference.finalize_non_root()
    });
    if let Some(expected) = subtree {
        assert_eq!(
            blake3_scryer_media::subtree(start, &bytes),
            expected,
            "subtree at {start}"
        );
    }

    // Incremental, as a message and as the subtree at `start`, checked after
    // every step against the `blake3` crate fed the same bytes.
    let mut hasher = Hasher::new();
    let mut offset = (start != 0).then(|| Hasher::with_input_offset(start));
    let mut reference = blake3::Hasher::new();
    let mut offset_reference = (start != 0).then(|| {
        let mut reference = blake3::Hasher::new();
        reference.set_input_offset(start);
        reference
    });
    let mut at = 0usize;
    for step in &plan {
        let piece = &bytes[at..at + step.len];
        at += step.len;
        if step.rayon {
            on_pool(step.pool, || {
                hasher.update_rayon(piece);
                if let Some(offset) = offset.as_mut() {
                    offset.update_rayon(piece);
                }
            });
        } else {
            hasher.update(piece);
            if let Some(offset) = offset.as_mut() {
                offset.update(piece);
            }
        }
        reference.update(piece);
        assert_eq!(hasher.finalize(), reference.finalize(), "stream at {at}");
        if let (Some(offset), Some(expected)) = (&offset, offset_reference.as_mut()) {
            expected.update(piece);
            if at > 0 {
                assert_eq!(
                    offset.finalize_non_root(),
                    expected.finalize_non_root(),
                    "subtree stream at {at}"
                );
            }
        }
    }
    assert_eq!(hasher.finalize(), root, "stream");
    assert_eq!(hasher.clone().finalize(), root, "cloned stream");

    // Pieces cut where the steps end, made side by side on a pool in any
    // order, then joined in order.
    let mut cuts = Vec::new();
    let mut end = 0usize;
    for step in plan.iter().filter(|step| step.len > 0) {
        cuts.push((end, end + step.len));
        end += step.len;
    }
    let pool = plan.first().map_or(3, |step| step.pool);
    let pieces: Vec<Piece> = on_pool(pool, || {
        cuts.par_iter()
            .map(|&(from, to)| Piece::new(from as u64, &bytes[from..to], to == len))
            .collect()
    });
    let mut assembler = Assembler::new();
    for (piece, &(from, to)) in pieces.iter().zip(&cuts) {
        assert_eq!((piece.start(), piece.end()), (from as u64, to as u64));
        assert_eq!(assembler.offset(), from as u64);
        assembler.push(piece);
    }
    assert_eq!(assembler.finalize(), root, "pieces");
});
