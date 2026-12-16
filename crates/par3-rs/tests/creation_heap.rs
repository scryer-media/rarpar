//! What a creation plan really holds on the heap per input block and per
//! recovery block, counted by the allocator rather than by the plan's own
//! charge. One test per binary: the counter is process-wide.
use par3_rs::creation::{
    CreationOptions, CreationPlan, CreationSource, Deduplication, VolumeLayout,
};
use par3_rs::runtime::{ExecutionOptions, MemoryBudget};
use par3_rs::source::{MemorySourceAccess, SourceId};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

struct Counting;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(live, Ordering::Relaxed);
        }
        pointer
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) };
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
    }
    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let moved = unsafe { System.realloc(pointer, layout, size) };
        if !moved.is_null() {
            if size >= layout.size() {
                let live =
                    LIVE.fetch_add(size - layout.size(), Ordering::Relaxed) + size - layout.size();
                PEAK.fetch_max(live, Ordering::Relaxed);
            } else {
                LIVE.fetch_sub(layout.size() - size, Ordering::Relaxed);
            }
        }
        moved
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const BLOCK: u64 = 16;

/// Heap bytes above the baseline: (held after build, peak during build,
/// peak during execute), for `blocks` input blocks and `recovery` blocks.
fn measure(
    blocks: u64,
    recovery: u64,
    deduplication: Deduplication,
    volumes: VolumeLayout,
) -> (usize, usize, usize) {
    let tree = std::env::temp_dir().join(format!(
        "par3-heap-{}-{blocks}-{recovery}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tree);
    std::fs::create_dir_all(tree.join("out")).unwrap();
    std::fs::create_dir_all(tree.join("scratch")).unwrap();
    let bytes: Vec<u8> = (0..blocks * BLOCK)
        .map(|i| (i.wrapping_mul(0x9e37_79b9) >> 7) as u8 ^ (i >> 17) as u8)
        .collect();
    let mut access = MemorySourceAccess::default();
    access.insert(SourceId(1), 1, bytes.into());
    let access = Arc::new(access);
    let sources = [CreationSource {
        name: "big.bin".to_owned(),
        source: SourceId(1),
    }];
    let mut execution = ExecutionOptions::for_creation();
    execution.workers = 1;
    execution.memory = MemoryBudget::new(budget(8 << 30));
    execution.retained_bytes = budget(4 << 30);
    let options = CreationOptions {
        block_size: BLOCK,
        recovery_count: recovery,
        deduplication,
        volumes,
        execution,
        ..CreationOptions::default()
    };
    let base = LIVE.load(Ordering::Relaxed);
    PEAK.store(base, Ordering::Relaxed);
    let plan = CreationPlan::build(access, &sources, options).unwrap();
    let held = LIVE.load(Ordering::Relaxed) - base;
    let build_peak = PEAK.load(Ordering::Relaxed) - base;
    PEAK.store(LIVE.load(Ordering::Relaxed), Ordering::Relaxed);
    plan.execute(&tree.join("out").join("set"), &tree.join("scratch"))
        .unwrap();
    let execute_peak = PEAK.load(Ordering::Relaxed) - base;
    drop(plan);
    std::fs::remove_dir_all(&tree).unwrap();
    (held, build_peak, execute_peak)
}

/// The plan charges 24 bytes per input block without deduplication (its
/// checksum) and 24 per recovery block (at most one carrier's range and
/// size). What it holds must stay inside those, beside the source copy a
/// plan keeps when it may (16 bytes per block here).
/// A byte budget, held to the address space on a 32-bit target.
const fn budget(bytes: u64) -> usize {
    if bytes > usize::MAX as u64 {
        usize::MAX
    } else {
        bytes as usize
    }
}

#[test]
fn heap_per_input_and_recovery_block() {
    let (b1, b2, r) = (8_000u64, 16_000u64, 1_000u64);
    let per = |a: usize, b: usize, n: u64| (b as f64 - a as f64) / n as f64;
    for deduplication in [
        Deduplication::None,
        Deduplication::Aligned,
        Deduplication::Sliding,
    ] {
        let one = VolumeLayout::Uniform(1 << 40);
        let small = measure(b1, r, deduplication, one);
        let large = measure(b2, r, deduplication, one);
        let slopes = (
            per(small.0, large.0, b2 - b1),
            per(small.1, large.1, b2 - b1),
            per(small.2, large.2, b2 - b1),
        );
        eprintln!(
            "{deduplication:?} per input block: held {:.1}, build peak {:.1}, execute peak {:.1}",
            slopes.0, slopes.1, slopes.2
        );
        if deduplication == Deduplication::None {
            // Half a byte for allocator rounding the slope picks up.
            let charge = 24.0 + BLOCK as f64 + 0.5;
            assert!(slopes.0 <= charge && slopes.2 <= charge, "{slopes:?}");
        } else {
            assert!(slopes.1 <= 1024.0, "{slopes:?}");
        }
    }
    for volumes in [VolumeLayout::Uniform(1 << 40), VolumeLayout::Uniform(1)] {
        let fewer = measure(b2, r, Deduplication::None, volumes);
        let more = measure(b2, 2 * r, Deduplication::None, volumes);
        let held = per(fewer.0, more.0, r);
        eprintln!(
            "{volumes:?} per recovery block: held {held:.1}, build peak {:.1}, execute peak {:.1}",
            per(fewer.1, more.1, r),
            per(fewer.2, more.2, r),
        );
        assert!(held <= 24.5, "{held}");
    }
}
