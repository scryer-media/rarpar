use std::fs::File;
use std::sync::Mutex;

use blake3::hazmat::{Mode, merge_subtrees_non_root, merge_subtrees_root};
use rayon::prelude::*;

use crate::read_strategy::Prefetcher;
use crate::repairer::read_exact_file_at;
use crate::verify::Reads;
use crate::{CancellationToken, Par2Error, Result};

use super::Digest;

pub(super) const SPAN_BYTES: usize = 1024 * 1024;
const BUFFER_BUDGET: usize = 32 * SPAN_BYTES;
/// Read tasks one batch holds. Tasks are produced and run a batch at a time,
/// so the task list does not grow with the set.
const BATCH_TASKS: usize = 4096;

#[cfg(test)]
thread_local! {
    static TEST_BATCH_TASKS: std::cell::Cell<usize> = const { std::cell::Cell::new(BATCH_TASKS) };
}

#[cfg(not(test))]
fn batch_tasks() -> usize {
    BATCH_TASKS
}

#[cfg(test)]
fn batch_tasks() -> usize {
    TEST_BATCH_TASKS.with(std::cell::Cell::get)
}

pub(super) struct Source<'a> {
    pub file: &'a File,
    pub len: u64,
    /// `None`: each slice is its own BLAKE3 message. `Some(root)`: tree
    /// layout, where each slice is its node in the file's tree, and `root`
    /// says the file is described as one slice, which is then the root.
    pub tree_root: Option<bool>,
}

/// One slice's digest at file offset `start` for `source`'s layout.
fn slice_hash(source: &Source<'_>, start: u64, bytes: &[u8]) -> Digest {
    if source.tree_root == Some(false) {
        blake3_scryer_media::subtree(start, bytes)
    } else {
        *blake3_scryer_media::hash(bytes).as_bytes()
    }
}

struct ReadTask {
    input: usize,
    offset: u64,
    len: usize,
    value_count: usize,
    subtree_offset: Option<u64>,
    /// A span task that ends its slice.
    last: bool,
}

/// The reads for bytes `offset..end` of one input, where `offset` is a slice
/// boundary: one task per group of whole slices up to [`SPAN_BYTES`], or one
/// task per span of a larger slice.
struct RangeTasks {
    input: usize,
    tree: bool,
    slice_size: usize,
    group_bytes: u64,
    offset: u64,
    end: u64,
    /// Bytes of the current slice already queued as spans.
    span: u64,
}

impl Iterator for RangeTasks {
    type Item = ReadTask;

    fn next(&mut self) -> Option<ReadTask> {
        if self.offset >= self.end {
            return None;
        }
        let bytes = (self.end - self.offset).min(self.group_bytes);
        if bytes <= SPAN_BYTES as u64 {
            let task = ReadTask {
                input: self.input,
                offset: self.offset,
                len: bytes as usize,
                value_count: (bytes as usize).div_ceil(self.slice_size),
                subtree_offset: None,
                last: true,
            };
            self.offset += bytes;
            return Some(task);
        }
        let len = (bytes - self.span).min(SPAN_BYTES as u64);
        let task = ReadTask {
            input: self.input,
            offset: self.offset + self.span,
            len: len as usize,
            value_count: 1,
            // Tree-layout spans sit at their file offset.
            subtree_offset: Some(self.span + if self.tree { self.offset } else { 0 }),
            last: self.span + len == bytes,
        };
        self.span += len;
        if self.span == bytes {
            self.offset += bytes;
            self.span = 0;
        }
        Some(task)
    }
}

/// Tasks [`RangeTasks`] yields for a range of `len` bytes.
fn range_task_count(len: u64, slice_size: u64, group_bytes: u64) -> u64 {
    let span = SPAN_BYTES as u64;
    if slice_size <= span {
        len.div_ceil(group_bytes)
    } else {
        (len / slice_size).saturating_mul(slice_size.div_ceil(span))
            + (len % slice_size).div_ceil(span)
    }
}

fn thread_limit() -> usize {
    if !cfg!(any(unix, windows, target_os = "wasi"))
        || !reedsolomon_rs::threading::parallel_enabled()
    {
        return 1;
    }
    if rayon::current_thread_index().is_none() {
        reedsolomon_rs::threading::ensure_pool(crate::create::configured_create_threads_for_pool);
    }
    rayon::current_num_threads()
}

/// Merges span chaining values into a slice's digest as they arrive, in the
/// tree [`subtree_cv`] builds from the whole list. It holds at most one value
/// per level of the tree.
#[derive(Default)]
struct SpanFold {
    stack: Vec<Digest>,
    count: u64,
}

impl SpanFold {
    fn push(&mut self, cv: Digest) {
        while self.stack.len() > self.count.count_ones() as usize {
            let right = self.stack.pop().expect("stack holds two values");
            let left = self.stack.pop().expect("stack holds two values");
            self.stack
                .push(merge_subtrees_non_root(&left, &right, Mode::Hash));
        }
        self.stack.push(cv);
        self.count += 1;
    }

    /// The slice's digest: its root hash when `root`, else its chaining
    /// value. Leaves the fold empty.
    fn finish(&mut self, root: bool) -> Digest {
        let mut right = self.stack.pop().expect("a slice has spans");
        while let Some(left) = self.stack.pop() {
            right = if root && self.stack.is_empty() {
                *merge_subtrees_root(&left, &right, Mode::Hash).as_bytes()
            } else {
                merge_subtrees_non_root(&left, &right, Mode::Hash)
            };
        }
        self.count = 0;
        right
    }
}

/// How the batches of one call read: worker count, whether the queue lock is
/// held over each read, the per-worker buffer, and the shared prefetcher.
struct Plan<'a> {
    worker_count: usize,
    gate: bool,
    buffer_bytes: usize,
    prefetch: Option<Prefetcher<'a>>,
}

/// Digests of the slices in `ranges` (input, start, end), in order. Each
/// start is a slice boundary.
///
/// Reads are hashed in queue order, which is range order, in the shape
/// `reads` names: up to its readers each take the next task, read it at its
/// offset and hash it; under [`ReadStrategy::Sequential`] the queue lock is
/// held over each read, so one read is in flight at a time while every
/// worker hashes; under [`ReadStrategy::Prefetch`] advice runs ahead of the
/// reads in file order. Fewer than two workers read and hash serially.
/// Tasks are produced lazily and run [`BATCH_TASKS`] at a time.
fn hash_ranges<R>(
    inputs: &[Source<'_>],
    slice_size: usize,
    ranges: R,
    cancel: Option<&CancellationToken>,
    reads: Reads<'_>,
) -> Result<Vec<Digest>>
where
    R: Iterator<Item = (usize, u64, u64)> + Clone,
{
    let slices_per_task = (SPAN_BYTES / slice_size).max(1);
    let group_bytes = (slices_per_task * slice_size) as u64;
    let ranges = ranges.filter(|&(_, start, end)| start < end);
    let mut first = None;
    let mut task_count = 0u64;
    let mut buffer_bytes = 0usize;
    for (input, start, end) in ranges.clone() {
        first.get_or_insert((input, start));
        let len = end - start;
        buffer_bytes = buffer_bytes.max(len.min(group_bytes).min(SPAN_BYTES as u64) as usize);
        task_count =
            task_count.saturating_add(range_task_count(len, slice_size as u64, group_bytes));
    }
    let Some((first_input, first_offset)) = first else {
        return Ok(Vec::new());
    };
    let pool_workers = thread_limit()
        .min(usize::try_from(task_count).unwrap_or(usize::MAX))
        .min(BUFFER_BUDGET / buffer_bytes);
    let prefetch = match reads.strategy.ahead() {
        Some(ahead) if pool_workers.min(reads.strategy.readers().unwrap_or(0)) >= 2 => {
            Prefetcher::start(
                ahead,
                SPAN_BYTES as u64,
                first_input,
                first_offset,
                inputs[first_input].len,
                reads.diagnostics,
                |offset, len| {
                    crate::read_strategy::advise_file(inputs[first_input].file, offset, len)
                },
            )
        }
        _ => None,
    };
    // Prefetch without advice reads as Sequential does.
    let (worker_count, gate) = match reads.strategy.readers() {
        Some(readers) if reads.strategy.ahead().is_none() || prefetch.is_some() => {
            (pool_workers.min(readers), false)
        }
        _ => (pool_workers, true),
    };
    let plan = Plan {
        worker_count,
        gate,
        buffer_bytes,
        prefetch,
    };

    let fold_spans = slice_size > SPAN_BYTES;
    let mut tasks = ranges.flat_map(|(input, start, end)| RangeTasks {
        input,
        tree: inputs[input].tree_root.is_some(),
        slice_size,
        group_bytes,
        offset: start,
        end,
        span: 0,
    });
    let limit = batch_tasks().max(1);
    let mut batch = Vec::with_capacity(limit.min(usize::try_from(task_count).unwrap_or(limit)));
    let mut out = Vec::new();
    let mut spans = Vec::new();
    let mut fold = SpanFold::default();
    loop {
        batch.clear();
        batch.extend(tasks.by_ref().take(limit));
        if batch.is_empty() {
            return Ok(out);
        }
        if !fold_spans {
            run_batch(&batch, &mut out, inputs, slice_size, cancel, &plan)?;
            continue;
        }
        spans.clear();
        run_batch(&batch, &mut spans, inputs, slice_size, cancel, &plan)?;
        for (task, value) in batch.iter().zip(&spans) {
            if task.subtree_offset.is_none() {
                out.push(*value);
            } else {
                fold.push(*value);
                if task.last {
                    out.push(fold.finish(inputs[task.input].tree_root != Some(false)));
                }
            }
        }
    }
}

/// Read and hash one batch of `tasks`, appending their values to `values` in
/// task order.
fn run_batch(
    tasks: &[ReadTask],
    values: &mut Vec<Digest>,
    inputs: &[Source<'_>],
    slice_size: usize,
    cancel: Option<&CancellationToken>,
    plan: &Plan<'_>,
) -> Result<()> {
    let start = values.len();
    values.resize(
        start + tasks.iter().map(|task| task.value_count).sum::<usize>(),
        [0; 32],
    );
    let mut remaining = &mut values[start..];
    let work: Vec<_> = tasks
        .iter()
        .map(|task| {
            let (target, rest) = std::mem::take(&mut remaining).split_at_mut(task.value_count);
            remaining = rest;
            (task, target)
        })
        .collect();
    let queue = Mutex::new(work.into_iter());
    let run_worker = || -> Result<()> {
        let mut buf = vec![0; plan.buffer_bytes];
        loop {
            if cancel.is_some_and(CancellationToken::is_cancelled) {
                return Err(Par2Error::Cancelled);
            }
            let mut next = queue.lock().unwrap_or_else(|e| e.into_inner());
            let Some((task, target)) = next.next() else {
                return Ok(());
            };
            let held = if plan.gate {
                Some(next)
            } else {
                drop(next);
                None
            };
            if let Some(prefetch) = &plan.prefetch {
                let end = task.offset + task.len as u64;
                let file = inputs[task.input].file;
                prefetch.before(task.input, end, inputs[task.input].len, |offset, len| {
                    crate::read_strategy::advise_file(file, offset, len)
                });
            }
            let data = &mut buf[..task.len];
            read_exact_file_at(inputs[task.input].file, data, task.offset)?;
            drop(held);
            if let Some(offset) = task.subtree_offset {
                target[0] = blake3_scryer_media::subtree(offset, data);
            } else {
                let source = &inputs[task.input];
                for (index, (out, slice)) in
                    target.iter_mut().zip(data.chunks(slice_size)).enumerate()
                {
                    *out = slice_hash(source, task.offset + (index * slice_size) as u64, slice);
                }
            }
        }
    };
    if plan.worker_count < 2 {
        run_worker()
    } else {
        (0..plan.worker_count)
            .into_par_iter()
            .try_for_each(|_| run_worker())
    }
}

// Every non-final span is a power-of-two count of BLAKE3 chunks aligned
// within its source slice. At each subtree, the largest complete power-of-two
// prefix that leaves a nonempty right side is the canonical left branch.
pub(super) fn children(parts: &[Digest]) -> (Digest, Digest) {
    let mid = parts.len().next_power_of_two() / 2;
    (subtree_cv(&parts[..mid]), subtree_cv(&parts[mid..]))
}

pub(super) fn subtree_cv(parts: &[Digest]) -> Digest {
    if let [only] = parts {
        *only
    } else {
        let (left, right) = children(parts);
        merge_subtrees_non_root(&left, &right, Mode::Hash)
    }
}

/// Slices one call of [`hash_selected_slices`] takes for `slice_size`: about
/// one batch of reads.
pub(super) fn selected_slice_limit(slice_size: usize) -> usize {
    (batch_tasks() / slice_size.div_ceil(SPAN_BYTES).max(1)).max(1)
}

/// Digests of the slices of `source` that ascending `indices` name, in that
/// order. Only those slices are read: adjacent ones share reads, and reads
/// and hashing run on the current worker pool.
pub(super) fn hash_selected_slices(
    source: &Source<'_>,
    slice_size: usize,
    indices: &[usize],
    cancel: Option<&CancellationToken>,
    reads: Reads<'_>,
) -> Result<Vec<Digest>> {
    let slice = slice_size as u64;
    let ranges = indices.chunk_by(|a, b| a + 1 == *b).map(|run| {
        let start = run[0] as u64 * slice;
        let end = ((run[run.len() - 1] as u64 + 1) * slice).min(source.len);
        (0, start, end)
    });
    hash_ranges(
        std::slice::from_ref(source),
        slice_size,
        ranges,
        cancel,
        reads,
    )
}

pub(super) fn hash_files(
    inputs: &[Source<'_>],
    slice_size: usize,
    cancel: Option<&CancellationToken>,
    reads: Reads<'_>,
) -> Result<Vec<Digest>> {
    if let [source] = inputs
        && source.len <= 16 * 1024
    {
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            return Err(Par2Error::Cancelled);
        }
        let mut bytes = vec![0; source.len as usize];
        read_exact_file_at(source.file, &mut bytes, 0)?;
        return Ok(bytes
            .chunks(slice_size)
            .enumerate()
            .map(|(index, slice)| slice_hash(source, (index * slice_size) as u64, slice))
            .collect());
    }
    let ranges = inputs
        .iter()
        .enumerate()
        .map(|(input, source)| (input, 0, source.len));
    hash_ranges(inputs, slice_size, ranges, cancel, reads)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;
    use crate::{ReadDiagnostics, ReadStrategy};

    /// Every shape, on a pool wide enough to run each.
    fn shapes(diagnostics: &ReadDiagnostics) -> Vec<Reads<'_>> {
        [
            ReadStrategy::Sequential,
            ReadStrategy::positioned(),
            ReadStrategy::Positioned { readers: 2 },
            ReadStrategy::prefetch(),
            ReadStrategy::Prefetch {
                readers: 3,
                ahead: 0,
            },
        ]
        .into_iter()
        .map(|strategy| Reads::new(strategy, diagnostics))
        .collect()
    }

    /// Prefetch advises each 1 MiB span once, in file order, and gives the
    /// digests every other shape gives.
    #[test]
    fn prefetch_advises_every_span_once() {
        let payload = (0..7 * SPAN_BYTES + 99)
            .map(|index| ((index ^ (index >> 7)) % 251) as u8)
            .collect::<Vec<_>>();
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&payload).unwrap();
        let source = Source {
            file: &file,
            len: payload.len() as u64,
            tree_root: None,
        };
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(4)
            .build()
            .unwrap();
        pool.install(|| {
            let expected = hash_files(
                std::slice::from_ref(&source),
                SPAN_BYTES,
                None,
                Reads::new(ReadStrategy::Sequential, &ReadDiagnostics::default()),
            )
            .unwrap();
            let diagnostics = ReadDiagnostics::default();
            let reads = Reads::new(ReadStrategy::prefetch(), &diagnostics);
            let actual =
                hash_files(std::slice::from_ref(&source), SPAN_BYTES, None, reads).unwrap();
            assert_eq!(actual, expected);
            if crate::read_strategy::ADVISES {
                assert_eq!(diagnostics.source_advice(), 8);
            } else {
                assert_eq!(diagnostics.source_advice(), 0);
            }
        });
    }

    #[test]
    fn small_file_readback_preserves_slice_boundaries() {
        let bytes: Vec<_> = (0..16385).map(|i| (i % 251) as u8).collect();
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&bytes).unwrap();
        for len in [0, 1, 16383, 16384, 16385] {
            for slice_size in [4092, 16384, 32768] {
                let expected: Vec<_> = bytes[..len]
                    .chunks(slice_size)
                    .map(|slice| *blake3::hash(slice).as_bytes())
                    .collect();
                let source = Source {
                    file: &file,
                    len: len as u64,
                    tree_root: None,
                };
                assert_eq!(
                    hash_files(&[source], slice_size, None, Reads::standard()).unwrap(),
                    expected
                );
            }
        }
    }

    #[test]
    fn selected_slices_match_the_same_slices_of_a_full_pass() {
        let payload = (0..5 * SPAN_BYTES + 777)
            .map(|index| ((index ^ (index >> 9)) % 251) as u8)
            .collect::<Vec<_>>();
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&payload).unwrap();
        for slice_size in [1000, 65536, SPAN_BYTES, 2 * SPAN_BYTES, 3_000_000] {
            let tree = slice_size.is_power_of_two().then_some(false);
            let source = Source {
                file: &file,
                len: payload.len() as u64,
                tree_root: tree,
            };
            let all = hash_files(
                std::slice::from_ref(&source),
                slice_size,
                None,
                Reads::standard(),
            )
            .unwrap();
            let last = all.len() - 1;
            let diagnostics = ReadDiagnostics::default();
            for indices in [vec![0], vec![last], vec![0, 1, last], vec![1, last]] {
                let mut indices = indices;
                indices.dedup();
                let expected: Vec<_> = indices.iter().map(|&index| all[index]).collect();
                for reads in shapes(&diagnostics) {
                    assert_eq!(
                        hash_selected_slices(&source, slice_size, &indices, None, reads).unwrap(),
                        expected,
                        "slice size {slice_size}, slices {indices:?}, {:?}",
                        reads.strategy
                    );
                }
            }
        }
    }

    #[test]
    fn hashing_uses_the_installed_rayon_pool_width() {
        if !cfg!(any(unix, windows, target_os = "wasi"))
            || !reedsolomon_rs::threading::parallel_enabled()
        {
            assert_eq!(thread_limit(), 1);
            return;
        }

        for width in [1, 3] {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(width)
                .build()
                .unwrap();
            assert_eq!(pool.install(thread_limit), width);
        }
    }

    #[test]
    fn positioned_spans_produce_canonical_roots_across_files_and_slice_tails() {
        let payload = (0..16 * SPAN_BYTES)
            .map(|index| ((index ^ (index >> 11)) % 251) as u8)
            .collect::<Vec<_>>();
        let mut a = tempfile::tempfile().unwrap();
        let mut b = tempfile::tempfile().unwrap();
        a.write_all(&payload).unwrap();
        b.write_all(&payload).unwrap();
        let layouts = [
            (369_024, SPAN_BYTES * 2 - 1, 117),
            (SPAN_BYTES, SPAN_BYTES + 1, SPAN_BYTES - 1),
            (SPAN_BYTES + 8, SPAN_BYTES + 1, 2 * SPAN_BYTES),
            (15_000_000, 15_000_000, 3 * SPAN_BYTES + 11),
        ];
        let diagnostics = ReadDiagnostics::default();
        for (slice, left, right) in layouts {
            let inputs = [
                Source {
                    file: &a,
                    len: left as u64,
                    tree_root: None,
                },
                Source {
                    file: &b,
                    len: right as u64,
                    tree_root: None,
                },
            ];
            let expected = [&payload[..left], &payload[..right]]
                .into_iter()
                .flat_map(|file| file.chunks(slice))
                .map(|slice| *blake3::hash(slice).as_bytes())
                .collect::<Vec<_>>();
            for reads in shapes(&diagnostics) {
                assert_eq!(hash_files(&inputs, slice, None, reads).unwrap(), expected);
            }
        }
    }

    /// Restores the default batch size when a test ends.
    struct BatchSize;

    impl BatchSize {
        fn set(tasks: usize) -> Self {
            TEST_BATCH_TASKS.with(|cell| cell.set(tasks));
            Self
        }
    }

    impl Drop for BatchSize {
        fn drop(&mut self) {
            TEST_BATCH_TASKS.with(|cell| cell.set(BATCH_TASKS));
        }
    }

    #[test]
    fn span_fold_matches_the_whole_list_tree() {
        for count in 2..=40u64 {
            let parts: Vec<Digest> = (0..count)
                .map(|index| *blake3::hash(&index.to_le_bytes()).as_bytes())
                .collect();
            let mut fold = SpanFold::default();
            for part in &parts {
                fold.push(*part);
            }
            assert_eq!(fold.finish(false), subtree_cv(&parts), "{count} spans");
            for part in &parts {
                fold.push(*part);
            }
            let (left, right) = children(&parts);
            assert_eq!(
                fold.finish(true),
                *merge_subtrees_root(&left, &right, Mode::Hash).as_bytes(),
                "{count} spans as root"
            );
        }
    }

    /// A call whose reads span many batches gives the digests one batch
    /// gives, for whole files and for selected slices, in every shape.
    #[test]
    fn many_batches_give_the_digests_of_one() {
        let payload = (0..5 * SPAN_BYTES + 777)
            .map(|index| ((index ^ (index >> 5)) % 251) as u8)
            .collect::<Vec<_>>();
        let mut a = tempfile::tempfile().unwrap();
        let mut b = tempfile::tempfile().unwrap();
        a.write_all(&payload).unwrap();
        b.write_all(&payload[..3 * SPAN_BYTES + 5]).unwrap();
        let lengths = [payload.len() as u64, 3 * SPAN_BYTES as u64 + 5];
        let diagnostics = ReadDiagnostics::default();
        for slice_size in [1000, 65536, SPAN_BYTES, 2 * SPAN_BYTES, 3_000_000] {
            for tree in [None, Some(false)] {
                let tree = tree.filter(|_| slice_size.is_power_of_two());
                let inputs = [
                    Source {
                        file: &a,
                        len: lengths[0],
                        tree_root: tree,
                    },
                    Source {
                        file: &b,
                        len: lengths[1],
                        tree_root: tree,
                    },
                ];
                let slices_per_task = (SPAN_BYTES / slice_size).max(1);
                let group = (slices_per_task * slice_size) as u64;
                let tasks: u64 = lengths
                    .iter()
                    .map(|&len| range_task_count(len, slice_size as u64, group))
                    .sum();
                let expected = hash_files(&inputs, slice_size, None, Reads::standard()).unwrap();
                if tree.is_none() {
                    let direct: Vec<_> = [&payload[..], &payload[..3 * SPAN_BYTES + 5]]
                        .into_iter()
                        .flat_map(|file| file.chunks(slice_size))
                        .map(|slice| *blake3::hash(slice).as_bytes())
                        .collect();
                    assert_eq!(expected, direct, "slice size {slice_size}");
                }
                let all_a = hash_files(&inputs[..1], slice_size, None, Reads::standard()).unwrap();
                let last = all_a.len() - 1;
                for batch in [1, 2, 3] {
                    assert!(tasks > batch as u64, "slice size {slice_size}");
                    let _batch = BatchSize::set(batch);
                    for reads in shapes(&diagnostics) {
                        assert_eq!(
                            hash_files(&inputs, slice_size, None, reads).unwrap(),
                            expected,
                            "slice size {slice_size}, batch {batch}, {:?}",
                            reads.strategy
                        );
                        for indices in [vec![0, 1, last], (0..=last).collect::<Vec<_>>()] {
                            let mut indices = indices;
                            indices.dedup();
                            let want: Vec<_> = indices.iter().map(|&index| all_a[index]).collect();
                            assert_eq!(
                                hash_selected_slices(&inputs[0], slice_size, &indices, None, reads)
                                    .unwrap(),
                                want,
                                "slice size {slice_size}, batch {batch}, slices {indices:?}"
                            );
                        }
                    }
                }
            }
        }
    }
}
