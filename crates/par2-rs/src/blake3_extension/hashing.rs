use std::fs::File;
use std::sync::Mutex;

use blake3::hazmat::{HasherExt, Mode, merge_subtrees_non_root, merge_subtrees_root};
use rayon::prelude::*;

use crate::repairer::read_exact_file_at;
use crate::{CancellationToken, Par2Error, Result};

use super::{Digest, unavailable};

pub(super) const SPAN_BYTES: usize = 1024 * 1024;
const BUFFER_BUDGET: usize = 32 * SPAN_BYTES;
const MAX_WORK_ITEMS: usize = 512 * 1024;
/// Workers reading and hashing at once. Past four, wall time is flat and
/// the added threads only cost CPU: four already hash faster than storage
/// delivers.
const MAX_HASH_WORKERS: usize = 4;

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
        let mut hasher = blake3::Hasher::new();
        hasher.set_input_offset(start).update(bytes);
        hasher.finalize_non_root()
    } else {
        *blake3::hash(bytes).as_bytes()
    }
}

struct ReadTask {
    input: usize,
    offset: u64,
    len: usize,
    value_count: usize,
    subtree_offset: Option<u64>,
}

pub(super) fn validate_source_work(
    slice_size: usize,
    lengths: impl Iterator<Item = u64>,
) -> Result<()> {
    let slice_size = slice_size as u64;
    let span = SPAN_BYTES as u64;
    let mut limit = MAX_WORK_ITEMS as u64;
    for len in lengths {
        let reads = if slice_size <= span {
            len.div_ceil(span / slice_size * slice_size)
        } else {
            (len / slice_size) * slice_size.div_ceil(span) + (len % slice_size).div_ceil(span)
        };
        limit = limit
            .checked_sub(reads)
            .ok_or_else(|| unavailable("source hashing exceeds 524288 read tasks"))?;
    }
    Ok(())
}

fn read_tasks(inputs: &[Source<'_>], slice_size: usize) -> Result<Vec<ReadTask>> {
    let mut tasks = Vec::new();
    for (input, file) in inputs.iter().enumerate() {
        push_range(&mut tasks, input, file, 0, file.len, slice_size)?;
    }
    Ok(tasks)
}

/// Queue the reads for bytes `start..end` of `file`, where `start` is a
/// slice boundary.
fn push_range(
    tasks: &mut Vec<ReadTask>,
    input: usize,
    file: &Source<'_>,
    start: u64,
    end: u64,
    slice_size: usize,
) -> Result<()> {
    let slices_per_task = (SPAN_BYTES / slice_size).max(1);
    let group_bytes = (slices_per_task * slice_size) as u64;
    let mut offset = start;
    while offset < end {
        let bytes = (end - offset).min(group_bytes) as usize;
        let spans = bytes.div_ceil(SPAN_BYTES);
        if tasks.len() + spans > MAX_WORK_ITEMS {
            return Err(unavailable("source hashing exceeds 524288 read tasks"));
        }
        if spans > 1 {
            for span_offset in (0..bytes).step_by(SPAN_BYTES) {
                tasks.push(ReadTask {
                    input,
                    offset: offset + span_offset as u64,
                    len: SPAN_BYTES.min(bytes - span_offset),
                    value_count: 1,
                    // Tree-layout spans sit at their file offset.
                    subtree_offset: Some(
                        span_offset as u64 + if file.tree_root.is_some() { offset } else { 0 },
                    ),
                });
            }
        } else {
            tasks.push(ReadTask {
                input,
                offset,
                len: bytes,
                value_count: bytes.div_ceil(slice_size),
                subtree_offset: None,
            });
        }
        offset += bytes as u64;
    }
    Ok(())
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

fn calculate_values(
    tasks: &[ReadTask],
    inputs: &[Source<'_>],
    slice_size: usize,
    cancel: Option<&CancellationToken>,
) -> Result<Vec<Digest>> {
    let Some(buffer_bytes) = tasks.iter().map(|task| task.len).max() else {
        return Ok(Vec::new());
    };
    let worker_count = thread_limit()
        .min(MAX_HASH_WORKERS)
        .min(tasks.len())
        .min(BUFFER_BUDGET / buffer_bytes);
    let mut values = vec![[0; 32]; tasks.iter().map(|task| task.value_count).sum()];
    let mut remaining = values.as_mut_slice();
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
        let mut buf = vec![0; buffer_bytes];
        loop {
            if cancel.is_some_and(CancellationToken::is_cancelled) {
                return Err(Par2Error::Cancelled);
            }
            let Some((task, target)) = queue.lock().unwrap().next() else {
                return Ok(());
            };
            let data = &mut buf[..task.len];
            read_exact_file_at(inputs[task.input].file, data, task.offset)?;
            if let Some(offset) = task.subtree_offset {
                target[0] = blake3::Hasher::new()
                    .set_input_offset(offset)
                    .update(data)
                    .finalize_non_root();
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
    if worker_count == 1 {
        run_worker()?;
    } else {
        (0..worker_count)
            .into_par_iter()
            .try_for_each(|_| run_worker())?;
    }
    Ok(values)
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

fn assemble_slices(inputs: &[Source<'_>], slice_size: usize, values: &[Digest]) -> Vec<Digest> {
    let mut offset = 0;
    let mut hashes = Vec::new();
    for input in inputs {
        let mut remaining = input.len;
        while remaining > 0 {
            let len = remaining.min(slice_size as u64) as usize;
            let spans = len.div_ceil(SPAN_BYTES);
            hashes.push(slice_from_spans(input, &values[offset..offset + spans]));
            offset += spans;
            remaining -= len as u64;
        }
    }
    debug_assert_eq!(offset, values.len());
    hashes
}

/// One slice's digest from the values of its spans.
fn slice_from_spans(input: &Source<'_>, spans: &[Digest]) -> Digest {
    if let [only] = spans {
        *only
    } else if input.tree_root == Some(false) {
        subtree_cv(spans)
    } else {
        let (left, right) = children(spans);
        *merge_subtrees_root(&left, &right, Mode::Hash).as_bytes()
    }
}

/// Slices one call of [`hash_selected_slices`] can take for `slice_size`.
pub(super) fn selected_slice_limit(slice_size: usize) -> usize {
    MAX_WORK_ITEMS / slice_size.div_ceil(SPAN_BYTES).max(1)
}

/// Digests of the slices of `source` that ascending `indices` name, in that
/// order. Only those slices are read: adjacent ones share reads, and reads
/// and hashing run on the current worker pool.
pub(super) fn hash_selected_slices(
    source: &Source<'_>,
    slice_size: usize,
    indices: &[usize],
    cancel: Option<&CancellationToken>,
) -> Result<Vec<Digest>> {
    let slice = slice_size as u64;
    let mut tasks = Vec::new();
    for run in indices.chunk_by(|a, b| a + 1 == *b) {
        let start = run[0] as u64 * slice;
        let end = ((run[run.len() - 1] as u64 + 1) * slice).min(source.len);
        push_range(&mut tasks, 0, source, start, end, slice_size)?;
    }
    let values = calculate_values(&tasks, std::slice::from_ref(source), slice_size, cancel)?;
    if slice_size <= SPAN_BYTES {
        return Ok(values);
    }
    let mut offset = 0;
    Ok(indices
        .iter()
        .map(|&index| {
            let len = (source.len - index as u64 * slice).min(slice) as usize;
            let spans = len.div_ceil(SPAN_BYTES);
            let hash = slice_from_spans(source, &values[offset..offset + spans]);
            offset += spans;
            hash
        })
        .collect())
}

pub(super) fn hash_files(
    inputs: &[Source<'_>],
    slice_size: usize,
    cancel: Option<&CancellationToken>,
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
    let tasks = read_tasks(inputs, slice_size)?;
    let values = calculate_values(&tasks, inputs, slice_size, cancel)?;
    if slice_size > SPAN_BYTES {
        Ok(assemble_slices(inputs, slice_size, &values))
    } else {
        Ok(values)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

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
                assert_eq!(hash_files(&[source], slice_size, None).unwrap(), expected);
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
            let all = hash_files(std::slice::from_ref(&source), slice_size, None).unwrap();
            let last = all.len() - 1;
            for indices in [vec![0], vec![last], vec![0, 1, last], vec![1, last]] {
                let mut indices = indices;
                indices.dedup();
                let expected: Vec<_> = indices.iter().map(|&index| all[index]).collect();
                assert_eq!(
                    hash_selected_slices(&source, slice_size, &indices, None).unwrap(),
                    expected,
                    "slice size {slice_size}, slices {indices:?}"
                );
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
            assert_eq!(hash_files(&inputs, slice, None).unwrap(), expected);
        }
    }
}
