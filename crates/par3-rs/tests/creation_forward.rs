//! Sets made in one pass from readers that can be read once: the bytes are
//! those the same files make by path, whatever the readers return and however
//! little memory the encode has, and a set that cannot be made touches none
//! of them.
mod common;

use par3_rs::creation::{
    CarrierSink, CreationCodec, CreationInput, CreationOptions, CreationPlan, CreationScratch,
};
use par3_rs::runtime::{CancellationToken, EngineError, EngineResult, MemoryBudget};
use par3_rs::source::SourceId;
use std::io::{self, Read};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

fn pattern(seed: usize, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i.wrapping_mul(131) ^ (i >> 8).wrapping_mul(29 + seed) ^ seed) as u8)
        .collect()
}

fn sized(lengths: &[usize]) -> Vec<Vec<u8>> {
    lengths
        .iter()
        .enumerate()
        .map(|(seed, &len)| pattern(seed, len))
        .collect()
}

fn options(block_size: u64, codec: CreationCodec, recovery_count: u64) -> CreationOptions {
    CreationOptions {
        block_size,
        codec,
        recovery_count,
        ..CreationOptions::default()
    }
}

#[derive(Default)]
struct Sink {
    set: Vec<(String, Vec<u8>)>,
}

impl CarrierSink for Sink {
    fn begin(&mut self, name: &str, _: u64) -> EngineResult<()> {
        self.set.push((name.to_owned(), Vec::new()));
        Ok(())
    }
    fn write(&mut self, bytes: &[u8]) -> EngineResult<()> {
        self.set.last_mut().unwrap().1.extend_from_slice(bytes);
        Ok(())
    }
    fn finish(&mut self) -> EngineResult<()> {
        Ok(())
    }
}

fn written(plan: &CreationPlan) -> Vec<(String, Vec<u8>)> {
    let mut sink = Sink::default();
    plan.write_carriers("set", &mut sink, CreationScratch::Memory)
        .unwrap();
    sink.set
}

/// The least budget the plan says its set can be made in.
fn stated(plan: &CreationPlan) -> usize {
    plan.memory_requirements_to("set", CreationScratch::Memory)
        .unwrap()
        .minimum_bytes
}

fn name(index: usize) -> String {
    format!("{index:03}.bin")
}

fn positioned(files: &[Vec<u8>]) -> Vec<CreationInput> {
    files
        .iter()
        .enumerate()
        .map(|(index, bytes)| CreationInput::positioned(name(index), bytes.clone()))
        .collect()
}

/// What the readers of a set were asked for.
#[derive(Default)]
struct Asked {
    reads: AtomicUsize,
    given: AtomicU64,
    /// Files in the order each was first read.
    order: Mutex<Vec<usize>>,
}

/// A stream of `bytes` that gives at most `most` at a time, an interruption
/// first if asked, and holds the engine to one read past the end, of a byte.
struct Stream {
    index: usize,
    bytes: Vec<u8>,
    at: usize,
    most: usize,
    interrupt: bool,
    interrupted: bool,
    ended: bool,
    started: bool,
    asked: Arc<Asked>,
}

impl Read for Stream {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.asked.reads.fetch_add(1, Ordering::Relaxed);
        if !std::mem::replace(&mut self.started, true) {
            self.asked.order.lock().unwrap().push(self.index);
        }
        if self.interrupt && !std::mem::replace(&mut self.interrupted, true) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        self.interrupted = false;
        assert!(!self.ended, "read after its end");
        let left = self.bytes.len() - self.at;
        assert!(out.len() <= left.max(1), "asked for more than was declared");
        if left == 0 {
            self.ended = true;
            return Ok(0);
        }
        // Uneven, so reads end anywhere in a block.
        let take = out.len().min(1 + (self.at * 7 + 3) % self.most);
        out[..take].copy_from_slice(&self.bytes[self.at..self.at + take]);
        self.at += take;
        self.asked.given.fetch_add(take as u64, Ordering::Relaxed);
        Ok(take)
    }
}

fn streams(
    files: &[Vec<u8>],
    most: usize,
    interrupt: bool,
    asked: &Arc<Asked>,
) -> Vec<CreationInput> {
    files
        .iter()
        .enumerate()
        .map(|(index, bytes)| {
            let stream = Stream {
                index,
                bytes: bytes.clone(),
                at: 0,
                most,
                interrupt,
                interrupted: false,
                ended: false,
                started: false,
                asked: Arc::clone(asked),
            };
            CreationInput::forward(name(index), bytes.len() as u64, stream)
        })
        .collect()
}

fn total(files: &[Vec<u8>]) -> u64 {
    files.iter().map(|bytes| bytes.len() as u64).sum()
}

/// Short tails that fill up blocks opened long before by longer ones, with
/// full blocks between: their FFT chunks are transformed before they are
/// whole. Tails end inside 16-bit symbols.
fn reopening(block: usize) -> Vec<Vec<u8>> {
    let mut lengths = Vec::new();
    for n in 0..12 {
        lengths.push(block * (3 + n % 5) + block * 3 / 5 + 1 + n);
    }
    for n in 0..12 {
        lengths.push(block * (2 + n % 7) + block / 5 + 2 * n + 1);
    }
    lengths.push(0);
    lengths.push(block * 9);
    for n in 0..9 {
        lengths.push(block / 7 + 41 + n);
    }
    sized(&lengths)
}

/// Every field, window count and cohort count, over blocks completed out of
/// order, with one worker and several and with the least memory and plenty.
#[test]
fn one_pass_writes_the_set_two_passes_do() {
    let fft = |capacity_log2, cohorts: u64| CreationCodec::Fft {
        capacity_log2,
        interleave: cohorts - 1,
    };
    let cases = [
        // Under and over the 256 indices an 8-bit field holds.
        (1024, CreationCodec::Cauchy, 11, 0),
        (1024, CreationCodec::Cauchy, 9, 3),
        (1024, CreationCodec::Cauchy, 130, 0),
        (1024, CreationCodec::FftAuto, 13, 0),
        (1024, fft(0, 1), 1, 0),
        (1024, fft(0, 3), 3, 0),
        (1024, fft(1, 1), 2, 0),
        (1024, fft(3, 1), 5, 2),
        (1024, fft(3, 3), 12, 3),
        (1024, fft(4, 4), 24, 0),
        (1024, fft(8, 1), 200, 0),
        (1024, fft(9, 1), 300, 0),
        (20 << 10, CreationCodec::Cauchy, 5, 0),
        // Folded in two unequal parts, whose tails end inside symbols.
        (17_002, CreationCodec::Cauchy, 130, 0),
        (20 << 10, fft(3, 2), 6, 0),
        (20 << 10, fft(8, 1), 5, 0),
    ];
    for (block, codec, recovery, first) in cases {
        let files = reopening(block);
        for workers in [1, 4] {
            let label = format!("{block}, {codec:?}, {recovery} from {first}, {workers} workers");
            let options = |memory: Option<usize>| {
                let mut options = options(block as u64, codec, recovery);
                options.first_recovery = first;
                options.execution.workers = workers;
                if let Some(memory) = memory {
                    options.execution.memory = MemoryBudget::new(memory);
                }
                options
            };
            let two = CreationPlan::from_inputs(positioned(&files), options(None)).unwrap();
            let expected = written(&two);

            let asked = Arc::new(Asked::default());
            let one =
                CreationPlan::from_inputs(streams(&files, 5000, false, &asked), options(None))
                    .unwrap();
            assert_eq!(
                asked.given.load(Ordering::Relaxed),
                total(&files),
                "{label}"
            );
            assert_eq!(
                one.requirements().output_sizes,
                two.requirements().output_sizes,
                "{label}"
            );
            assert!(written(&one) == expected, "{label}");
            assert!(written(&one) == expected, "{label}: again");

            let least = stated(&one);
            let asked = Arc::new(Asked::default());
            let tight = CreationPlan::from_inputs(
                streams(&files, 5000, false, &asked),
                options(Some(least)),
            )
            .unwrap_or_else(|error| panic!("{label}: {least} bytes: {error:?}"));
            assert!(written(&tight) == expected, "{label}: {least} bytes");
            let unread = Arc::new(Asked::default());
            let error = CreationPlan::from_inputs(
                streams(&files, 5000, false, &unread),
                options(Some(least - 1)),
            )
            .err()
            .unwrap_or_else(|| panic!("{label}: made in less than {least} bytes"));
            assert!(
                matches!(error, EngineError::ResourceLimit(_)),
                "{label}: {error:?}"
            );
            assert_eq!(unread.reads.load(Ordering::Relaxed), 0, "{label}");
            assert_eq!(
                asked.given.load(Ordering::Relaxed),
                total(&files),
                "{label}"
            );
        }
    }
}

/// At any budget the set is either written or refused with no reader touched.
#[test]
fn a_budget_that_is_too_small_is_refused_unread() {
    let files = reopening(1024);
    for codec in [
        CreationCodec::Cauchy,
        CreationCodec::FftAuto,
        CreationCodec::Fft {
            capacity_log2: 3,
            interleave: 2,
        },
    ] {
        let options = |memory| {
            let mut options = options(1024, codec, 9);
            options.execution.workers = 2;
            options.execution.memory = MemoryBudget::new(memory);
            options
        };
        let expected =
            written(&CreationPlan::from_inputs(positioned(&files), options(64 << 20)).unwrap());
        let least =
            stated(&CreationPlan::from_inputs(positioned(&files), options(64 << 20)).unwrap());
        let (mut made, mut refused) = (0, 0);
        for memory in (0..200).map(|step| least / 2 + step * 4099) {
            let asked = Arc::new(Asked::default());
            match CreationPlan::from_inputs(streams(&files, 5000, false, &asked), options(memory)) {
                Ok(plan) => {
                    assert!(written(&plan) == expected, "{codec:?}: {memory} bytes");
                    made += 1;
                }
                Err(error) => {
                    assert!(
                        matches!(error, EngineError::ResourceLimit(_)),
                        "{codec:?}: {memory} bytes: {error:?}"
                    );
                    assert_eq!(
                        asked.reads.load(Ordering::Relaxed),
                        0,
                        "{codec:?}: {memory} bytes"
                    );
                    refused += 1;
                }
            }
        }
        assert!(made != 0 && refused != 0, "{codec:?}: {made} {refused}");
    }
}

/// Readers may give a byte at a time, uneven runs and interruptions. Each
/// byte is read once, and one more is asked for after the last.
#[test]
fn readers_are_read_once_whatever_they_return() {
    let files = sized(&[4096 * 3 + 900, 0, 700, 4096 * 2 + 1100, 4096, 41, 39]);
    for codec in [CreationCodec::Cauchy, CreationCodec::FftAuto] {
        for recovery in [0, 3] {
            let options = || options(4096, codec, recovery);
            let expected =
                written(&CreationPlan::from_inputs(positioned(&files), options()).unwrap());
            for (most, interrupt) in [(1, false), (613, false), (1, true), (usize::MAX, true)] {
                let label = format!("{codec:?} {recovery} {most} {interrupt}");
                let asked = Arc::new(Asked::default());
                let plan =
                    CreationPlan::from_inputs(streams(&files, most, interrupt, &asked), options())
                        .unwrap();
                assert_eq!(
                    asked.given.load(Ordering::Relaxed),
                    total(&files),
                    "{label}"
                );
                // The longest tail first, then the longest file, then by name.
                assert_eq!(
                    *asked.order.lock().unwrap(),
                    [3, 0, 2, 5, 6, 4, 1],
                    "{label}"
                );
                assert!(written(&plan) == expected, "{label}");
            }
        }
    }
}

/// Files large enough that several workers hash and encode them, forward and
/// beside others.
#[test]
fn large_streams_are_encoded_by_several_workers() {
    let files = sized(&[(9 << 20) + 12345, (1 << 20) + 77, 8 << 20]);
    for (block, codec, recovery) in [
        (256 << 10, CreationCodec::Cauchy, 4),
        (256 << 10, CreationCodec::FftAuto, 9),
        (100_000, CreationCodec::Cauchy, 3),
    ] {
        let options = || {
            let mut options = options(block, codec, recovery);
            options.execution.workers = 4;
            options.execution.memory = MemoryBudget::new(512 << 20);
            options
        };
        let expected = written(&CreationPlan::from_inputs(positioned(&files), options()).unwrap());
        let asked = Arc::new(Asked::default());
        let plan =
            CreationPlan::from_inputs(streams(&files, 1 << 30, false, &asked), options()).unwrap();
        assert!(written(&plan) == expected, "{block} {codec:?}");
        for once in [0, 1] {
            let mut inputs = positioned(&files);
            let mut forward = streams(&files, 1 << 30, false, &asked);
            inputs[once] = forward.swap_remove(once);
            let plan = CreationPlan::from_inputs(inputs, options()).unwrap();
            assert!(written(&plan) == expected, "{block} {codec:?} {once}");
        }
    }
}

/// A reader that ends early or has a byte too many names itself.
#[test]
fn a_wrong_length_is_refused() {
    for codec in [CreationCodec::Cauchy, CreationCodec::FftAuto] {
        for recovery in [0, 2] {
            let build = |declared: u64, held: usize| {
                CreationPlan::from_inputs(
                    vec![
                        CreationInput::positioned("a", pattern(1, 5000)),
                        CreationInput::forward("b", declared, io::Cursor::new(pattern(2, held))),
                    ],
                    options(4096, codec, recovery),
                )
                .err()
                .unwrap()
            };
            for (declared, held) in [
                (1, 0),
                (10_000, 0),
                (10_000, 1),
                (10_000, 4096),
                (10_000, 6000),
                (10_000, 9_999),
                (9 << 20, (9 << 20) - 1),
                (9 << 20, (8 << 20) + 5),
            ] {
                let error = build(declared, held);
                assert!(
                    matches!(
                        error,
                        EngineError::ForwardSourceEnded {
                            source_id: SourceId(1),
                            declared: said,
                            read,
                        } if said == declared && read == held as u64
                    ),
                    "{declared} {held}: {error:?}"
                );
            }
            for (declared, held) in [
                (0, 1),
                (100, 101),
                (4096, 4097),
                (6000, 9000),
                (9 << 20, (9 << 20) + 1),
            ] {
                let error = build(declared, held);
                assert!(
                    matches!(
                        error,
                        EngineError::ForwardSourceRanLong {
                            source_id: SourceId(1),
                            declared: said,
                        } if said == declared
                    ),
                    "{declared} {held}: {error:?}"
                );
            }
        }
    }
}

/// Acts when it is first read, then reads on.
struct Acting<F>(Option<F>, io::Cursor<Vec<u8>>);

impl<F: FnOnce() -> io::Result<()>> Read for Acting<F> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if let Some(act) = self.0.take() {
            act()?;
        }
        self.1.read(out)
    }
}

/// The reader's own failure and a cancellation end the build as they are.
#[test]
fn a_failed_or_cancelled_read_ends_the_build() {
    let bytes = pattern(3, 9000);
    let build = |act: Box<dyn FnOnce() -> io::Result<()> + Send>, cancel: CancellationToken| {
        let mut options = options(4096, CreationCodec::FftAuto, 2);
        options.execution.cancel = cancel;
        CreationPlan::from_inputs(
            vec![CreationInput::forward(
                "a",
                9000,
                Acting(Some(act), io::Cursor::new(bytes.clone())),
            )],
            options,
        )
        .err()
        .unwrap()
    };
    let error = build(
        Box::new(|| Err(io::ErrorKind::ConnectionReset.into())),
        CancellationToken::default(),
    );
    assert!(
        matches!(&error, EngineError::Io(error) if error.kind() == io::ErrorKind::ConnectionReset),
        "{error:?}"
    );
    let cancel = CancellationToken::default();
    let own = cancel.clone();
    let error = build(
        Box::new(move || {
            own.cancel();
            Ok(())
        }),
        cancel,
    );
    assert!(matches!(error, EngineError::Cancelled), "{error:?}");
}

/// A file beside a stream is read once, when the plan is built, and must
/// still be that file when the plan is executed.
#[test]
fn a_file_beside_a_stream_must_not_change() {
    let tree = common::TempTree::new("forward-changed");
    let path = tree.write("a.bin", &pattern(1, 9000));
    let plan = CreationPlan::from_inputs(
        vec![
            CreationInput::path("a.bin", &path),
            CreationInput::forward("b.bin", 5000, io::Cursor::new(pattern(2, 5000))),
        ],
        options(4096, CreationCodec::FftAuto, 2),
    )
    .unwrap();
    written(&plan);
    std::fs::write(&path, pattern(1, 9001)).unwrap();
    let error = plan
        .write_carriers("set", &mut Sink::default(), CreationScratch::Memory)
        .unwrap_err();
    assert!(
        matches!(error, EngineError::SourceChanged(SourceId(0))),
        "{error:?}"
    );
}

/// The recovery data a plan holds is part of what it states and gives back.
#[test]
fn held_recovery_data_is_charged_until_the_plan_is_dropped() {
    let options = options(4096, CreationCodec::Cauchy, 6);
    let memory = options.execution.memory.clone();
    let before = memory.available();
    let plan = CreationPlan::from_inputs(
        vec![CreationInput::forward(
            "a",
            50_000,
            io::Cursor::new(pattern(4, 50_000)),
        )],
        options,
    )
    .unwrap();
    let held = plan
        .memory_requirements_to("set", CreationScratch::Memory)
        .unwrap()
        .retained_bytes;
    assert!(held >= 6 * 4096);
    assert!(before - memory.available() >= 6 * 4096);
    drop(plan);
    assert_eq!(memory.available(), before);
}
