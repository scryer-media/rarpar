//! The overlapped copy of a large stored member, on two threads.
//!
//! One thread reads the member's spans, the calling thread writes them, and
//! the work between the two (the checksum, and the decryption of an encrypted
//! member) has no thread of its own. Whichever of the two would otherwise wait
//! for the other does it: the writer when it reaches a span that is not
//! finished yet, the reader when it is a full queue ahead. So the copy settles
//! on the split that suits the source and the output, a fast output leaving
//! the work to the writer and a slow one to the reader, and a span changes
//! threads once.

use std::collections::VecDeque;
use std::io::Write;
use std::ops::ControlFlow;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

use crate::error::{RarError, RarResult};
use crate::hash_pipeline::resized_buffer;

/// Spans the reader may queue ahead of the writer. Two keep both kernel copies
/// busy; more only adds resident buffers. With the span being read and the one
/// being written, a copy holds two more than this.
pub(super) const STORE_READ_AHEAD_CHUNKS: usize = 2;

/// The work between reading a span and writing it, done span by span in stream
/// order, on either thread.
pub(super) trait FinishSpan {
    /// What the reading side returns.
    type Read;

    /// Turns `span` into the bytes to write, which may be none. `Break` ends
    /// the copy with that result once they are written.
    fn finish(&mut self, span: &mut Vec<u8>) -> ControlFlow<RarResult<u64>>;

    /// The copy's result when the input ended before any `Break`.
    fn end(self, read: Self::Read) -> RarResult<u64>;
}

enum Span {
    Read(Vec<u8>),
    /// The reader is finishing it.
    Finishing,
    Finished(Vec<u8>),
}

struct State<F> {
    /// Oldest first: finished spans, then at most one being finished, then
    /// spans as they were read.
    spans: VecDeque<Span>,
    /// Taken by the thread that is finishing a span.
    finish: Option<F>,
    free: Vec<Vec<u8>>,
    /// Set by a `Break`. The spans still queued then are the last to write.
    stopped: Option<RarResult<u64>>,
    reader_done: bool,
    writer_done: bool,
    reader_waits: bool,
    writer_waits: bool,
}

/// The spans on their way from the reader to the writer.
pub(super) struct StoreSpans<F> {
    state: Mutex<State<F>>,
    reader_wake: Condvar,
    writer_wake: Condvar,
}

impl<F> StoreSpans<F> {
    fn new(finish: F) -> Self {
        Self {
            state: Mutex::new(State {
                spans: VecDeque::with_capacity(STORE_READ_AHEAD_CHUNKS),
                finish: Some(finish),
                free: Vec::new(),
                stopped: None,
                reader_done: false,
                writer_done: false,
                reader_waits: false,
                writer_waits: false,
            }),
            reader_wake: Condvar::new(),
            writer_wake: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State<F>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Release the state and wake the reader if it waits.
    fn unlock_waking_reader(&self, mut state: MutexGuard<'_, State<F>>) {
        let waits = std::mem::take(&mut state.reader_waits);
        drop(state);
        if waits {
            self.reader_wake.notify_one();
        }
    }

    /// Release the state and wake the writer if it waits.
    fn unlock_waking_writer(&self, mut state: MutexGuard<'_, State<F>>) {
        let waits = std::mem::take(&mut state.writer_waits);
        drop(state);
        if waits {
            self.writer_wake.notify_one();
        }
    }

    /// A buffer of exactly `len` bytes, the last one written if there is one.
    pub(super) fn take_buffer(&self, len: usize) -> Vec<u8> {
        let buffer = self.lock().free.pop();
        resized_buffer(buffer.unwrap_or_default(), len)
    }

    /// Reader side: queue the next span, finishing earlier ones while the
    /// queue is full. Returns false once the copy has ended.
    pub(super) fn push(&self, span: Vec<u8>) -> bool
    where
        F: FinishSpan,
    {
        loop {
            let mut state = self.lock();
            if state.stopped.is_some() || state.writer_done {
                return false;
            }
            if state.spans.len() < STORE_READ_AHEAD_CHUNKS {
                state.spans.push_back(Span::Read(span));
                let full = state.spans.len() == STORE_READ_AHEAD_CHUNKS;
                self.unlock_waking_writer(state);
                if full {
                    // The writer is behind, and this span is still in cache.
                    self.finish_oldest();
                }
                return true;
            }
            drop(state);
            if self.finish_oldest() {
                continue;
            }
            let mut state = self.lock();
            // The writer may have moved on since the state was looked at.
            if state.spans.len() == STORE_READ_AHEAD_CHUNKS
                && state.stopped.is_none()
                && !state.writer_done
                && !state.can_finish()
            {
                state.reader_waits = true;
                state = self
                    .reader_wake
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner);
                state.reader_waits = false;
            }
        }
    }

    /// Reader side: finish the oldest span that is only read, unless there is
    /// none or the writer is finishing the one before it.
    fn finish_oldest(&self) -> bool
    where
        F: FinishSpan,
    {
        let mut guard = self.lock();
        let state = &mut *guard;
        let Some(slot) = state
            .spans
            .iter_mut()
            .find(|span| matches!(span, Span::Read(_)))
        else {
            return false;
        };
        let Some(mut finish) = state.finish.take() else {
            return false;
        };
        let Span::Read(mut bytes) = std::mem::replace(slot, Span::Finishing) else {
            unreachable!("the slot was just found to hold a read span");
        };
        drop(guard);

        let flow = finish.finish(&mut bytes);

        let mut state = self.lock();
        state.finish = Some(finish);
        // The writer may have taken spans before this one, or be gone.
        if let Some(index) = state
            .spans
            .iter()
            .position(|span| matches!(span, Span::Finishing))
        {
            state.spans[index] = Span::Finished(bytes);
            if let ControlFlow::Break(result) = flow {
                state.spans.truncate(index + 1);
                state.stopped = Some(result);
            }
        }
        self.unlock_waking_writer(state);
        true
    }

    /// Writer side: the next span to write, finished here if the reader has
    /// not done so. `written` is the buffer of the span before it.
    fn next(&self, written: Option<Vec<u8>>) -> Option<Vec<u8>>
    where
        F: FinishSpan,
    {
        let mut state = self.lock();
        state.free.extend(written);
        let (mut bytes, finished) = loop {
            match state.spans.front() {
                Some(Span::Finished(_) | Span::Read(_)) => match state.spans.pop_front() {
                    Some(Span::Finished(bytes)) => break (bytes, true),
                    Some(Span::Read(bytes)) => break (bytes, false),
                    _ => unreachable!("the front span was just looked at"),
                },
                None if state.stopped.is_some() => return None,
                // A reader that is done finishes nothing more: it panicked if
                // it left a span, and joining it says so.
                _ if state.reader_done => return None,
                _ => {
                    state.writer_waits = true;
                    state = self
                        .writer_wake
                        .wait(state)
                        .unwrap_or_else(PoisonError::into_inner);
                    state.writer_waits = false;
                }
            }
        };
        if finished {
            self.unlock_waking_reader(state);
            return Some(bytes);
        }

        // Every span before this one is finished, so nobody else holds this.
        let mut finish = state.finish.take()?;
        self.unlock_waking_reader(state);
        let flow = finish.finish(&mut bytes);
        let mut state = self.lock();
        state.finish = Some(finish);
        if let ControlFlow::Break(result) = flow {
            state.spans.clear();
            state.stopped = Some(result);
        }
        if state.can_finish() || state.stopped.is_some() {
            self.unlock_waking_reader(state);
        }
        Some(bytes)
    }

    fn write_to<W>(&self, writer: &mut W) -> RarResult<()>
    where
        F: FinishSpan,
        W: Write + ?Sized,
    {
        // Lets the reader go when the copy ends here, also by a panic.
        let _done = WriterDone(self);
        let mut written = None;
        while let Some(span) = self.next(written.take()) {
            if !span.is_empty() {
                writer.write_all(&span).map_err(RarError::from)?;
            }
            written = Some(span);
        }
        Ok(())
    }
}

impl<F> State<F> {
    /// Whether a span waits to be finished and no thread is finishing one.
    fn can_finish(&self) -> bool {
        self.finish.is_some() && self.spans.iter().any(|span| matches!(span, Span::Read(_)))
    }
}

struct ReaderDone<'a, F>(&'a StoreSpans<F>);

impl<F> Drop for ReaderDone<'_, F> {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        state.reader_done = true;
        self.0.unlock_waking_writer(state);
    }
}

struct WriterDone<'a, F>(&'a StoreSpans<F>);

impl<F> Drop for WriterDone<'_, F> {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        state.writer_done = true;
        state.spans.clear();
        self.0.unlock_waking_reader(state);
    }
}

/// Copy a stored member: `read` runs on a scoped thread and pushes the spans
/// it reads in order, the calling thread writes them, and `finish` runs on
/// each in between. A write error is returned before any other, a `Break` of
/// `finish` before what `read` returned, and both only after every span before
/// them is written.
pub(super) fn copy_overlapped<F, W>(
    read: impl FnOnce(&StoreSpans<F>) -> F::Read + Send,
    finish: F,
    writer: &mut W,
) -> RarResult<u64>
where
    F: FinishSpan + Send,
    F::Read: Send,
    W: Write + ?Sized,
{
    let spans = StoreSpans::new(finish);
    #[cfg(test)]
    crate::hash_pipeline::test_policy::count_reader();
    let read = std::thread::scope(|scope| {
        let spans = &spans;
        let reader = std::thread::Builder::new()
            .name("weaver-rar-read".into())
            .spawn_scoped(scope, move || {
                let _done = ReaderDone(spans);
                let result = read(spans);
                while spans.finish_oldest() {}
                result
            })
            .map_err(RarError::from)?;
        let written = spans.write_to(writer);
        let read = reader
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        written.map(|()| read)
    })?;

    let state = spans
        .state
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner);
    match (state.stopped, state.finish) {
        (Some(result), _) => result,
        (None, Some(finish)) => finish.end(read),
        (None, None) => Err(RarError::internal("store copy lost its checksum state")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::thread::ThreadId;

    /// Reports the first byte of each span it finishes, inverts that byte, and
    /// breaks after `stop_after` spans.
    struct Recorder {
        seen: mpsc::Sender<(u8, ThreadId)>,
        stop_after: usize,
        finished: usize,
    }

    impl FinishSpan for Recorder {
        type Read = RarResult<u64>;

        fn finish(&mut self, span: &mut Vec<u8>) -> ControlFlow<RarResult<u64>> {
            let _ = self.seen.send((span[0], std::thread::current().id()));
            span[0] ^= 0xFF;
            self.finished += 1;
            if self.finished == self.stop_after {
                return ControlFlow::Break(Ok(self.stop_after as u64));
            }
            ControlFlow::Continue(())
        }

        fn end(self, read: RarResult<u64>) -> RarResult<u64> {
            read
        }
    }

    fn recorder(stop_after: usize) -> (Recorder, mpsc::Receiver<(u8, ThreadId)>) {
        let (seen, reports) = mpsc::channel();
        let recorder = Recorder {
            seen,
            stop_after,
            finished: 0,
        };
        (recorder, reports)
    }

    fn push_numbers(spans: &StoreSpans<Recorder>, count: u8) -> RarResult<u64> {
        for number in 0..count {
            let mut span = spans.take_buffer(3);
            span.fill(number);
            if !spans.push(span) {
                return Err(RarError::internal("stopped"));
            }
        }
        Ok(u64::from(count))
    }

    fn numbers_written(count: u8) -> Vec<u8> {
        (0..count).flat_map(|n| [n ^ 0xFF, n, n]).collect()
    }

    /// While the writer is held up in its first write, the reader finishes
    /// spans instead of waiting for it.
    #[test]
    fn store_reader_ahead_of_a_slow_writer_finishes_spans() {
        struct SlowWriter {
            reports: mpsc::Receiver<(u8, ThreadId)>,
            held_up: bool,
            output: Vec<u8>,
        }
        impl Write for SlowWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                let caller = std::thread::current().id();
                while !self.held_up {
                    let (_, thread) = self
                        .reports
                        .recv_timeout(std::time::Duration::from_secs(60))
                        .expect("the reader finishes a span");
                    self.held_up = thread != caller;
                }
                self.output.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let (finish, reports) = recorder(usize::MAX);
        let mut writer = SlowWriter {
            reports,
            held_up: false,
            output: Vec::new(),
        };
        let copied = copy_overlapped(|spans| push_numbers(spans, 12), finish, &mut writer);
        assert_eq!(copied.expect("copy"), 12);
        assert_eq!(writer.output, numbers_written(12));
    }

    /// A `Break` writes its own span and nothing after it, whichever thread
    /// it happened on, and wins over what the reader returned.
    #[test]
    fn store_copy_break_ends_the_copy_after_its_span() {
        for stop_after in 1..=8u8 {
            let (finish, reports) = recorder(usize::from(stop_after));
            let mut output = Vec::new();
            let copied = copy_overlapped(|spans| push_numbers(spans, 40), finish, &mut output);
            assert_eq!(copied.expect("copy"), u64::from(stop_after));
            assert_eq!(output, numbers_written(stop_after));
            let seen: Vec<u8> = reports.iter().map(|(number, _)| number).collect();
            assert_eq!(seen, (0..stop_after).collect::<Vec<_>>());
        }
    }

    /// The reader's result arrives after every span it pushed is written.
    #[test]
    fn store_copy_read_error_comes_after_the_spans_before_it() {
        let (finish, _reports) = recorder(usize::MAX);
        let mut output = Vec::new();
        let err = copy_overlapped(
            |spans| {
                push_numbers(spans, 9)?;
                Err(RarError::internal("scripted read failure"))
            },
            finish,
            &mut output,
        )
        .expect_err("read error");
        assert!(err.to_string().contains("scripted read failure"), "{err}");
        assert_eq!(output, numbers_written(9));
    }

    /// A panic in the reading or the finishing reaches the caller, and leaves
    /// neither thread waiting for the other.
    #[test]
    fn store_copy_panics_reach_the_caller() {
        struct Panics;
        impl FinishSpan for Panics {
            type Read = ();

            fn finish(&mut self, _: &mut Vec<u8>) -> ControlFlow<RarResult<u64>> {
                std::panic::resume_unwind(Box::new("scripted panic"))
            }
            fn end(self, (): ()) -> RarResult<u64> {
                Ok(0)
            }
        }

        let caught = std::panic::catch_unwind(|| {
            copy_overlapped(
                |spans| while spans.push(vec![1; 4]) {},
                Panics,
                &mut Vec::new(),
            )
        });
        assert!(caught.is_err());

        let caught = std::panic::catch_unwind(|| {
            let (finish, _reports) = recorder(usize::MAX);
            copy_overlapped(
                |spans| {
                    push_numbers(spans, 5)?;
                    std::panic::resume_unwind(Box::new("scripted panic"))
                },
                finish,
                &mut Vec::new(),
            )
        });
        assert!(caught.is_err());
    }
}
