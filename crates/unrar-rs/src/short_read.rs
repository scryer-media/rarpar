//! How a header walk over an incomplete volume image says where it stopped.
//!
//! Two kinds of caller walk a volume's headers. One is about to decode from
//! them and needs the whole volume; for it, a stream that runs out under a
//! header is a damaged archive. The other only reports what the headers say,
//! and is handed a volume that is still arriving: for it the same event is
//! the expected stopping point, and the useful answer is *where* — the first
//! offset the image has to reach before another walk can get further.
//!
//! [`HeaderScan`] tells a walk which caller it serves; [`ShortRead`] is what
//! the second kind gets back, carrying the error the first kind would have
//! raised so that a strict parse over the same bytes still fails exactly as
//! it always has.

use std::io::Seek;

use crate::error::{RarError, RarResult};

/// What the headers a walk produces are for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeaderScan {
    /// The headers feed the decoder. The volume must be whole: a reader with
    /// no known length is refused, a cut inside a header is an error, and a
    /// member declaring more packed bytes than the volume holds is corruption.
    ForDecode,
    /// The headers are reported, never decoded from. A volume still arriving
    /// is the expected input: the walk stops where the image ends, records a
    /// [`ShortRead`], and returns what it reached. The image may also lack the
    /// data between its headers, so the walk reads no byte it does not use.
    ForFacts,
    /// Strict physical walk ending immediately after this many file headers.
    /// Payload reads remain the decoder's responsibility, through a reader
    /// that waits for missing bytes rather than reporting temporary EOF.
    ThroughFile(std::num::NonZeroUsize),
}

impl HeaderScan {
    /// Out of line, once per file header: inlined into a walk, the compiled
    /// test reads the limit before the variant, and ARM64 Memcheck reports the
    /// bytes the other variants leave unwritten.
    #[inline(never)]
    pub(crate) fn reached_file_limit(self, files: usize) -> bool {
        matches!(self, Self::ThroughFile(limit) if files >= limit.get())
    }
}

/// Where a facts walk ran out of image, and what a decode-bound parse of the
/// same bytes would have raised there.
#[derive(Debug)]
pub(crate) struct ShortRead {
    /// The first offset the walk could not read: a lower bound on what the
    /// image must cover before another walk can make progress.
    pub(crate) at: u64,
    /// The error a [`HeaderScan::ForDecode`] parse raises for the same image.
    /// `None` when the image ended cleanly at a header boundary, which no
    /// parse has ever treated as an error.
    pub(crate) strict_error: Option<RarError>,
}

impl ShortRead {
    /// The image ended exactly between two headers.
    pub(crate) fn at_boundary(at: u64) -> Self {
        Self {
            at,
            strict_error: None,
        }
    }

    /// The image ended inside a header or a member's data area; `strict_error`
    /// is what a decode-bound parse says about that.
    pub(crate) fn truncated(at: u64, strict_error: RarError) -> Self {
        Self {
            at,
            strict_error: Some(strict_error),
        }
    }
}

/// Whether `error` is the reader running dry rather than the archive being
/// wrong. Only meaningful for an error raised by a *stream read*: the header
/// parsers raise [`RarError::TruncatedHeader`] for a fully read header whose
/// fields overrun its declared size too, and that is corruption.
pub(crate) fn is_short_read(error: &RarError) -> bool {
    match error {
        RarError::TruncatedHeader { .. } => true,
        RarError::Io(io) => io.kind() == std::io::ErrorKind::UnexpectedEof,
        _ => false,
    }
}

/// The least an image must grow to before a read that just ran dry could
/// learn anything: one byte past where the reader stopped, or `floor` when
/// that is further along. Either is a lower bound — the reader stopped because
/// the byte at its position was missing.
pub(crate) fn next_needed<R: Seek>(reader: &mut R, floor: u64) -> u64 {
    match reader.stream_position() {
        Ok(position) => floor.max(position.saturating_add(1)),
        Err(_) => floor,
    }
}

/// [`next_needed`] for a read that ran dry inside a header whose size field
/// it read: the header's end, `header_end`, is what the walk needs next, so
/// that is the answer rather than one more byte. A reader that states its
/// length and ends short of the header can never hold it whole: it gets the
/// answer it always got, so a truncated volume reads as it always has.
pub(crate) fn next_needed_in_header<R: Seek>(
    reader: &mut R,
    floor: u64,
    header_end: Option<u64>,
) -> u64 {
    let needed = next_needed(reader, floor);
    let Some(end) = header_end.filter(|end| *end > needed) else {
        return needed;
    };
    match stream_len(reader) {
        Some(len) if end > len => needed,
        _ => end,
    }
}

/// The reader's length, when it states one, with its position kept.
fn stream_len<R: Seek>(reader: &mut R) -> Option<u64> {
    let position = reader.stream_position().ok()?;
    let len = reader.seek(std::io::SeekFrom::End(0)).ok();
    if len.is_some() {
        reader.seek(std::io::SeekFrom::Start(position)).ok()?;
    }
    len
}

/// Under [`HeaderScan::ForFacts`], turn a stream read that ran dry into a
/// recorded [`ShortRead`] and hand back `None` so the walk can stop; under
/// [`HeaderScan::ForDecode`], or for any other error, pass the error through.
///
/// `floor` is the least the next header could occupy from the offset the read
/// started at; see [`next_needed`].
pub(crate) fn absorb_short_read<R: Seek, T>(
    result: RarResult<T>,
    scan: HeaderScan,
    reader: &mut R,
    floor: u64,
    short: &mut Option<ShortRead>,
) -> RarResult<Option<T>> {
    absorb_short_header(result, scan, reader, floor, None, short)
}

/// [`absorb_short_read`] for a read of one header, with where that header
/// ends once its size field was read: see [`next_needed_in_header`].
pub(crate) fn absorb_short_header<R: Seek, T>(
    result: RarResult<T>,
    scan: HeaderScan,
    reader: &mut R,
    floor: u64,
    header_end: Option<u64>,
    short: &mut Option<ShortRead>,
) -> RarResult<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if scan == HeaderScan::ForFacts && is_short_read(&error) => {
            let at = next_needed_in_header(reader, floor, header_end);
            *short = Some(ShortRead::truncated(at, error));
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// Under test, where each header walk on this thread began reading a header:
/// the RAR5 plaintext and `-hp` walks and the RAR4 plaintext and `-hp` walks
/// each note every header start before reading it.
#[cfg(test)]
pub(crate) mod header_reads {
    use std::cell::RefCell;

    thread_local! {
        static STARTS: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
    }

    pub(crate) fn note(at: u64) {
        STARTS.with(|starts| starts.borrow_mut().push(at));
    }

    /// Every header start noted on this thread since the last take.
    pub(crate) fn take() -> Vec<u64> {
        STARTS.with(|starts| std::mem::take(&mut *starts.borrow_mut()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn a_dry_read_is_absorbed_only_for_a_facts_walk() {
        let mut reader = Cursor::new(vec![0u8; 10]);
        reader.set_position(10);
        let dry: RarResult<()> = Err(RarError::TruncatedHeader { offset: 4 });

        let mut short = None;
        let passed = absorb_short_read(dry, HeaderScan::ForFacts, &mut reader, 4 + 6, &mut short)
            .expect("a facts walk absorbs a dry read");
        assert!(passed.is_none());
        let short = short.expect("and records where it ran out");
        assert_eq!(short.at, 11, "one byte past where the reader stopped");
        assert!(matches!(
            short.strict_error,
            Some(RarError::TruncatedHeader { offset: 4 })
        ));

        let mut short = None;
        let dry: RarResult<()> = Err(RarError::TruncatedHeader { offset: 4 });
        let err = absorb_short_read(dry, HeaderScan::ForDecode, &mut reader, 10, &mut short)
            .expect_err("a decode-bound parse keeps the error");
        assert!(matches!(err, RarError::TruncatedHeader { offset: 4 }));
        assert!(short.is_none());
    }

    #[test]
    fn corruption_is_never_a_short_read() {
        let mut reader = Cursor::new(vec![0u8; 10]);
        let mut short = None;
        let corrupt: RarResult<()> = Err(RarError::CorruptArchive {
            detail: "bad".into(),
        });
        assert!(
            absorb_short_read(corrupt, HeaderScan::ForFacts, &mut reader, 0, &mut short).is_err()
        );
        assert!(short.is_none());
        assert!(!is_short_read(&RarError::InvalidSignature));
        assert!(is_short_read(&RarError::Io(std::io::Error::from(
            std::io::ErrorKind::UnexpectedEof
        ))));
        assert!(!is_short_read(&RarError::Io(std::io::Error::from(
            std::io::ErrorKind::PermissionDenied
        ))));
    }

    #[test]
    fn the_floor_wins_when_the_reader_stopped_before_it() {
        let mut reader = Cursor::new(vec![0u8; 10]);
        reader.set_position(3);
        assert_eq!(next_needed(&mut reader, 9), 9);
        reader.set_position(20);
        assert_eq!(next_needed(&mut reader, 9), 21);
    }
}
