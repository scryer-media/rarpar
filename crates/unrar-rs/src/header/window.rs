//! A small read window for the header walks.
//!
//! A header is read in pieces: its checksum, its size field byte by byte, its
//! body. Straight from a file each piece is a system call, and so is every
//! position query between them. [`HeaderWindow`] sits between a walk and the
//! caller's reader, reads a few KiB at a time, and answers those pieces and
//! the position from memory.
//!
//! It is not a general buffered reader. A walk's result includes where it
//! stopped and what stopped it, so the window never decides that a read
//! failed. When it cannot supply all of a read, it puts the caller's reader
//! where the walk stands and repeats the read there directly: the error, the
//! position after it and every quirk of that reader are its own.
//!
//! Reading ahead is only for a volume that is all there. A walk whose reader
//! may lack bytes between the headers asks it for the headers' own bytes and
//! nothing else, because such a reader may wait for whatever it is asked for.

use std::io::{ErrorKind, Read, Result, Seek, SeekFrom};

use crate::error::{RarError, RarResult};
use crate::short_read::HeaderScan;

/// How much a header walk reads at a time. Most headers are under 200 bytes,
/// and what is read past one is wasted when a data area follows it.
const HEADER_WINDOW: usize = 8 * 1024;

/// How much is read at a time from a Quick Open payload, which is all
/// headers.
const QUICK_OPEN_WINDOW: usize = 64 * 1024;

/// A reader for one header walk over `inner`; see the module docs.
///
/// Only [`walk`], [`walk_exact`] and [`scan_window`] make one, and nothing
/// outside the walk may use `inner` until [`Self::settle`] has put it at the
/// walk's position.
pub(crate) struct HeaderWindow<'a, R> {
    inner: &'a mut R,
    /// Whether this walk may read past what it was asked for at all.
    enabled: bool,
    /// Whether `inner` stands at the walk's position and serves it directly:
    /// always when not `enabled`, else from a read the window could not
    /// supply until the next seek.
    direct: bool,
    /// The walk's position. Meaningless while `direct`.
    position: u64,
    /// `buf[head..tail]` holds the bytes from `position` on, and `inner`
    /// stands at the end of them.
    buf: Vec<u8>,
    head: usize,
    tail: usize,
    /// The most to hold at once. Never taken from the archive unclamped.
    capacity: usize,
}

/// Run a header walk over `reader` through a window, leaving `reader` at the
/// position the walk ended at whether it succeeded or not.
///
/// Only a [`HeaderScan::ForDecode`] walk gets a window: its volume must be
/// whole. A [`HeaderScan::ThroughFile`] walk reads a volume still arriving
/// that waits for missing bytes, and promises to need nothing past the last
/// header it was asked for. A [`HeaderScan::ForFacts`] walk may be given a
/// volume that holds its headers and not the data between them.
pub(crate) fn walk<R: Read + Seek, T>(
    reader: &mut R,
    scan: HeaderScan,
    run: impl FnOnce(&mut HeaderWindow<'_, R>) -> RarResult<T>,
) -> RarResult<T> {
    match scan {
        HeaderScan::ForDecode => walk_with(reader, true, run),
        HeaderScan::ForFacts | HeaderScan::ThroughFile(_) => walk_exact(reader, run),
    }
}

/// [`walk`] without a window, whatever the headers are for: `reader` is asked
/// for the bytes the walk uses and no others.
pub(crate) fn walk_exact<R: Read + Seek, T>(
    reader: &mut R,
    run: impl FnOnce(&mut HeaderWindow<'_, R>) -> RarResult<T>,
) -> RarResult<T> {
    walk_with(reader, false, run)
}

fn walk_with<R: Read + Seek, T>(
    reader: &mut R,
    enabled: bool,
    run: impl FnOnce(&mut HeaderWindow<'_, R>) -> RarResult<T>,
) -> RarResult<T> {
    let mut window = HeaderWindow::new(reader, enabled).map_err(RarError::from)?;
    let result = run(&mut window);
    let settled = window.settle();
    let value = result?;
    settled.map_err(RarError::from)?;
    Ok(value)
}

/// A window for a scan whose caller seeks `reader` somewhere absolute
/// afterwards, whatever the scan found.
pub(crate) fn scan_window<R: Read + Seek>(reader: &mut R) -> Result<HeaderWindow<'_, R>> {
    HeaderWindow::new(reader, true)
}

impl<'a, R: Read + Seek> HeaderWindow<'a, R> {
    fn new(inner: &'a mut R, enabled: bool) -> Result<Self> {
        #[cfg(test)]
        let enabled = enabled && testing::capacity() != Some(0);
        let position = if enabled { inner.stream_position()? } else { 0 };
        #[cfg(test)]
        let capacity = testing::capacity().unwrap_or(HEADER_WINDOW);
        #[cfg(not(test))]
        let capacity = HEADER_WINDOW;
        Ok(Self {
            inner,
            enabled,
            direct: !enabled,
            position,
            buf: Vec::new(),
            head: 0,
            tail: 0,
            capacity,
        })
    }

    /// Read a Quick Open payload of `size` bytes, as the archive states it,
    /// in larger pieces.
    pub(crate) fn widen_for_quick_open(&mut self, size: u64) {
        #[cfg(test)]
        if testing::capacity().is_some() {
            return;
        }
        self.capacity = usize::try_from(size)
            .unwrap_or(QUICK_OPEN_WINDOW)
            .clamp(HEADER_WINDOW, QUICK_OPEN_WINDOW);
    }

    /// Undo [`Self::widen_for_quick_open`].
    pub(crate) fn narrow(&mut self) {
        #[cfg(test)]
        if testing::capacity().is_some() {
            return;
        }
        self.capacity = HEADER_WINDOW;
    }

    /// How many bytes from the walk's position on are held, which is how far
    /// `inner` stands past it.
    fn ahead(&self) -> usize {
        self.tail - self.head
    }

    fn discard(&mut self) {
        self.head = 0;
        self.tail = 0;
    }

    /// Put `inner` at the walk's position.
    fn settle(&mut self) -> Result<()> {
        if !self.direct && self.ahead() > 0 {
            self.inner.seek(SeekFrom::Start(self.position))?;
            self.discard();
        }
        Ok(())
    }

    /// Give up on the window until the next seek: the read about to be made
    /// is `inner`'s to answer, from the walk's position. `inner` may have
    /// failed or ended under the window, so where it stands is not assumed.
    fn go_direct(&mut self) -> Result<()> {
        self.inner.seek(SeekFrom::Start(self.position))?;
        self.discard();
        self.direct = true;
        Ok(())
    }

    /// Hold at least `need` bytes, which must not exceed the capacity.
    /// `false` when `inner` ended or failed first.
    fn fill(&mut self, need: usize) -> bool {
        debug_assert!(need <= self.capacity);
        if self.buf.len() < self.capacity {
            self.buf.resize(self.capacity, 0);
        }
        self.buf.copy_within(self.head..self.tail, 0);
        self.tail -= self.head;
        self.head = 0;
        while self.tail < need {
            match self.inner.read(&mut self.buf[self.tail..self.capacity]) {
                Ok(0) => return false,
                Ok(read) => self.tail += read,
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(_) => return false,
            }
        }
        true
    }

    /// Copy held bytes to `out` and move past them.
    fn take_held(&mut self, out: &mut [u8]) {
        out.copy_from_slice(&self.buf[self.head..self.head + out.len()]);
        self.head += out.len();
        self.position += out.len() as u64;
    }

    /// [`Read::read_exact`] from the window, `false` when it has to be
    /// answered by `inner` instead. The walk has not moved then.
    fn read_exact_held(&mut self, out: &mut [u8]) -> bool {
        let held = self.ahead();
        if out.len() <= held || (out.len() <= self.capacity && self.fill(out.len())) {
            self.take_held(out);
            return true;
        }
        if out.len() <= self.capacity {
            return false;
        }
        // Larger than the window: the rest goes straight to the caller.
        let (start, rest) = out.split_at_mut(held);
        start.copy_from_slice(&self.buf[self.head..self.tail]);
        if self.inner.read_exact(rest).is_err() {
            return false;
        }
        self.position += out.len() as u64;
        self.discard();
        true
    }
}

impl<R: Read + Seek> Read for HeaderWindow<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> Result<usize> {
        if self.direct {
            return self.inner.read(out);
        }
        if out.is_empty() {
            return Ok(0);
        }
        if self.ahead() == 0 {
            if out.len() >= self.capacity {
                let read = self.inner.read(out)?;
                self.position += read as u64;
                return Ok(read);
            }
            if !self.fill(1) {
                self.go_direct()?;
                return self.inner.read(out);
            }
        }
        let read = out.len().min(self.ahead());
        self.take_held(&mut out[..read]);
        Ok(read)
    }

    fn read_exact(&mut self, out: &mut [u8]) -> Result<()> {
        if !self.direct {
            if self.read_exact_held(out) {
                return Ok(());
            }
            self.go_direct()?;
        }
        self.inner.read_exact(out)
    }
}

impl<R: Read + Seek> Seek for HeaderWindow<'_, R> {
    fn seek(&mut self, to: SeekFrom) -> Result<u64> {
        if self.direct {
            let position = self.inner.seek(to)?;
            // Where `inner` stands is known again.
            self.position = position;
            self.direct = !self.enabled;
            return Ok(position);
        }
        let ahead = self.ahead();
        let target = match to {
            SeekFrom::Start(target) => Some(target),
            SeekFrom::Current(delta) => self.position.checked_add_signed(delta),
            SeekFrom::End(_) => None,
        };
        // Bytes already held are passed over without asking `inner`.
        if let Some(target) = target
            && let Some(skip) = target.checked_sub(self.position)
            && skip <= ahead as u64
        {
            self.head += skip as usize;
            self.position = target;
            return Ok(target);
        }
        let to = match to {
            // `inner` stands `ahead` bytes past where this counts from. The
            // window is far smaller than `i64::MAX`.
            SeekFrom::Current(delta) => SeekFrom::Current(delta.saturating_sub(ahead as i64)),
            other => other,
        };
        let position = self.inner.seek(to)?;
        self.position = position;
        self.discard();
        Ok(position)
    }

    fn stream_position(&mut self) -> Result<u64> {
        if self.direct {
            self.inner.stream_position()
        } else {
            Ok(self.position)
        }
    }
}

/// What the tests of the walks share: a window size to run them under, with
/// none at all standing for the walk as it reads without one, and a reader
/// that counts.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use std::cell::Cell;
    use std::ops::Range;
    use std::sync::{Arc, Mutex};

    thread_local! {
        static CAPACITY: Cell<Option<usize>> = const { Cell::new(None) };
    }

    pub(super) fn capacity() -> Option<usize> {
        CAPACITY.with(Cell::get)
    }

    /// Run `run` with every window on this thread `capacity` bytes, or with
    /// none when `capacity` is 0.
    pub(crate) fn with_capacity<T>(capacity: usize, run: impl FnOnce() -> T) -> T {
        struct Restore(Option<usize>);
        impl Drop for Restore {
            fn drop(&mut self) {
                CAPACITY.with(|cell| cell.set(self.0));
            }
        }
        let _restore = Restore(CAPACITY.with(|cell| cell.replace(Some(capacity))));
        run()
    }

    /// The window sizes the differential tests run: smaller than any header,
    /// about one header, and the real one.
    pub(crate) const CAPACITIES: [usize; 4] = [1, 7, 64, HEADER_WINDOW];

    /// A reader over bytes that behaves as a file does and counts the calls
    /// that would be system calls. A position query is a seek.
    pub(crate) struct Probe {
        bytes: Vec<u8>,
        position: u64,
        /// The most one read returns.
        pub(crate) chunk: usize,
        /// Whether end-relative seeks are answered.
        pub(crate) sized: bool,
        /// Reads that touch bytes past this offset fail whole.
        pub(crate) bad_from: u64,
        pub(crate) reads: usize,
        pub(crate) seeks: usize,
    }

    impl Probe {
        pub(crate) fn new(bytes: &[u8]) -> Self {
            Self {
                bytes: bytes.to_vec(),
                position: 0,
                chunk: usize::MAX,
                sized: true,
                bad_from: u64::MAX,
                reads: 0,
                seeks: 0,
            }
        }

        /// Where the reader stands, without counting a seek.
        pub(crate) fn position(&self) -> u64 {
            self.position
        }
    }

    impl Read for Probe {
        fn read(&mut self, out: &mut [u8]) -> Result<usize> {
            self.reads += 1;
            let start = usize::try_from(self.position)
                .unwrap_or(usize::MAX)
                .min(self.bytes.len());
            let read = out.len().min(self.chunk).min(self.bytes.len() - start);
            if read > 0 && (start + read) as u64 > self.bad_from {
                return Err(ErrorKind::PermissionDenied.into());
            }
            out[..read].copy_from_slice(&self.bytes[start..start + read]);
            self.position += read as u64;
            Ok(read)
        }
    }

    impl Seek for Probe {
        fn seek(&mut self, to: SeekFrom) -> Result<u64> {
            self.seeks += 1;
            let position = match to {
                SeekFrom::Start(at) => Some(at),
                SeekFrom::Current(delta) => self.position.checked_add_signed(delta),
                SeekFrom::End(_) if !self.sized => return Err(ErrorKind::Unsupported.into()),
                SeekFrom::End(delta) => (self.bytes.len() as u64).checked_add_signed(delta),
            };
            self.position = position
                .filter(|position| *position <= i64::MAX as u64)
                .ok_or(ErrorKind::InvalidInput)?;
            Ok(self.position)
        }
    }

    /// A volume that holds everything but `holes`, which stand in for data
    /// areas that were never kept. A read that would touch one is refused
    /// whole and its range noted.
    pub(crate) struct Holed {
        bytes: std::io::Cursor<Vec<u8>>,
        holes: Vec<Range<u64>>,
        refused: Arc<Mutex<Vec<Range<u64>>>>,
    }

    impl Holed {
        pub(crate) fn new(bytes: &[u8], holes: &[Range<u64>]) -> Self {
            Self {
                bytes: std::io::Cursor::new(bytes.to_vec()),
                holes: holes.to_vec(),
                refused: Arc::default(),
            }
        }

        /// The ranges refused so far, readable once a walk owns the reader.
        pub(crate) fn refused(&self) -> Arc<Mutex<Vec<Range<u64>>>> {
            Arc::clone(&self.refused)
        }
    }

    impl Read for Holed {
        fn read(&mut self, out: &mut [u8]) -> Result<usize> {
            let start = self.bytes.position();
            let end = (start + out.len() as u64).min(self.bytes.get_ref().len() as u64);
            let touches = |hole: &Range<u64>| start < hole.end && hole.start < end;
            if self.holes.iter().any(touches) {
                self.refused.lock().unwrap().push(start..end);
                return Err(ErrorKind::NotFound.into());
            }
            self.bytes.read(out)
        }
    }

    impl Seek for Holed {
        fn seek(&mut self, to: SeekFrom) -> Result<u64> {
            self.bytes.seek(to)
        }
    }

    /// Every way of asking a volume for its facts must answer over a volume
    /// without its data areas, `holes`, as over the whole one, and never ask
    /// for a byte of them.
    pub(crate) fn assert_facts_leave_data_areas_alone(
        what: &str,
        volume: &[u8],
        holes: &[Range<u64>],
        password: Option<&str>,
    ) {
        use crate::{RarArchive, RarVolumeFactsCursor};

        let ask = |holes: &[Range<u64>], run: &dyn Fn(Holed) -> String| {
            let reader = Holed::new(volume, holes);
            let refused = reader.refused();
            let answer = run(reader);
            let refused = refused.lock().unwrap().clone();
            (answer, refused)
        };
        let walk = |reader: Holed| {
            let walk = RarArchive::parse_volume_facts_walk(reader, password).unwrap();
            assert_eq!(walk.facts.members.len(), holes.len(), "{what}");
            for (member, hole) in walk.facts.members.iter().zip(holes) {
                assert_eq!(member.data_offset, hole.start, "{what}");
                assert_eq!(member.data_size, hole.end - hole.start, "{what}");
            }
            format!("{walk:?}")
        };
        let strict = |reader: Holed| {
            format!(
                "{:?}",
                RarArchive::parse_volume_facts(reader, password).unwrap()
            )
        };
        let cursor = |reader: Holed| {
            let kdf = Arc::new(crate::crypto::KdfCache::new());
            let step = RarVolumeFactsCursor::new().step(reader, password, kdf);
            format!("{:?}", step.unwrap())
        };
        let encryption = |reader: Holed| {
            format!(
                "{:?}",
                RarArchive::parse_volume_header_encryption(reader).unwrap()
            )
        };
        let ways: [(&str, &dyn Fn(Holed) -> String); 4] = [
            ("walk", &walk),
            ("strict", &strict),
            ("cursor", &cursor),
            ("header encryption", &encryption),
        ];
        for (way, run) in ways {
            let (whole, _) = ask(&[], run);
            let (holed, refused) = ask(holes, run);
            assert_eq!(refused, [], "{what}, {way}: ranges asked for in data areas");
            assert_eq!(holed, whole, "{what}, {way}");
        }
    }

    /// Everything a walk over `bytes` from `start` shows its caller: what it
    /// returned and where it left the reader. `run` renders the walk's result
    /// and whatever else it reports.
    ///
    /// Runs it with no window and then under every window size, over readers
    /// that differ in how they read, and checks that nothing changes.
    pub(crate) fn assert_window_changes_nothing(
        what: &str,
        bytes: &[u8],
        start: u64,
        run: &dyn Fn(&mut dyn crate::ReadSeek) -> String,
    ) {
        type Make<'m> = &'m dyn Fn() -> Box<dyn crate::ReadSeek>;
        let bad = |from: u64| {
            let mut probe = Probe::new(bytes);
            probe.bad_from = from;
            Box::new(probe) as Box<dyn crate::ReadSeek>
        };
        let readers: [(&str, Make<'_>); 6] = [
            ("file", &|| Box::new(Probe::new(bytes))),
            ("cursor", &|| Box::new(std::io::Cursor::new(bytes.to_vec()))),
            ("chunked", &|| {
                let mut probe = Probe::new(bytes);
                probe.chunk = 3;
                Box::new(probe)
            }),
            ("unsized", &|| {
                let mut probe = Probe::new(bytes);
                probe.sized = false;
                Box::new(probe)
            }),
            ("failing halfway", &|| bad(bytes.len() as u64 / 2)),
            ("failing at the end", &|| {
                bad((bytes.len() as u64).saturating_sub(1))
            }),
        ];
        for (name, make) in readers {
            let observe = |capacity| {
                with_capacity(capacity, || {
                    let mut reader = make();
                    reader.seek(SeekFrom::Start(start)).unwrap();
                    let result = run(&mut *reader);
                    (result, reader.stream_position().unwrap())
                })
            };
            let plain = observe(0);
            for capacity in CAPACITIES {
                assert_eq!(
                    observe(capacity),
                    plain,
                    "{what}, {name} reader, {capacity}-byte window"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{Probe, with_capacity};
    use super::*;

    fn bytes(len: usize) -> Vec<u8> {
        (0..len).map(|at| at as u8).collect()
    }

    #[test]
    fn header_window_leaves_the_reader_where_the_walk_ended() {
        let mut probe = Probe::new(&bytes(200));
        with_capacity(64, || {
            walk(&mut probe, HeaderScan::ForDecode, |window| {
                let mut out = [0u8; 10];
                window.read_exact(&mut out)?;
                assert_eq!(out[9], 9);
                assert_eq!(window.stream_position()?, 10);
                window.seek(SeekFrom::Current(20))?;
                window.read_exact(&mut out)?;
                assert_eq!(out[0], 30);
                Ok(())
            })
        })
        .unwrap();
        assert_eq!(probe.reads, 1);
        assert_eq!(probe.stream_position().unwrap(), 40);

        // And when the walk fails.
        let failed: RarResult<()> = walk(&mut probe, HeaderScan::ForDecode, |window| {
            window.read_exact(&mut [0u8; 5])?;
            Err(RarError::InvalidSignature)
        });
        assert!(matches!(failed, Err(RarError::InvalidSignature)));
        assert_eq!(probe.stream_position().unwrap(), 45);
    }

    #[test]
    fn header_window_seeks_count_from_the_walks_position() {
        let mut probe = Probe::new(&bytes(250));
        with_capacity(16, || {
            walk(&mut probe, HeaderScan::ForDecode, |window| {
                let mut byte = [0u8; 1];
                window.read_exact(&mut byte)?;
                assert_eq!(window.seek(SeekFrom::Current(100))?, 101);
                window.read_exact(&mut byte)?;
                assert_eq!(byte[0], 101);
                assert_eq!(window.seek(SeekFrom::Current(-2))?, 100);
                window.read_exact(&mut byte)?;
                assert_eq!(byte[0], 100);
                assert!(window.seek(SeekFrom::Current(i64::MIN)).is_err());
                assert_eq!(window.stream_position()?, 101);
                assert_eq!(window.seek(SeekFrom::End(0))?, 250);
                assert_eq!(window.seek(SeekFrom::Start(3))?, 3);
                window.read_exact(&mut byte)?;
                assert_eq!(byte[0], 3);
                Ok(())
            })
        })
        .unwrap();
        assert_eq!(probe.stream_position().unwrap(), 4);
    }

    #[test]
    fn header_window_never_reads_ahead_for_a_prefix_or_facts_walk() {
        let through = HeaderScan::ThroughFile(std::num::NonZeroUsize::MIN);
        for scan in [through, HeaderScan::ForFacts] {
            let mut probe = Probe::new(&bytes(100));
            walk(&mut probe, scan, |window| {
                window.read_exact(&mut [0u8; 4])?;
                Ok(())
            })
            .unwrap();
            // Neither a longer read, nor a position query, nor a seek back.
            assert_eq!(
                (probe.reads, probe.seeks, probe.position()),
                (1, 0, 4),
                "{scan:?}"
            );
        }
    }

    #[test]
    fn header_window_serves_a_read_larger_than_itself() {
        let data = bytes(256);
        let mut probe = Probe::new(&data);
        with_capacity(16, || {
            walk(&mut probe, HeaderScan::ForDecode, |window| {
                window.read_exact(&mut [0u8; 3])?;
                let mut out = [0u8; 100];
                window.read_exact(&mut out)?;
                assert_eq!(out[..], data[3..103]);
                Ok(())
            })
        })
        .unwrap();
        assert_eq!(probe.reads, 2);
        assert_eq!(probe.position(), 103);
    }

    #[test]
    fn header_window_recovers_after_a_read_past_the_end() {
        let mut probe = Probe::new(&bytes(100));
        with_capacity(16, || {
            walk(&mut probe, HeaderScan::ForDecode, |window| {
                window.seek(SeekFrom::Start(98))?;
                let error = window.read_exact(&mut [0u8; 4]).unwrap_err();
                assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
                assert_eq!(window.stream_position()?, 100);
                window.seek(SeekFrom::Start(10))?;
                let mut byte = [0u8; 1];
                window.read_exact(&mut byte)?;
                assert_eq!(byte[0], 10);
                Ok(())
            })
        })
        .unwrap();
        assert_eq!(probe.position(), 11);
    }
}
