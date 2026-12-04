//! How one file is read when several workers hash it.
//!
//! The crate never inspects the storage: the caller, which knows what its
//! files sit on, picks the shape with [`ReadStrategy`].
//!
//! It governs every path that reads one file from more than one thread:
//! MD5 and BLAKE3 verification, the read-back of staged files after repair,
//! the repairer's scan of a damaged file and its pass over the gaps between
//! settled slices, and creation's hashing read beside a multi-stripe encode
//! ([`Par2CreatorOptions::read_strategy`](crate::create::Par2CreatorOptions::read_strategy)).
//! Ordinary repair, column repair and placement scans read each file with
//! one reader.

use std::fs::File;
use std::io;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// How verification and the repair scan read one file while a worker pool
/// hashes it. The crate never inspects the storage: the caller, which knows
/// what its files sit on, picks the shape. Every shape issues the same reads,
/// at the same offsets and sizes, and gives the same verdicts; only the order
/// and the concurrency of the reads differ.
///
/// The default is [`ReadStrategy::Positioned`] on every worker. Where a
/// shape cannot run, the file is read by one reader in file order, as under
/// [`ReadStrategy::Sequential`]: outside a worker pool or on a pool of one
/// thread, for an access without
/// [`FileAccess::positioned_reads`](crate::verify::FileAccess::positioned_reads),
/// when the memory budget admits fewer than two read buffers, and, under
/// [`ReadStrategy::Prefetch`], when the file gives no readahead advice or its
/// first advice fails. A
/// reader count of zero also reads with one reader, since the verification
/// entry points report no option errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReadStrategy {
    /// One reader in file order, hashing on every worker. Suited to storage
    /// that serves one stream best and gives no readahead advice.
    Sequential,
    /// Up to `readers` workers take adjacent pieces of the file from a shared
    /// queue in file order, read each at its offset and hash it, so several
    /// reads of one file are in flight at once. Suited to flash storage and
    /// to files in the page cache. The count is capped by the worker count
    /// and by what the memory budget admits for one read buffer per reader.
    Positioned {
        /// Most reads of one file in flight at once.
        readers: usize,
    },
    /// [`ReadStrategy::Positioned`], with readahead advice given in file
    /// order, one piece at a time, up to `ahead` bytes in front of the pieces
    /// being read, so the storage sees one ordered stream and the readers
    /// copy from the page cache. Suited to rotating disks. Each advice is one
    /// extra system call per piece, counted by
    /// [`ReadDiagnostics::source_advice`]. On macOS the advised pages enter
    /// the page cache even for handles opened to bypass it.
    Prefetch {
        /// Most workers copying and hashing pieces at once.
        readers: usize,
        /// Bytes the advice runs ahead of the pieces being read.
        ahead: u64,
    },
}

impl Default for ReadStrategy {
    fn default() -> Self {
        Self::positioned()
    }
}

impl ReadStrategy {
    /// [`ReadStrategy::Prefetch`]'s distance ahead unless a caller picks one.
    pub const DEFAULT_PREFETCH_AHEAD: u64 = 64 << 20;

    /// Positioned reads on every worker.
    #[must_use]
    pub fn positioned() -> Self {
        Self::Positioned {
            readers: usize::MAX,
        }
    }

    /// Prefetch [`Self::DEFAULT_PREFETCH_AHEAD`] ahead, copying on every
    /// worker.
    #[must_use]
    pub fn prefetch() -> Self {
        Self::Prefetch {
            readers: usize::MAX,
            ahead: Self::DEFAULT_PREFETCH_AHEAD,
        }
    }

    /// Readers this shape allows, before the worker and budget caps:
    /// `None` for [`ReadStrategy::Sequential`].
    pub(crate) fn readers(self) -> Option<usize> {
        match self {
            Self::Sequential => None,
            Self::Positioned { readers } | Self::Prefetch { readers, .. } => Some(readers),
        }
    }

    /// Bytes of advice ahead, for [`ReadStrategy::Prefetch`] only.
    pub(crate) fn ahead(self) -> Option<u64> {
        match self {
            Self::Prefetch { ahead, .. } => Some(ahead),
            _ => None,
        }
    }
}

/// Counters a caller shares with the reads it starts, to see what they did.
/// Clones share the same counters.
#[derive(Clone, Debug, Default)]
pub struct ReadDiagnostics(Arc<AtomicU64>);

impl ReadDiagnostics {
    /// Readahead advice given to source storage ahead of reads, under
    /// [`ReadStrategy::Prefetch`]. Advice is not a read.
    pub fn source_advice(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }

    fn note_advice(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

/// Whether [`advise_file`] can return `true` on this target, so a caller can
/// skip opening a file only to be told no.
pub(crate) const ADVISES: bool = cfg!(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos"
));

/// Ask the storage behind `file` to start reading `len` bytes at `offset`
/// into the page cache, without waiting for them. `Ok(false)` on a platform
/// with no such advice (see [`ADVISES`]). On macOS the advised pages land in
/// the page cache even when the handle was opened to bypass it.
pub(crate) fn advise_file(file: &File, offset: u64, len: u64) -> io::Result<bool> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd;
        let (Ok(offset), Ok(len)) = (libc::off_t::try_from(offset), libc::off_t::try_from(len))
        else {
            return Ok(false);
        };
        // SAFETY: the descriptor is open for the life of `file`; the call
        // reads no memory of ours.
        let status = unsafe {
            libc::posix_fadvise(file.as_raw_fd(), offset, len, libc::POSIX_FADV_WILLNEED)
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status));
        }
        Ok(true)
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        let (Ok(offset), Ok(count)) = (
            libc::off_t::try_from(offset),
            libc::c_int::try_from(len.min(libc::c_int::MAX as u64)),
        ) else {
            return Ok(false);
        };
        let advice = libc::radvisory {
            ra_offset: offset,
            ra_count: count,
        };
        // SAFETY: the descriptor is open for the life of `file`, and
        // `advice` outlives the call, which only reads it.
        let status = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_RDADVISE, &advice) };
        if status == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(true)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    {
        let _ = (file, offset, len);
        Ok(false)
    }
}

/// Readahead advice in file order for [`ReadStrategy::Prefetch`]: one piece
/// at a time, up to `ahead` bytes in front of the piece about to be read.
/// Inputs are advised in queue order; the advised position follows the input
/// of the piece being read. An advice that fails or is refused stops further
/// advice and never fails the read.
pub(crate) struct Prefetcher<'a> {
    ahead: u64,
    piece: u64,
    /// `(input, advised through)`, or `None` once advice stopped.
    advised: Mutex<Option<(usize, u64)>>,
    diagnostics: &'a ReadDiagnostics,
}

impl<'a> Prefetcher<'a> {
    /// Probe advice on the first piece to be read, at `offset` of `input`,
    /// whose length is `len`. `None` when the file gives no advice or the
    /// advice fails, so the
    /// caller reads sequentially instead.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start(
        ahead: u64,
        piece: u64,
        input: usize,
        offset: u64,
        len: u64,
        diagnostics: &'a ReadDiagnostics,
        advise: impl FnOnce(u64, u64) -> io::Result<bool>,
    ) -> Option<Self> {
        let piece = piece.max(1);
        let first = piece.min(len.saturating_sub(offset));
        if first == 0 || !matches!(advise(offset, first), Ok(true)) {
            return None;
        }
        diagnostics.note_advice();
        Some(Self {
            ahead,
            piece,
            advised: Mutex::new(Some((input, offset + first))),
            diagnostics,
        })
    }

    /// Advise `input` through `end + ahead`, capped at `len`, before the
    /// piece ending at `end` is read.
    pub(crate) fn before(
        &self,
        input: usize,
        end: u64,
        len: u64,
        mut advise: impl FnMut(u64, u64) -> io::Result<bool>,
    ) {
        let mut advised = self.advised.lock().unwrap_or_else(|e| e.into_inner());
        let Some((at_input, through)) = advised.as_mut() else {
            return;
        };
        if input < *at_input {
            return;
        }
        if input > *at_input {
            *at_input = input;
            *through = 0;
        }
        let target = end.saturating_add(self.ahead).min(len);
        while *through < target {
            let count = self.piece.min(len - *through);
            match advise(*through, count) {
                Ok(true) => self.diagnostics.note_advice(),
                _ => {
                    *advised = None;
                    return;
                }
            }
            *through += count;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefetch_advises_each_piece_once_in_order() {
        let diagnostics = ReadDiagnostics::default();
        let calls = Mutex::new(Vec::new());
        let record = |offset, len| {
            calls.lock().unwrap().push((offset, len));
            Ok(true)
        };
        let prefetch = Prefetcher::start(3, 2, 0, 0, 9, &diagnostics, record).unwrap();
        for end in [2, 4, 6, 8, 9] {
            prefetch.before(0, end, 9, record);
        }
        assert_eq!(
            *calls.lock().unwrap(),
            [(0, 2), (2, 2), (4, 2), (6, 2), (8, 1)]
        );
        assert_eq!(diagnostics.source_advice(), 5);
    }

    #[test]
    fn refused_advice_stops_advice() {
        let diagnostics = ReadDiagnostics::default();
        assert!(Prefetcher::start(8, 2, 0, 0, 9, &diagnostics, |_, _| Ok(false)).is_none());
        // A first hint that fails is a refusal too: the file reads
        // sequentially and nothing fails.
        assert!(
            Prefetcher::start(8, 2, 0, 0, 9, &diagnostics, |_, _| Err(io::Error::other(
                "no"
            )))
            .is_none()
        );
        let prefetch = Prefetcher::start(8, 2, 0, 0, 9, &diagnostics, |_, _| Ok(true)).unwrap();
        prefetch.before(0, 2, 9, |_, _| Err(io::Error::other("no")));
        let mut later = 0;
        prefetch.before(0, 4, 9, |_, _| {
            later += 1;
            Ok(true)
        });
        assert_eq!(later, 0);
        assert_eq!(diagnostics.source_advice(), 1);
    }

    #[test]
    fn strategies_match_par3s_shapes() {
        assert_eq!(ReadStrategy::default(), ReadStrategy::positioned());
        assert_eq!(ReadStrategy::Sequential.readers(), None);
        assert_eq!(ReadStrategy::prefetch().ahead(), Some(64 << 20));
    }
}
