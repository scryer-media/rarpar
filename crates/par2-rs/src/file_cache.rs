use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

const LARGE_FILE_CACHE_ADVICE_MIN_BYTES: u64 = 64 * 1024 * 1024;

/// Multi-pass operations (repair: verify then accumulate then re-verify) read
/// the same payload more than once, and whatever runs after them (a second
/// verify, extraction) reads it again. Evicting after a pass, or when the
/// operation ends, sends that next read back to physical storage; on network
/// block storage the re-read dominates the whole operation. While at least
/// one retention scope is active, eviction requests are dropped: the files
/// stay in the page cache, and the kernel reclaims those clean pages when it
/// needs the memory.
static EVICTION_DEFERRAL_DEPTH: AtomicUsize = AtomicUsize::new(0);

/// RAII guard that suppresses the crate's page-cache eviction while held.
///
/// Files read or written under a scope stay cached after it drops; nothing
/// is evicted on the way out. Evictions requested when no scope is held are
/// issued immediately, so keep the scope alive for the whole multi-pass
/// operation. The depth is process-global: scopes held by concurrent
/// operations combine.
pub struct CacheEvictionDeferral(());

impl CacheEvictionDeferral {
    /// Open a retention scope. Callers running a multi-pass operation (an
    /// external verify-then-repair flow, for example) hold this across every
    /// pass so the payload is read from storage once.
    ///
    /// The guard must be dropped: leaking it (`mem::forget`, a leaked task
    /// still holding it) leaves the depth raised and disables eviction for
    /// the rest of the process.
    pub fn acquire() -> Self {
        EVICTION_DEFERRAL_DEPTH.fetch_add(1, Ordering::SeqCst);
        Self(())
    }
}

impl Drop for CacheEvictionDeferral {
    fn drop(&mut self) {
        EVICTION_DEFERRAL_DEPTH.fetch_sub(1, Ordering::SeqCst);
    }
}

fn eviction_suppressed() -> bool {
    EVICTION_DEFERRAL_DEPTH.load(Ordering::SeqCst) != 0
}

/// Opens `path` only to advise the kernel about it, with its length, or
/// `None` when it is not a regular file now.
///
/// Advice is asked for by path long after, or just after, the file was last
/// handled by name; a path replaced by a FIFO would block a plain open
/// forever, and following a symlink swap would advise the wrong file.
/// Advisory-only, so refuse both rather than risk hanging after a successful
/// operation — at the cost of never advising a name whose final component
/// is a symlink (the immediate, fd-based eviction path does cover those).
fn open_for_advice(path: &Path) -> Option<(File, u64)> {
    #[cfg(unix)]
    let opened = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(path)
    };
    #[cfg(not(unix))]
    let opened = File::open(path);
    let file = opened.ok()?;
    let metadata = file.metadata().ok()?;
    metadata.is_file().then_some((file, metadata.len()))
}

pub(crate) struct CacheAdvisedReader {
    file: File,
    path: PathBuf,
    file_len: u64,
    touched: u64,
}

impl CacheAdvisedReader {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        Self::over(File::open(path)?, path)
    }

    /// Read `file` from its start; `path` only names it in the logs.
    pub(crate) fn over(file: File, path: &Path) -> io::Result<Self> {
        let file_len = file.metadata()?.len();
        advise_sequential(&file, path, file_len);
        Ok(Self {
            file,
            path: path.to_path_buf(),
            file_len,
            touched: 0,
        })
    }

    pub(crate) fn read_to_vec(mut self) -> io::Result<Vec<u8>> {
        let mut data = Vec::new();
        self.read_to_end(&mut data)?;
        Ok(data)
    }
}

impl Read for CacheAdvisedReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read = self.file.read(buf)?;
        self.touched = self.touched.saturating_add(read as u64);
        Ok(read)
    }
}

impl Drop for CacheAdvisedReader {
    fn drop(&mut self) {
        drop_touched_file_cache(&self.file, &self.path, self.file_len, 0, self.touched);
    }
}

pub(crate) fn read_to_vec(path: &Path) -> io::Result<Vec<u8>> {
    CacheAdvisedReader::open(path)?.read_to_vec()
}

pub(crate) fn advise_sequential(file: &File, path: &Path, len: u64) {
    advise_range_sequential(file, path, 0, len);
}

pub(crate) fn advise_range_sequential(file: &File, path: &Path, offset: u64, len: u64) {
    if len < LARGE_FILE_CACHE_ADVICE_MIN_BYTES {
        return;
    }
    log_cache_advice(
        "sequential",
        path,
        raw_cache_advice(file, offset, len, CacheAdvice::Sequential),
    );
}

pub(crate) fn drop_file_cache(file: &File, path: &Path, offset: u64, len: u64) {
    if len < LARGE_FILE_CACHE_ADVICE_MIN_BYTES {
        return;
    }
    if eviction_suppressed() {
        return;
    }
    log_cache_advice(
        "dontneed",
        path,
        raw_cache_advice(file, offset, len, CacheAdvice::DontNeed),
    );
}

pub(crate) fn drop_touched_file_cache(
    file: &File,
    path: &Path,
    file_len: u64,
    offset: u64,
    touched: u64,
) {
    if file_len < LARGE_FILE_CACHE_ADVICE_MIN_BYTES || touched == 0 {
        return;
    }
    if eviction_suppressed() {
        return;
    }
    log_cache_advice(
        "dontneed",
        path,
        raw_cache_advice(file, offset, touched, CacheAdvice::DontNeed),
    );
}

/// Evicts a file named by path, just installed, renamed or removed, from the
/// page cache. It opens the name the guarded way (`open_for_advice`), so a
/// FIFO swapped in at it cannot block, and only where cache advice does
/// anything: elsewhere the open would only feed a no-op.
pub(crate) fn drop_path_cache(path: &Path) {
    if !CACHE_ADVICE_SUPPORTED {
        return;
    }
    let Some((file, len)) = open_for_advice(path) else {
        return;
    };
    drop_file_cache(&file, path, 0, len);
}

/// Whether `raw_cache_advice` reaches the kernel on this platform.
const CACHE_ADVICE_SUPPORTED: bool = cfg!(any(target_os = "linux", target_os = "android"));

fn log_cache_advice(operation: &'static str, path: &Path, result: io::Result<()>) {
    match result {
        Ok(()) => tracing::trace!(operation, path = %path.display(), "file cache advice applied"),
        Err(error) => {
            tracing::debug!(operation, path = %path.display(), error = %error, "file cache advice failed")
        }
    }
}

#[derive(Clone, Copy)]
enum CacheAdvice {
    Sequential,
    DontNeed,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn raw_cache_advice(file: &File, offset: u64, len: u64, advice: CacheAdvice) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    let offset: libc::off_t = offset
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "cache advice offset overflow"))?;
    let len: libc::off_t = len
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "cache advice length overflow"))?;
    let advice = match advice {
        CacheAdvice::Sequential => libc::POSIX_FADV_SEQUENTIAL,
        CacheAdvice::DontNeed => libc::POSIX_FADV_DONTNEED,
    };
    let rc = unsafe { libc::posix_fadvise(file.as_raw_fd(), offset, len, advice) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(rc))
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn raw_cache_advice(_file: &File, _offset: u64, _len: u64, _advice: CacheAdvice) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_to_vec_preserves_contents() {
        let temp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(temp.path(), b"cache-advised payload").unwrap();

        assert_eq!(read_to_vec(temp.path()).unwrap(), b"cache-advised payload");
    }

    #[test]
    fn path_drop_swallows_missing_file() {
        drop_path_cache(Path::new("/definitely/missing/weaver/par2-cache.bin"));
    }

    /// A FIFO or a symlink at an advised name is refused without blocking;
    /// a regular file is opened with its length.
    #[cfg(unix)]
    #[test]
    fn advice_open_refuses_a_fifo_and_a_symlink_without_blocking() {
        use std::os::unix::ffi::OsStrExt;

        let temp = tempfile::tempdir().unwrap();
        let regular = temp.path().join("installed.bin");
        std::fs::write(&regular, b"repaired bytes").unwrap();
        let (_, len) = open_for_advice(&regular).unwrap();
        assert_eq!(len, b"repaired bytes".len() as u64);

        let fifo = temp.path().join("swapped.fifo");
        let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert!(open_for_advice(&fifo).is_none());
        drop_path_cache(&fifo);

        let link = temp.path().join("swapped.link");
        std::os::unix::fs::symlink(&regular, &link).unwrap();
        assert!(open_for_advice(&link).is_none());
        drop_path_cache(&link);
    }

    // The scope depth is process-global and other tests in this binary hold
    // scopes of their own, so only the state inside a scope is assertable
    // unconditionally.
    #[test]
    fn eviction_is_suppressed_while_a_scope_is_held() {
        let temp = tempfile::NamedTempFile::new().unwrap();
        let file = File::open(temp.path()).unwrap();
        let before = EVICTION_DEFERRAL_DEPTH.load(Ordering::SeqCst);
        {
            let _outer = CacheEvictionDeferral::acquire();
            let _inner = CacheEvictionDeferral::acquire();
            assert!(eviction_suppressed());
            // Above the size gate, so only the scope keeps this cached.
            drop_file_cache(&file, temp.path(), 0, LARGE_FILE_CACHE_ADVICE_MIN_BYTES + 1);
            drop_touched_file_cache(
                &file,
                temp.path(),
                LARGE_FILE_CACHE_ADVICE_MIN_BYTES + 1,
                0,
                1024,
            );
        }
        if before == 0 && EVICTION_DEFERRAL_DEPTH.load(Ordering::SeqCst) == 0 {
            assert!(!eviction_suppressed());
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    #[test]
    fn cache_advice_noops_on_unsupported_platforms() {
        let temp = tempfile::NamedTempFile::new().unwrap();
        let file = File::open(temp.path()).unwrap();

        assert!(raw_cache_advice(&file, 0, 0, CacheAdvice::Sequential).is_ok());
        assert!(raw_cache_advice(&file, 0, 0, CacheAdvice::DontNeed).is_ok());
    }
}
