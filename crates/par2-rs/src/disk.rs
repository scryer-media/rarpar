//! Filesystem-backed implementation of [`FileAccess`].

use std::collections::HashMap;
#[cfg(unix)]
use std::ffi::{CString, OsStr};
#[cfg(not(windows))]
use std::fs::OpenOptions;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};

use crate::par2_set::Par2FileSet;
use crate::placement::PlacementPlan;
use crate::types::FileId;
use crate::verify::{FileAccess, FileRangeReader};

fn repair_path_components(path: &Path) -> io::Result<Vec<&std::ffi::OsStr>> {
    let mut components = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(name) => components.push(name),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "repair destination must remain relative to the working directory: {}",
                        path.display()
                    ),
                ));
            }
        }
    }
    if components.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "repair destination has no filename",
        ));
    }
    Ok(components)
}

/// Read into `dst` until it is full or the source ends, returning how many
/// bytes landed. Short of an error, the only way this returns less than
/// `dst.len()` is end-of-file.
///
/// A single [`Read::read`] is permitted to return fewer bytes than asked for at
/// any time and on any platform, so "one `read` fills the buffer" is never a
/// safe assumption. It fails *systematically* under wasmtime on
/// `wasm32-wasip1-threads`: a guest with shared linear memory cannot have host
/// bytes written straight into it, so wasmtime's WASI preview1 `fd_read` stages
/// every transfer through a bounce buffer that it caps at 64 KiB — measured,
/// a 196,608-byte `read` there returns exactly 65,536 every time, while the
/// same call on plain `wasm32-wasip1` returns all 196,608. That is legal POSIX
/// behaviour, not a runtime bug.
///
/// It matters here because every [`FileAccess`] consumer reads a short return
/// as end-of-file: `read_file_slice_into` and `checksum_file_slice_padded` stop
/// filling at the first short read, and `check_slice_span` marks a whole span
/// damaged when the fill does not reach the expected length. A truncated read
/// therefore surfaces as *phantom damage* — the shape that made PAR2 repair
/// fail on `wasm32-wasip1-threads` while the staged bytes on disk were already
/// byte-perfect. Looping here keeps every filesystem-backed implementation
/// honest to the contract its callers already assume, on every target.
pub(crate) fn read_filled<R: Read + ?Sized>(reader: &mut R, dst: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0usize;
    while filled < dst.len() {
        match reader.read(&mut dst[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

/// The buffer length for a read range of `len` bytes. A length no buffer on
/// this target can hold (above `isize::MAX`) is refused rather than truncated.
pub(crate) fn read_range_len(len: u64) -> io::Result<usize> {
    usize::try_from(len)
        .ok()
        .filter(|len| isize::try_from(*len).is_ok())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("read range of {len} bytes is too large for this target"),
            )
        })
}

/// [`read_filled`] at `offset` through a positioned read, which moves no
/// cursor another reader of the same handle depends on.
#[cfg(any(unix, windows))]
fn read_filled_at(file: &File, mut offset: u64, dst: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0usize;
    while filled < dst.len() {
        #[cfg(unix)]
        let read = std::os::unix::fs::FileExt::read_at(file, &mut dst[filled..], offset);
        #[cfg(windows)]
        let read = std::os::windows::fs::FileExt::seek_read(file, &mut dst[filled..], offset);
        match read {
            Ok(0) => break,
            Ok(read) => {
                filled += read;
                offset += read as u64;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

/// Whether two handles have the same file open: device and inode on Unix,
/// volume and file index on Windows; `false` when either cannot be read.
#[cfg(unix)]
fn same_file(a: &File, b: &File) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (a.metadata(), b.metadata()) {
        (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    }
}

#[cfg(windows)]
fn same_file(a: &File, b: &File) -> bool {
    use crate::create::FileIdentity;
    matches!(
        (FileIdentity::from_file(a), FileIdentity::from_file(b)),
        (Ok(a), Ok(b)) if a == b
    )
}

/// How many source files a disk access keeps open for reading at once.
const READ_HANDLES: usize = 32;

/// Read handles a disk access keeps open, so every read and every piece of
/// advice for one file goes through one open instead of opening the file
/// each time. The oldest handle closes when another file would exceed
/// [`READ_HANDLES`]. Reads through a cached handle are positioned, so
/// workers reading one file share it without sharing a cursor. A handle
/// lasts one pass over its file: asking the file's length drops it, so a
/// file replaced between passes is read anew. On targets
/// without positioned reads nothing is cached and each read opens the file.
#[derive(Default)]
struct ReadHandles {
    open: std::sync::Mutex<std::collections::VecDeque<(FileId, std::sync::Arc<File>)>>,
    /// Files this access opened for reading, counted for the op-count tests.
    #[cfg(test)]
    opened: std::sync::atomic::AtomicUsize,
}

impl ReadHandles {
    /// Count one open of a source file for reading (tests only).
    fn note_open(&self) {
        #[cfg(test)]
        self.opened
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Open `path` for reading, counted by [`Self::note_open`].
    fn open_path(&self, path: &Path) -> io::Result<File> {
        self.note_open();
        File::open(path)
    }

    /// The cached handle for `file_id`, opening `path` and caching it when
    /// there is none. The open happens under the lock, so workers that ask
    /// for the same file at once open it once.
    fn get(&self, file_id: &FileId, path: &Path) -> io::Result<std::sync::Arc<File>> {
        let mut open = self
            .open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((_, file)) = open.iter().find(|(id, _)| id == file_id) {
            return Ok(std::sync::Arc::clone(file));
        }
        let file = std::sync::Arc::new(self.open_path(path)?);
        Self::keep(&mut open, file_id, &file);
        Ok(file)
    }

    /// Cache `file` as the read handle for `file_id`, closing the oldest
    /// handle when the cache is full.
    fn keep(
        open: &mut std::collections::VecDeque<(FileId, std::sync::Arc<File>)>,
        file_id: &FileId,
        file: &std::sync::Arc<File>,
    ) {
        if open.len() == READ_HANDLES {
            open.pop_front();
        }
        open.push_back((*file_id, std::sync::Arc::clone(file)));
    }

    /// Close the cached handle for `file_id`, if any.
    fn forget(&self, file_id: &FileId) {
        self.open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(id, _)| id != file_id);
    }

    /// Fill `dst` from `path` at `offset` through the cached handle. A read
    /// error goes to [`Self::reread`].
    fn read_into(
        &self,
        file_id: &FileId,
        path: &Path,
        offset: u64,
        dst: &mut [u8],
    ) -> io::Result<usize> {
        #[cfg(any(unix, windows))]
        {
            let file = self.get(file_id, path)?;
            match read_filled_at(&file, offset, dst) {
                Ok(read) => Ok(read),
                Err(error) => self.reread(file_id, path, &file, offset, dst, error),
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = file_id;
            let mut file = self.open_path(path)?;
            file.seek(SeekFrom::Start(offset))?;
            read_filled(&mut file, dst)
        }
    }

    /// After a read through the cached handle `stale` failed with `error`:
    /// drop the handle, and read again through a fresh open of `path` only
    /// when that open is the same file the handle had (device and inode on
    /// Unix, volume and file index on Windows). A path that now names another
    /// file, as when the file was replaced mid-read, or a handle whose
    /// identity can no longer be read, returns `error`: a read never carries
    /// on from a different file than the one it started on.
    #[cfg(any(unix, windows))]
    fn reread(
        &self,
        file_id: &FileId,
        path: &Path,
        stale: &File,
        offset: u64,
        dst: &mut [u8],
        error: io::Error,
    ) -> io::Result<usize> {
        self.forget(file_id);
        let Ok(fresh) = self.open_path(path) else {
            return Err(error);
        };
        if !same_file(stale, &fresh) {
            return Err(error);
        }
        let read = read_filled_at(&fresh, offset, dst)?;
        let mut open = self
            .open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !open.iter().any(|(id, _)| id == file_id) {
            Self::keep(&mut open, file_id, &std::sync::Arc::new(fresh));
        }
        Ok(read)
    }

    /// Readahead advice through the cached handle; opens nothing on a
    /// target with no advice.
    fn advise(&self, file_id: &FileId, path: &Path, offset: u64, len: u64) -> io::Result<bool> {
        if !crate::read_strategy::ADVISES {
            return Ok(false);
        }
        let file = self.get(file_id, path)?;
        crate::read_strategy::advise_file(&file, offset, len)
    }
}

#[cfg(unix)]
fn c_component(component: &OsStr) -> io::Result<CString> {
    CString::new(component.as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "repair destination contains a NUL byte",
        )
    })
}

#[cfg(unix)]
fn open_directory_at(parent: &File, component: &OsStr, create: bool) -> io::Result<File> {
    let component = c_component(component)?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    let open = || {
        // SAFETY: `parent` and `component` stay alive for the call, and the
        // returned descriptor is immediately adopted by `File` on success.
        let fd = unsafe { libc::openat(parent.as_raw_fd(), component.as_ptr(), flags) };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            // SAFETY: `openat` returned a new, owned descriptor.
            Ok(unsafe { File::from_raw_fd(fd) })
        }
    };

    match open() {
        Ok(directory) => Ok(directory),
        Err(error) if create && error.kind() == io::ErrorKind::NotFound => {
            // SAFETY: the directory descriptor and C string are valid for the
            // call. The process umask restricts the requested mode as usual.
            let result = unsafe {
                libc::mkdirat(
                    parent.as_raw_fd(),
                    component.as_ptr(),
                    0o777 as libc::mode_t,
                )
            };
            if result < 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::AlreadyExists {
                    return Err(error);
                }
            }
            open()
        }
        Err(error) => Err(error),
    }
}

fn open_repair_output(base_dir: &Path, destination: &Path) -> io::Result<File> {
    open_confined_output(base_dir, destination, false)
}

/// Create `path`, which must not exist yet, for writing with owner-only
/// permissions where the platform has them. Every component below
/// `base_dir` is resolved as [`open_repair_output`] resolves it, without
/// following a link, so a staging file lands only inside the working
/// directory.
pub(crate) fn create_new_within_base(base_dir: &Path, path: &Path) -> io::Result<File> {
    open_confined_output(base_dir, path, true)
}

#[cfg(unix)]
fn open_confined_output(base_dir: &Path, destination: &Path, create_new: bool) -> io::Result<File> {
    let relative = destination.strip_prefix(base_dir).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "repair destination is outside the working directory",
        )
    })?;
    let components = repair_path_components(relative)?;
    let (filename, parent_components) = components.split_last().expect("checked non-empty");

    // Following a symlink supplied as the base directory is intentional: the
    // caller chooses that root. Every PAR2-controlled component below it is
    // opened relative to the resulting descriptor without following links.
    let mut directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(base_dir)?;
    for component in parent_components {
        directory = open_directory_at(&directory, component, true)?;
    }

    let filename = c_component(filename)?;
    let mut flags = libc::O_WRONLY | libc::O_CREAT | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    let mut mode = 0o666;
    if create_new {
        flags |= libc::O_EXCL;
        mode = 0o600;
    }
    // SAFETY: the directory descriptor and C string are valid for the call,
    // and the returned descriptor is immediately adopted by `File`.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            filename.as_ptr(),
            flags,
            mode as libc::c_uint,
        )
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: `openat` returned a new, owned descriptor.
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

/// Truncate the file at `path`, inside `base_dir`, to `length` bytes when it
/// is a regular file longer than that. Returns whether it was truncated.
///
/// The path is resolved as repair output is: every component below
/// `base_dir` is opened relative to its parent without following a link, so
/// the file that is checked and truncated is one handle inside the working
/// directory. Nothing is created. A path that does not exist, or whose last
/// component is not a regular file, is left alone and reported as `false`; a
/// parent directory that is a link is an error.
pub fn truncate_within_base(base_dir: &Path, path: &Path, length: u64) -> io::Result<bool> {
    let Some(file) = open_confined_existing(base_dir, path)? else {
        return Ok(false);
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() <= length {
        return Ok(false);
    }
    file.set_len(length)?;
    Ok(true)
}

/// Open the existing file at `path` for writing, or `None` when it does not
/// exist or its last component cannot be a regular file.
#[cfg(unix)]
fn open_confined_existing(base_dir: &Path, path: &Path) -> io::Result<Option<File>> {
    let relative = path.strip_prefix(base_dir).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "repair destination is outside the working directory",
        )
    })?;
    let components = repair_path_components(relative)?;
    let (filename, parent_components) = components.split_last().expect("checked non-empty");
    let mut directory = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(base_dir)
    {
        Ok(directory) => directory,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    for component in parent_components {
        directory = match open_directory_at(&directory, component, false) {
            Ok(directory) => directory,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
    }
    let filename = c_component(filename)?;
    // Non-blocking, so a FIFO fails at once instead of waiting for a reader.
    let flags = libc::O_WRONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK;
    // SAFETY: the directory descriptor and C string are valid for the call,
    // and the returned descriptor is immediately adopted by `File`.
    let fd = unsafe { libc::openat(directory.as_raw_fd(), filename.as_ptr(), flags) };
    if fd >= 0 {
        // SAFETY: `openat` returned a new, owned descriptor.
        return Ok(Some(unsafe { File::from_raw_fd(fd) }));
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        // Absent, a link (the errno differs by system), a directory, or a
        // FIFO or device with no peer: nothing to truncate.
        Some(
            libc::ENOENT
            | libc::ELOOP
            | libc::EMLINK
            | libc::EISDIR
            | libc::ENXIO
            | libc::EOPNOTSUPP,
        ) => Ok(None),
        _ => Err(error),
    }
}

#[cfg(windows)]
fn open_confined_existing(base_dir: &Path, path: &Path) -> io::Result<Option<File>> {
    use cap_std::ambient_authority;
    use cap_std::fs::{Dir, OpenOptions as CapOpenOptions};

    let relative = path.strip_prefix(base_dir).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "repair destination is outside the working directory",
        )
    })?;
    let components = repair_path_components(relative)?;
    let (filename, parent_components) = components.split_last().expect("checked non-empty");
    let mut directory = match Dir::open_ambient_dir(base_dir, ambient_authority()) {
        Ok(directory) => directory,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    for component in parent_components {
        match directory.symlink_metadata(component) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("repair destination traverses a link: {}", path.display()),
                ));
            }
            Ok(metadata) if !metadata.is_dir() => return Ok(None),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        }
        // cap-std resolves each component relative to the held directory
        // handle and refuses any link traversal that would escape the root.
        directory = directory.open_dir(component)?;
    }
    match directory.symlink_metadata(filename) {
        Ok(metadata) if !metadata.is_file() => return Ok(None),
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    }
    let mut options = CapOpenOptions::new();
    options.write(true);
    match directory.open_with(filename, &options) {
        Ok(file) => Ok(Some(file.into_std())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(not(any(unix, windows)))]
fn open_confined_existing(base_dir: &Path, path: &Path) -> io::Result<Option<File>> {
    let relative = path.strip_prefix(base_dir).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "repair destination is outside the working directory",
        )
    })?;
    let components = repair_path_components(relative)?;
    let mut current = base_dir.to_path_buf();
    for component in &components[..components.len() - 1] {
        current.push(component);
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("repair destination traverses a link: {}", current.display()),
                ));
            }
            Ok(metadata) if !metadata.is_dir() => return Ok(None),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        }
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.is_file() => Ok(None),
        Ok(_) => match OpenOptions::new().write(true).open(path) {
            Ok(file) => Ok(Some(file)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// The directory a repair path's last component lives in: the base directory
/// itself, or one opened beneath it.
///
/// The base is borrowed, not duplicated: `File::try_clone` is `Unsupported`
/// on every wasm32 target, Emscripten included.
#[cfg(unix)]
enum RepairParent<'a> {
    Base(&'a File),
    Below(File),
}

#[cfg(unix)]
impl RepairParent<'_> {
    fn file(&self) -> &File {
        match self {
            Self::Base(directory) => directory,
            Self::Below(directory) => directory,
        }
    }
}

#[cfg(unix)]
impl AsRawFd for RepairParent<'_> {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.file().as_raw_fd()
    }
}

#[cfg(unix)]
fn unix_repair_parent<'a>(
    base: &'a File,
    components: &[&OsStr],
    create: bool,
) -> io::Result<(RepairParent<'a>, CString)> {
    let (filename, parent_components) = components.split_last().expect("checked non-empty");
    let mut parent = RepairParent::Base(base);
    for component in parent_components {
        parent = RepairParent::Below(open_directory_at(parent.file(), component, create)?);
    }
    Ok((parent, c_component(filename)?))
}

/// Rename `from` to `to`, both inside `base_dir`; see [`RepairRoot::rename`].
/// Opens the directory for this one call: a caller with several to make holds
/// a [`RepairRoot`] instead.
pub(crate) fn rename_within_base(base_dir: &Path, from: &Path, to: &Path) -> io::Result<()> {
    RepairRoot::open(base_dir)?.rename(from, to)
}

/// Remove the file or link at `path`, inside `base_dir`; see
/// [`RepairRoot::remove_file`].
pub(crate) fn remove_file_within_base(base_dir: &Path, path: &Path) -> io::Result<()> {
    RepairRoot::open(base_dir)?.remove_file(path)
}

/// `path` relative to `base_dir`, or an error naming `what` when it is not
/// inside it or steps outside it by its components.
fn relative_repair_path<'a>(base_dir: &Path, path: &'a Path, what: &str) -> io::Result<&'a Path> {
    let relative = path.strip_prefix(base_dir).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("repair {what} is outside the working directory"),
        )
    })?;
    repair_path_components(relative)?;
    Ok(relative)
}

/// The working directory of a repair, opened once.
///
/// Every rename and removal is made relative to the open directory, so they
/// all land in the directory that was opened even if its path comes to name
/// another one in between. A link supplied as the directory itself is
/// followed, as the caller chooses that root; on Unix nothing below it is.
/// Targets without directory handles resolve each path as it is used.
pub(crate) struct RepairRoot<'a> {
    base_dir: &'a Path,
    #[cfg(unix)]
    directory: File,
    #[cfg(windows)]
    directory: cap_std::fs::Dir,
}

impl<'a> RepairRoot<'a> {
    #[cfg(unix)]
    pub(crate) fn open(base_dir: &'a Path) -> io::Result<Self> {
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(base_dir)?;
        Ok(Self {
            base_dir,
            directory,
        })
    }

    #[cfg(windows)]
    pub(crate) fn open(base_dir: &'a Path) -> io::Result<Self> {
        let directory = cap_std::fs::Dir::open_ambient_dir(base_dir, cap_std::ambient_authority())?;
        Ok(Self {
            base_dir,
            directory,
        })
    }

    #[cfg(not(any(unix, windows)))]
    pub(crate) fn open(base_dir: &'a Path) -> io::Result<Self> {
        Ok(Self { base_dir })
    }

    /// Rename `from` to `to`, creating the directories `to` lies in. Neither
    /// last component is followed when it is a link.
    pub(crate) fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        let from_relative = relative_repair_path(self.base_dir, from, "rename source")?;
        let to_relative = relative_repair_path(self.base_dir, to, "rename destination")?;
        #[cfg(unix)]
        {
            rename_at(&self.directory, from_relative, &self.directory, to_relative)
        }
        #[cfg(windows)]
        {
            if let Some(parent) = to_relative.parent() {
                self.directory.create_dir_all(parent)?;
            }
            self.directory
                .rename(from_relative, &self.directory, to_relative)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (from_relative, to_relative);
            if let Some(parent) = to.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::rename(from, to)
        }
    }

    /// Remove the file at `path`, or the link itself when it is one.
    pub(crate) fn remove_file(&self, path: &Path) -> io::Result<()> {
        let relative = relative_repair_path(self.base_dir, path, "removal target")?;
        #[cfg(unix)]
        {
            let components = repair_path_components(relative)?;
            let (parent, filename) = unix_repair_parent(&self.directory, &components, false)?;
            // SAFETY: the directory descriptor and C string remain valid for
            // the call. With no removal flags, `unlinkat` removes a file or
            // symlink entry without following the final component.
            let result = unsafe { libc::unlinkat(parent.as_raw_fd(), filename.as_ptr(), 0) };
            if result < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }
        #[cfg(windows)]
        {
            self.directory.remove_file(relative)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = relative;
            fs::remove_file(path)
        }
    }

    /// The staging folder `path` inside this directory, on Unix opened once
    /// beneath it without following a link.
    pub(crate) fn staging<'s>(&'s self, path: &'s Path) -> io::Result<RepairStaging<'s>> {
        #[cfg(unix)]
        {
            let relative = relative_repair_path(self.base_dir, path, "staging folder")?;
            let components = repair_path_components(relative)?;
            let (name, parents) = components.split_last().expect("checked non-empty");
            let mut parent = RepairParent::Base(&self.directory);
            for component in parents {
                parent = RepairParent::Below(open_directory_at(parent.file(), component, false)?);
            }
            let directory = open_directory_at(parent.file(), name, false)?;
            Ok(RepairStaging {
                root: self,
                directory,
            })
        }
        #[cfg(not(unix))]
        {
            relative_repair_path(self.base_dir, path, "staging folder")?;
            Ok(RepairStaging { root: self, path })
        }
    }
}

/// The staging folder of a repair, whose files are installed into the
/// [`RepairRoot`] it was opened under.
pub(crate) struct RepairStaging<'a> {
    root: &'a RepairRoot<'a>,
    #[cfg(unix)]
    directory: File,
    #[cfg(not(unix))]
    path: &'a Path,
}

impl RepairStaging<'_> {
    /// Rename the staged file `name` to `to`, a path inside the root.
    pub(crate) fn install(&self, name: &Path, to: &Path) -> io::Result<()> {
        #[cfg(unix)]
        {
            let to = relative_repair_path(self.root.base_dir, to, "rename destination")?;
            rename_at(&self.directory, name, &self.root.directory, to)
        }
        #[cfg(not(unix))]
        {
            self.root.rename(&self.path.join(name), to)
        }
    }

    /// Set the permission bits of the staged file `name` through a handle on
    /// the file itself, opened without following a link.
    #[cfg(unix)]
    pub(crate) fn set_mode(&self, name: &Path, mode: u32) -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let components = repair_path_components(name)?;
        let (parent, filename) = unix_repair_parent(&self.directory, &components, false)?;
        // Non-blocking, so a FIFO put in the file's place cannot hang the open.
        let flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK;
        // SAFETY: the directory descriptor and C string are valid for the
        // call, and the returned descriptor is immediately adopted by `File`.
        let fd = unsafe { libc::openat(parent.as_raw_fd(), filename.as_ptr(), flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `openat` returned a new, owned descriptor.
        let file = unsafe { File::from_raw_fd(fd) };
        file.set_permissions(fs::Permissions::from_mode(mode))
    }
}

/// Rename `from`, relative to `from_root`, to `to`, relative to `to_root`,
/// whose missing directories are created. No component of either is followed
/// when it is a link.
#[cfg(unix)]
fn rename_at(from_root: &File, from: &Path, to_root: &File, to: &Path) -> io::Result<()> {
    let from_components = repair_path_components(from)?;
    let to_components = repair_path_components(to)?;
    let (from_parent, from_name) = unix_repair_parent(from_root, &from_components, false)?;
    let (to_parent, to_name) = unix_repair_parent(to_root, &to_components, true)?;

    // SAFETY: both directory descriptors and C strings remain valid for the
    // call. `renameat` operates on the link entries themselves and therefore
    // does not follow either final path component.
    let result = unsafe {
        libc::renameat(
            from_parent.as_raw_fd(),
            from_name.as_ptr(),
            to_parent.as_raw_fd(),
            to_name.as_ptr(),
        )
    };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(windows)]
fn open_confined_output(base_dir: &Path, destination: &Path, create_new: bool) -> io::Result<File> {
    use cap_std::ambient_authority;
    use cap_std::fs::{Dir, OpenOptions as CapOpenOptions};

    let relative = destination.strip_prefix(base_dir).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "repair destination is outside the working directory",
        )
    })?;
    let components = repair_path_components(relative)?;
    let (filename, parent_components) = components.split_last().expect("checked non-empty");
    let mut directory = Dir::open_ambient_dir(base_dir, ambient_authority())?;

    for component in parent_components {
        match directory.symlink_metadata(component) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "repair destination traverses a link: {}",
                        destination.display()
                    ),
                ));
            }
            Ok(metadata) if !metadata.is_dir() => {
                return Err(io::Error::new(
                    io::ErrorKind::NotADirectory,
                    format!(
                        "repair destination parent is not a directory: {}",
                        destination.display()
                    ),
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                directory.create_dir(component)?;
            }
            Err(error) => return Err(error),
        }
        // cap-std resolves each component relative to the held directory
        // handle and refuses any link traversal that would escape the root.
        directory = directory.open_dir(component)?;
    }

    match directory.symlink_metadata(filename) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("repair destination is a link: {}", destination.display()),
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }

    let mut options = CapOpenOptions::new();
    if create_new {
        options.write(true).create_new(true);
    } else {
        options.write(true).create(true).truncate(false);
    }
    directory
        .open_with(filename, &options)
        .map(cap_std::fs::File::into_std)
}

#[cfg(not(any(unix, windows)))]
fn open_confined_output(base_dir: &Path, destination: &Path, create_new: bool) -> io::Result<File> {
    let relative = destination.strip_prefix(base_dir).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "repair destination is outside the working directory",
        )
    })?;
    let components = repair_path_components(relative)?;
    let mut current = base_dir.to_path_buf();
    for component in &components[..components.len() - 1] {
        current.push(component);
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("repair destination traverses a link: {}", current.display()),
                ));
            }
            Ok(metadata) if !metadata.is_dir() => {
                return Err(io::Error::new(
                    io::ErrorKind::NotADirectory,
                    format!(
                        "repair destination parent is not a directory: {}",
                        current.display()
                    ),
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&current)?;
                let metadata = fs::symlink_metadata(&current)?;
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("repair destination parent changed: {}", current.display()),
                    ));
                }
            }
            Err(error) => return Err(error),
        }
    }

    match fs::symlink_metadata(destination) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("repair destination is a link: {}", destination.display()),
        )),
        Ok(_) | Err(_) if create_new => OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(destination),
        Ok(_) | Err(_) => OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(destination),
    }
}

/// A [`FileAccess`] implementation that reads and writes files on disk.
///
/// Files are located by combining a base directory with the filename from the
/// PAR2 file descriptions. The mapping from [`FileId`] to filename is built
/// from the [`Par2FileSet`] at construction time.
///
/// Ranged reads and readahead advice go through one handle per file, kept
/// open for up to 32 files at a time and read at offsets, so the workers
/// reading one file share an open. A read under way keeps reading the file
/// it opened even if the path is replaced; a read that fails through a kept
/// handle is retried through the path only when the path still names that
/// same file, and otherwise returns its error. A write to a file drops its
/// handle. Sequential and range readers and whole-file reads open the file
/// themselves. On targets without positioned reads every ranged read opens
/// the file.
pub struct DiskFileAccess {
    /// Base directory where files are located.
    base_dir: PathBuf,
    /// Map from FileId to filename (populated from Par2FileSet).
    file_map: HashMap<FileId, String>,
    /// Repair outputs stay open for the accessor lifetime so a multi-slice
    /// repair does not reopen the same destination for every block.
    write_files: HashMap<FileId, File>,
    /// Source files kept open for reading.
    reads: ReadHandles,
}

impl DiskFileAccess {
    /// Create a new `DiskFileAccess` from a base directory and a PAR2 file set.
    ///
    /// Builds the internal file map from the file descriptions in the PAR2 set.
    pub fn new(base_dir: PathBuf, par2_set: &Par2FileSet) -> Self {
        let mut file_map = HashMap::new();
        for (file_id, desc) in &par2_set.files {
            file_map.insert(*file_id, desc.filename.clone());
        }
        Self {
            base_dir,
            file_map,
            write_files: HashMap::new(),
            reads: ReadHandles::default(),
        }
    }

    /// Resolve the full path for a given file ID.
    fn path_for(&self, file_id: &FileId) -> Option<PathBuf> {
        self.file_map
            .get(file_id)
            .map(|name| self.base_dir.join(name))
    }
}

impl FileAccess for DiskFileAccess {
    /// Reads of one file share one cached handle and read at offsets, so
    /// several threads can read a file without sharing a cursor.
    fn positioned_reads(&self, file_id: &FileId) -> bool {
        self.path_for(file_id).is_some()
    }

    /// Advice through the file's cached read handle, opening and caching it
    /// as a read would; on a target with no advice, opens nothing.
    fn advise(&self, file_id: &FileId, offset: u64, len: u64) -> io::Result<bool> {
        match self.path_for(file_id) {
            Some(path) => self.reads.advise(file_id, &path, offset, len),
            None => Ok(false),
        }
    }

    fn read_file_range(&self, file_id: &FileId, offset: u64, len: u64) -> io::Result<Vec<u8>> {
        let mut buf = vec![0u8; read_range_len(len)?];
        let n = self.read_file_range_into(file_id, offset, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    fn read_file_range_into(
        &self,
        file_id: &FileId,
        offset: u64,
        dst: &mut [u8],
    ) -> io::Result<usize> {
        let path = self
            .path_for(file_id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown file ID"))?;
        self.reads.read_into(file_id, &path, offset, dst)
    }

    fn open_sequential_reader(&self, file_id: &FileId) -> io::Result<Option<Box<dyn Read>>> {
        let path = self
            .path_for(file_id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown file ID"))?;
        self.reads.note_open();
        Ok(Some(Box::new(crate::file_cache::CacheAdvisedReader::open(
            &path,
        )?)))
    }

    fn open_range_reader(&self, file_id: &FileId) -> io::Result<Option<Box<dyn FileRangeReader>>> {
        let path = self
            .path_for(file_id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown file ID"))?;
        Ok(Some(Box::new(self.reads.open_path(&path)?)))
    }

    /// Recovery data comes from the set's volumes, never from source files.
    fn read_recovery_range_into(
        &self,
        exponent: u32,
        _offset: u64,
        _dst: &mut [u8],
    ) -> io::Result<()> {
        Err(crate::verify::no_recovery_data(exponent))
    }

    fn file_exists(&self, file_id: &FileId) -> bool {
        self.path_for(file_id).map(|p| p.exists()).unwrap_or(false)
    }

    fn file_length(&self, file_id: &FileId) -> Option<u64> {
        let path = self.path_for(file_id)?;
        // A pass asks a file's length before it reads the file, so this is
        // where a handle kept from an earlier pass is dropped: the reads
        // that follow open the file the path names now.
        self.reads.forget(file_id);
        fs::metadata(&path).ok().map(|m| m.len())
    }

    fn read_file(&self, file_id: &FileId) -> io::Result<Vec<u8>> {
        let path = self
            .path_for(file_id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown file ID"))?;
        self.reads.note_open();
        crate::file_cache::read_to_vec(&path)
    }

    fn write_file_range(&mut self, file_id: &FileId, offset: u64, data: &[u8]) -> io::Result<()> {
        let path = self
            .path_for(file_id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown file ID"))?;
        let file = if let Some(file) = self.write_files.get_mut(file_id) {
            file
        } else {
            let file = open_repair_output(&self.base_dir, &path)?;
            // Reads after a write go through a fresh open of the destination.
            self.reads.forget(file_id);
            self.write_files.entry(*file_id).or_insert(file)
        };
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(data)?;
        Ok(())
    }
}

/// A [`FileAccess`] that reads files through placement overrides.
///
/// Verification can use this to resolve a PAR2 file ID to the file currently
/// holding that content without mutating filenames on disk. Reads keep one
/// handle per file, as [`DiskFileAccess`] does.
pub struct PlacementFileAccess {
    base_dir: PathBuf,
    file_map: HashMap<FileId, String>,
    overrides: HashMap<FileId, String>,
    write_files: HashMap<FileId, File>,
    reads: ReadHandles,
}

impl PlacementFileAccess {
    pub fn new(
        base_dir: PathBuf,
        par2_set: &Par2FileSet,
        overrides: HashMap<FileId, String>,
    ) -> Self {
        let mut file_map = HashMap::new();
        for (file_id, desc) in &par2_set.files {
            file_map.insert(*file_id, desc.filename.clone());
        }
        Self {
            base_dir,
            file_map,
            overrides,
            write_files: HashMap::new(),
            reads: ReadHandles::default(),
        }
    }

    pub fn from_plan(base_dir: PathBuf, par2_set: &Par2FileSet, plan: &PlacementPlan) -> Self {
        let mut overrides = HashMap::new();

        for (a, b) in &plan.swaps {
            overrides.insert(a.file_id, a.current_name.clone());
            overrides.insert(b.file_id, b.current_name.clone());
        }
        for entry in &plan.renames {
            overrides.insert(entry.file_id, entry.current_name.clone());
        }

        Self::new(base_dir, par2_set, overrides)
    }

    fn path_for(&self, file_id: &FileId) -> Option<PathBuf> {
        let name = self
            .overrides
            .get(file_id)
            .or_else(|| self.file_map.get(file_id))?;
        Some(self.base_dir.join(name))
    }
}

impl FileAccess for PlacementFileAccess {
    /// Reads of one file share one cached handle and read at offsets, so
    /// several threads can read a file without sharing a cursor.
    fn positioned_reads(&self, file_id: &FileId) -> bool {
        self.path_for(file_id).is_some()
    }

    /// Advice through the file's cached read handle, opening and caching it
    /// as a read would; on a target with no advice, opens nothing.
    fn advise(&self, file_id: &FileId, offset: u64, len: u64) -> io::Result<bool> {
        match self.path_for(file_id) {
            Some(path) => self.reads.advise(file_id, &path, offset, len),
            None => Ok(false),
        }
    }

    fn read_file_range(&self, file_id: &FileId, offset: u64, len: u64) -> io::Result<Vec<u8>> {
        let mut buf = vec![0u8; read_range_len(len)?];
        let n = self.read_file_range_into(file_id, offset, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    fn read_file_range_into(
        &self,
        file_id: &FileId,
        offset: u64,
        dst: &mut [u8],
    ) -> io::Result<usize> {
        let path = self
            .path_for(file_id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown file ID"))?;
        self.reads.read_into(file_id, &path, offset, dst)
    }

    fn open_sequential_reader(&self, file_id: &FileId) -> io::Result<Option<Box<dyn Read>>> {
        let path = self
            .path_for(file_id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown file ID"))?;
        self.reads.note_open();
        Ok(Some(Box::new(crate::file_cache::CacheAdvisedReader::open(
            &path,
        )?)))
    }

    fn open_range_reader(&self, file_id: &FileId) -> io::Result<Option<Box<dyn FileRangeReader>>> {
        let path = self
            .path_for(file_id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown file ID"))?;
        Ok(Some(Box::new(self.reads.open_path(&path)?)))
    }

    /// Recovery data comes from the set's volumes, never from source files.
    fn read_recovery_range_into(
        &self,
        exponent: u32,
        _offset: u64,
        _dst: &mut [u8],
    ) -> io::Result<()> {
        Err(crate::verify::no_recovery_data(exponent))
    }

    fn file_exists(&self, file_id: &FileId) -> bool {
        self.path_for(file_id).map(|p| p.exists()).unwrap_or(false)
    }

    fn file_length(&self, file_id: &FileId) -> Option<u64> {
        let path = self.path_for(file_id)?;
        // A pass asks a file's length before it reads the file, so this is
        // where a handle kept from an earlier pass is dropped: the reads
        // that follow open the file the path names now.
        self.reads.forget(file_id);
        fs::metadata(&path).ok().map(|m| m.len())
    }

    fn read_file(&self, file_id: &FileId) -> io::Result<Vec<u8>> {
        let path = self
            .path_for(file_id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown file ID"))?;
        self.reads.note_open();
        crate::file_cache::read_to_vec(&path)
    }

    fn write_file_range(&mut self, file_id: &FileId, offset: u64, data: &[u8]) -> io::Result<()> {
        let path = self
            .path_for(file_id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown file ID"))?;
        let file = if let Some(file) = self.write_files.get_mut(file_id) {
            file
        } else {
            let file = open_repair_output(&self.base_dir, &path)?;
            // Reads after a write go through a fresh open of the destination.
            self.reads.forget(file_id);
            self.write_files.entry(*file_id).or_insert(file)
        };
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(data)?;
        Ok(())
    }
}

/// A [`FileAccess`] that searches multiple directories for files.
///
/// When reading a file, directories are searched in order: primary first, then
/// each additional search directory. The first directory containing the file wins.
/// Writes always go to the primary directory.
///
/// The directory a file is first found in serves its later reads and its
/// length too, so the directories are searched once per file rather than on
/// every read; a write to the file sends later reads to the primary
/// directory. `file_exists` searches every time.
pub struct MultiDirectoryFileAccess {
    primary: DiskFileAccess,
    search_dirs: Vec<DiskFileAccess>,
    /// The directory each file was found in by a read or a length (0 is the
    /// primary, `i + 1` search directory `i`), so the reads of one file look
    /// it up once instead of checking the directories on every read.
    found: std::sync::Mutex<HashMap<FileId, usize>>,
}

impl MultiDirectoryFileAccess {
    /// Create a new multi-directory accessor.
    ///
    /// `primary_dir` is the main directory for reads and writes.
    /// `search_dirs` are additional directories to search when a file isn't found
    /// in the primary (e.g., directories from duplicate NZB downloads).
    pub fn new(primary_dir: PathBuf, search_dirs: Vec<PathBuf>, par2_set: &Par2FileSet) -> Self {
        let primary = DiskFileAccess::new(primary_dir, par2_set);
        let search = search_dirs
            .into_iter()
            .map(|dir| DiskFileAccess::new(dir, par2_set))
            .collect();
        Self {
            primary,
            search_dirs: search,
            found: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Find which accessor can provide a given file.
    fn find_reader(&self, file_id: &FileId) -> Option<&DiskFileAccess> {
        if self.primary.file_exists(file_id) {
            return Some(&self.primary);
        }
        self.search_dirs.iter().find(|d| d.file_exists(file_id))
    }

    /// [`Self::find_reader`] for reads and lengths: the directory a file was
    /// first found in serves its later reads and its length too, until a
    /// write to the file, so the length and the bytes of one file come from
    /// one directory. `file_exists` still checks every directory.
    fn read_reader(&self, file_id: &FileId) -> Option<&DiskFileAccess> {
        let mut found = self
            .found
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let index = match found.get(file_id) {
            Some(index) => *index,
            None => {
                let index = if self.primary.file_exists(file_id) {
                    0
                } else {
                    1 + self
                        .search_dirs
                        .iter()
                        .position(|d| d.file_exists(file_id))?
                };
                found.insert(*file_id, index);
                index
            }
        };
        Some(match index {
            0 => &self.primary,
            index => &self.search_dirs[index - 1],
        })
    }
}

impl FileAccess for MultiDirectoryFileAccess {
    /// Reads go through the directory's [`DiskFileAccess`], which reads at
    /// offsets through one cached handle per file.
    fn positioned_reads(&self, _file_id: &FileId) -> bool {
        true
    }

    fn advise(&self, file_id: &FileId, offset: u64, len: u64) -> io::Result<bool> {
        match self.read_reader(file_id) {
            Some(accessor) => accessor.advise(file_id, offset, len),
            None => Ok(false),
        }
    }

    fn read_file_range(&self, file_id: &FileId, offset: u64, len: u64) -> io::Result<Vec<u8>> {
        match self.read_reader(file_id) {
            Some(accessor) => accessor.read_file_range(file_id, offset, len),
            None => Err(io::Error::new(
                io::ErrorKind::NotFound,
                "file not found in any directory",
            )),
        }
    }

    fn read_file_range_into(
        &self,
        file_id: &FileId,
        offset: u64,
        dst: &mut [u8],
    ) -> io::Result<usize> {
        match self.read_reader(file_id) {
            Some(accessor) => accessor.read_file_range_into(file_id, offset, dst),
            None => Err(io::Error::new(
                io::ErrorKind::NotFound,
                "file not found in any directory",
            )),
        }
    }

    fn open_sequential_reader(&self, file_id: &FileId) -> io::Result<Option<Box<dyn Read>>> {
        match self.read_reader(file_id) {
            Some(accessor) => accessor.open_sequential_reader(file_id),
            None => Err(io::Error::new(
                io::ErrorKind::NotFound,
                "file not found in any directory",
            )),
        }
    }

    fn open_range_reader(&self, file_id: &FileId) -> io::Result<Option<Box<dyn FileRangeReader>>> {
        match self.read_reader(file_id) {
            Some(accessor) => accessor.open_range_reader(file_id),
            None => Err(io::Error::new(
                io::ErrorKind::NotFound,
                "file not found in any directory",
            )),
        }
    }

    /// Recovery data comes from the set's volumes, never from source files.
    fn read_recovery_range_into(
        &self,
        exponent: u32,
        _offset: u64,
        _dst: &mut [u8],
    ) -> io::Result<()> {
        Err(crate::verify::no_recovery_data(exponent))
    }

    fn file_exists(&self, file_id: &FileId) -> bool {
        self.find_reader(file_id).is_some()
    }

    fn file_length(&self, file_id: &FileId) -> Option<u64> {
        self.read_reader(file_id)?.file_length(file_id)
    }

    fn read_file(&self, file_id: &FileId) -> io::Result<Vec<u8>> {
        match self.read_reader(file_id) {
            Some(accessor) => accessor.read_file(file_id),
            None => Err(io::Error::new(
                io::ErrorKind::NotFound,
                "file not found in any directory",
            )),
        }
    }

    fn write_file_range(&mut self, file_id: &FileId, offset: u64, data: &[u8]) -> io::Result<()> {
        // The write lands in the primary directory, which reads then prefer.
        self.found
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(file_id);
        self.primary.write_file_range(file_id, offset, data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checksum;
    use crate::checksum::SliceChecksumState;
    use crate::packet::header;
    use crate::par2_set::Par2FileSet;
    use crate::placement::scan_placement;
    use crate::types::SliceChecksum;
    use crate::verify::{FileStatus, verify_all};
    use md5::{Digest, Md5};
    use tempfile::TempDir;

    /// Helper to build a complete valid packet (header + body).
    fn make_full_packet(packet_type: &[u8; 16], body: &[u8], recovery_set_id: [u8; 16]) -> Vec<u8> {
        let length = (header::HEADER_SIZE + body.len()) as u64;
        let mut hash_input = Vec::new();
        hash_input.extend_from_slice(&recovery_set_id);
        hash_input.extend_from_slice(packet_type);
        hash_input.extend_from_slice(body);
        let packet_hash: [u8; 16] = Md5::digest(&hash_input).into();

        let mut data = Vec::new();
        data.extend_from_slice(header::MAGIC);
        data.extend_from_slice(&length.to_le_bytes());
        data.extend_from_slice(&packet_hash);
        data.extend_from_slice(&recovery_set_id);
        data.extend_from_slice(packet_type);
        data.extend_from_slice(body);
        data
    }

    /// Build a Par2FileSet for testing with a known filename.
    fn setup_par2_set(file_data: &[u8], slice_size: u64, filename: &str) -> (Par2FileSet, FileId) {
        let file_length = file_data.len() as u64;
        let hash_full = checksum::md5(file_data);
        let hash_16k_data = &file_data[..file_data.len().min(16384)];
        let hash_16k = checksum::md5(hash_16k_data);

        let mut id_input = Vec::new();
        id_input.extend_from_slice(&hash_16k);
        id_input.extend_from_slice(&file_length.to_le_bytes());
        id_input.extend_from_slice(filename.as_bytes());
        let file_id_bytes: [u8; 16] = Md5::digest(&id_input).into();
        let file_id = FileId::from_bytes(file_id_bytes);

        let num_slices = if file_length == 0 {
            0
        } else {
            file_length.div_ceil(slice_size) as usize
        };

        let mut checksums = Vec::new();
        for i in 0..num_slices {
            let offset = i as u64 * slice_size;
            let end = ((offset + slice_size) as usize).min(file_data.len());
            let slice_data = &file_data[offset as usize..end];
            let mut state = SliceChecksumState::new();
            state.update(slice_data);
            let pad_to = if (slice_data.len() as u64) < slice_size {
                Some(slice_size)
            } else {
                None
            };
            let (crc, md5) = state.finalize(pad_to);
            checksums.push(SliceChecksum { crc32: crc, md5 });
        }

        let mut main_body = Vec::new();
        main_body.extend_from_slice(&slice_size.to_le_bytes());
        main_body.extend_from_slice(&1u32.to_le_bytes());
        main_body.extend_from_slice(&file_id_bytes);
        let rsid: [u8; 16] = Md5::digest(&main_body).into();

        let mut fd_body = Vec::new();
        fd_body.extend_from_slice(&file_id_bytes);
        fd_body.extend_from_slice(&hash_full);
        fd_body.extend_from_slice(&hash_16k);
        fd_body.extend_from_slice(&file_length.to_le_bytes());
        fd_body.extend_from_slice(filename.as_bytes());
        while fd_body.len() % 4 != 0 {
            fd_body.push(0);
        }

        let mut ifsc_body = Vec::new();
        ifsc_body.extend_from_slice(&file_id_bytes);
        for cs in &checksums {
            ifsc_body.extend_from_slice(&cs.md5);
            ifsc_body.extend_from_slice(&cs.crc32.to_le_bytes());
        }

        let mut stream = Vec::new();
        stream.extend_from_slice(&make_full_packet(header::TYPE_MAIN, &main_body, rsid));
        stream.extend_from_slice(&make_full_packet(header::TYPE_FILE_DESC, &fd_body, rsid));
        stream.extend_from_slice(&make_full_packet(header::TYPE_IFSC, &ifsc_body, rsid));

        let set = Par2FileSet::from_files(&[&stream]).unwrap();
        (set, file_id)
    }

    fn setup_par2_set_multi(
        files: &[(&[u8], &str)],
        slice_size: u64,
    ) -> (Par2FileSet, Vec<FileId>) {
        let mut file_ids = Vec::new();
        let mut fd_bodies = Vec::new();
        let mut ifsc_bodies = Vec::new();

        for &(file_data, filename) in files {
            let file_length = file_data.len() as u64;
            let hash_full = checksum::md5(file_data);
            let hash_16k = checksum::md5(&file_data[..file_data.len().min(16384)]);

            let mut id_input = Vec::new();
            id_input.extend_from_slice(&hash_16k);
            id_input.extend_from_slice(&file_length.to_le_bytes());
            id_input.extend_from_slice(filename.as_bytes());
            let file_id_bytes: [u8; 16] = Md5::digest(&id_input).into();
            file_ids.push(FileId::from_bytes(file_id_bytes));

            let num_slices = if file_length == 0 {
                0
            } else {
                file_length.div_ceil(slice_size) as usize
            };

            let mut checksums = Vec::new();
            for i in 0..num_slices {
                let offset = i as u64 * slice_size;
                let end = ((offset + slice_size) as usize).min(file_data.len());
                let slice_data = &file_data[offset as usize..end];
                let mut state = SliceChecksumState::new();
                state.update(slice_data);
                let pad_to = if (slice_data.len() as u64) < slice_size {
                    Some(slice_size)
                } else {
                    None
                };
                let (crc, md5) = state.finalize(pad_to);
                checksums.push(SliceChecksum { crc32: crc, md5 });
            }

            let mut fd_body = Vec::new();
            fd_body.extend_from_slice(&file_id_bytes);
            fd_body.extend_from_slice(&hash_full);
            fd_body.extend_from_slice(&hash_16k);
            fd_body.extend_from_slice(&file_length.to_le_bytes());
            fd_body.extend_from_slice(filename.as_bytes());
            while fd_body.len() % 4 != 0 {
                fd_body.push(0);
            }
            fd_bodies.push(fd_body);

            let mut ifsc_body = Vec::new();
            ifsc_body.extend_from_slice(&file_id_bytes);
            for cs in &checksums {
                ifsc_body.extend_from_slice(&cs.md5);
                ifsc_body.extend_from_slice(&cs.crc32.to_le_bytes());
            }
            ifsc_bodies.push(ifsc_body);
        }

        let mut main_body = Vec::new();
        main_body.extend_from_slice(&slice_size.to_le_bytes());
        main_body.extend_from_slice(&(file_ids.len() as u32).to_le_bytes());
        for file_id in &file_ids {
            main_body.extend_from_slice(file_id.as_bytes());
        }
        let rsid: [u8; 16] = Md5::digest(&main_body).into();

        let mut stream = Vec::new();
        stream.extend_from_slice(&make_full_packet(header::TYPE_MAIN, &main_body, rsid));
        for fd_body in &fd_bodies {
            stream.extend_from_slice(&make_full_packet(header::TYPE_FILE_DESC, fd_body, rsid));
        }
        for ifsc_body in &ifsc_bodies {
            stream.extend_from_slice(&make_full_packet(header::TYPE_IFSC, ifsc_body, rsid));
        }

        let set = Par2FileSet::from_files(&[&stream]).unwrap();
        (set, file_ids)
    }

    #[test]
    fn disk_access_read_write_exists_length() {
        let dir = TempDir::new().unwrap();
        let file_data = b"Hello, PAR2 world!";
        let filename = "test.dat";

        // Write test file to tempdir
        std::fs::write(dir.path().join(filename), file_data).unwrap();

        let (par2_set, file_id) = setup_par2_set(file_data, 1024, filename);
        let mut access = DiskFileAccess::new(dir.path().to_path_buf(), &par2_set);

        // file_exists
        assert!(access.file_exists(&file_id));

        // file_length
        assert_eq!(access.file_length(&file_id), Some(file_data.len() as u64));

        // read_file
        let read_all = access.read_file(&file_id).unwrap();
        assert_eq!(read_all, file_data);

        // read_file_range
        let range = access.read_file_range(&file_id, 7, 4).unwrap();
        assert_eq!(&range, b"PAR2");

        // write_file_range
        access.write_file_range(&file_id, 7, b"par2").unwrap();
        access.write_file_range(&file_id, 11, b"!").unwrap();
        assert_eq!(access.write_files.len(), 1);
        let after_write = access.read_file_range(&file_id, 7, 4).unwrap();
        assert_eq!(&after_write, b"par2");
    }

    /// Reads and advice of one file go through one cached handle: once the
    /// first read has opened the file, later reads need no path at all, and
    /// a write drops the handle so the next read opens the file again.
    #[cfg(unix)]
    #[test]
    fn disk_access_reads_one_file_through_one_handle() {
        let dir = TempDir::new().unwrap();
        let file_data = b"Hello, PAR2 world!";
        let filename = "test.dat";
        let path = dir.path().join(filename);
        std::fs::write(&path, file_data).unwrap();
        let (par2_set, file_id) = setup_par2_set(file_data, 1024, filename);
        let mut access = DiskFileAccess::new(dir.path().to_path_buf(), &par2_set);
        let mut out = [0u8; 4];
        assert_eq!(
            access.read_file_range_into(&file_id, 7, &mut out).unwrap(),
            4
        );
        assert_eq!(&out, b"PAR2");
        std::fs::remove_file(&path).unwrap();
        assert_eq!(access.read_file_range(&file_id, 0, 5).unwrap(), b"Hello");
        access.advise(&file_id, 0, 4).unwrap();
        assert_eq!(access.reads.open.lock().unwrap().len(), 1);
        // The write recreates the path; the read after it sees the new file.
        access.write_file_range(&file_id, 0, b"hello").unwrap();
        assert!(access.reads.open.lock().unwrap().is_empty());
        assert_eq!(access.read_file_range(&file_id, 0, 5).unwrap(), b"hello");
    }

    /// A file replaced between two passes: the length check that opens the
    /// second pass drops the kept handle, so its reads see the replacement.
    #[cfg(unix)]
    #[test]
    fn disk_access_reads_a_replaced_file_after_a_length_check() {
        let dir = TempDir::new().unwrap();
        let file_data = b"Hello, PAR2 world!";
        let filename = "test.dat";
        let path = dir.path().join(filename);
        std::fs::write(&path, file_data).unwrap();
        let (par2_set, file_id) = setup_par2_set(file_data, 1024, filename);
        let access = DiskFileAccess::new(dir.path().to_path_buf(), &par2_set);
        assert_eq!(access.read_file_range(&file_id, 0, 5).unwrap(), b"Hello");
        let replacement = dir.path().join("replacement");
        std::fs::write(&replacement, b"HELLO, par2 WORLD!").unwrap();
        std::fs::rename(&replacement, &path).unwrap();
        assert_eq!(access.file_length(&file_id), Some(file_data.len() as u64));
        assert!(access.reads.open.lock().unwrap().is_empty());
        assert_eq!(access.read_file_range(&file_id, 0, 5).unwrap(), b"HELLO");
    }

    #[test]
    fn read_range_refuses_a_length_no_buffer_can_hold() {
        let dir = TempDir::new().unwrap();
        let filename = "test.dat";
        std::fs::write(dir.path().join(filename), b"data").unwrap();
        let (par2_set, file_id) = setup_par2_set(b"data", 1024, filename);
        let access = DiskFileAccess::new(dir.path().to_path_buf(), &par2_set);
        let error = access.read_file_range(&file_id, 0, u64::MAX).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(read_range_len(4096).unwrap(), 4096);
        assert_eq!(
            read_range_len(u64::from(u32::MAX) + 1).is_ok(),
            cfg!(target_pointer_width = "64")
        );
    }

    /// A file replaced while it is read: reads already under way keep reading
    /// the file they started on, and a read error on that handle never
    /// carries on from the replacement. The error is returned, the handle is
    /// dropped, and only a later read opens the path afresh. When the path
    /// still names the same file, the retry reads it and caches the new
    /// handle.
    #[cfg(unix)]
    #[test]
    fn a_failed_read_never_continues_from_a_replaced_file() {
        let dir = TempDir::new().unwrap();
        let filename = "test.dat";
        let path = dir.path().join(filename);
        std::fs::write(&path, b"original").unwrap();
        let (par2_set, file_id) = setup_par2_set(b"original", 1024, filename);
        let access = DiskFileAccess::new(dir.path().to_path_buf(), &par2_set);
        assert_eq!(access.read_file_range(&file_id, 0, 4).unwrap(), b"orig");
        let started = access.reads.get(&file_id, &path).unwrap();

        // Same file: the retry reads it and caches the fresh handle.
        let mut out = [0u8; 4];
        let read = access
            .reads
            .reread(
                &file_id,
                &path,
                &started,
                4,
                &mut out,
                io::Error::other("x"),
            )
            .unwrap();
        assert_eq!((read, &out), (4, b"inal"));
        assert_eq!(access.reads.open.lock().unwrap().len(), 1);

        // Replace the file mid-read.
        let started = access.reads.get(&file_id, &path).unwrap();
        let replacement = dir.path().join("replacement.dat");
        std::fs::write(&replacement, b"REPLACED").unwrap();
        std::fs::rename(&replacement, &path).unwrap();
        // Reads under way stay on the file they started on.
        assert_eq!(access.read_file_range(&file_id, 4, 4).unwrap(), b"inal");
        // A failed read returns its own error instead of reading the
        // replacement, and drops the handle.
        let error = access
            .reads
            .reread(
                &file_id,
                &path,
                &started,
                4,
                &mut out,
                io::Error::other("stale handle"),
            )
            .unwrap_err();
        assert_eq!(error.to_string(), "stale handle");
        assert_eq!(&out, b"inal", "nothing was read from the replacement");
        assert!(access.reads.open.lock().unwrap().is_empty());
        // The next read opens the path, which now names the replacement.
        assert_eq!(access.read_file_range(&file_id, 0, 4).unwrap(), b"REPL");
    }

    /// Opens per verification pass, by read shape, through `DiskFileAccess`
    /// and through `MultiDirectoryFileAccess` over a search directory: every
    /// read and every piece of advice for a file shares one open, so no shape
    /// opens a file more often than the sequential reader does, Prefetch
    /// opens exactly as often as Positioned, and a pass opens each file a
    /// handful of times however many reads it makes.
    #[test]
    fn no_read_shape_opens_a_file_more_than_the_sequential_reader() {
        use crate::read_strategy::ReadStrategy;
        use crate::verify::{VerifyOptions, verify_selected_file_ids_parallel_with_options};

        let slice_size = 64 * 1024u64;
        let pristine: Vec<u8> = (0..slice_size as usize * 300 + 4321)
            .map(|index| (index.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        let filename = "big.dat";
        let (par2_set, file_id) = setup_par2_set(&pristine, slice_size, filename);
        let mut damaged = pristine.clone();
        damaged[77 * slice_size as usize + 5] ^= 0x5a;
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(4)
            .build()
            .unwrap();
        let shapes = [
            ReadStrategy::Sequential,
            ReadStrategy::positioned(),
            ReadStrategy::prefetch(),
        ];
        for (label, data, complete) in [("clean", &pristine, true), ("damaged", &damaged, false)] {
            let primary = TempDir::new().unwrap();
            let search = TempDir::new().unwrap();
            std::fs::write(primary.path().join(filename), data).unwrap();
            std::fs::write(search.path().join(filename), data).unwrap();
            let opens = |strategy, multi: bool| {
                let options = VerifyOptions {
                    read_strategy: strategy,
                    ..VerifyOptions::default()
                };
                let empty = TempDir::new().unwrap();
                let (result, opened) = if multi {
                    let access = MultiDirectoryFileAccess::new(
                        empty.path().to_path_buf(),
                        vec![search.path().to_path_buf()],
                        &par2_set,
                    );
                    let result = pool.install(|| {
                        verify_selected_file_ids_parallel_with_options(
                            &par2_set,
                            &access,
                            &[file_id],
                            &options,
                        )
                    });
                    (
                        result,
                        access.search_dirs[0]
                            .reads
                            .opened
                            .load(std::sync::atomic::Ordering::Relaxed),
                    )
                } else {
                    let access = DiskFileAccess::new(primary.path().to_path_buf(), &par2_set);
                    let result = pool.install(|| {
                        verify_selected_file_ids_parallel_with_options(
                            &par2_set,
                            &access,
                            &[file_id],
                            &options,
                        )
                    });
                    (result, access.reads.opened.into_inner())
                };
                assert_eq!(
                    matches!(result.files[0].status, FileStatus::Complete),
                    complete,
                    "{label} {strategy:?}"
                );
                // The advice ran, one call per piece, where a piece of
                // advice used to open the file each time.
                let advice = options.read_diagnostics.source_advice();
                if matches!(strategy, ReadStrategy::Prefetch { .. })
                    && crate::read_strategy::ADVISES
                {
                    assert!(advice > 1, "{label} {strategy:?} {advice}");
                } else {
                    assert_eq!(advice, 0, "{label} {strategy:?}");
                }
                opened
            };
            for multi in [false, true] {
                let counts: Vec<usize> = shapes.iter().map(|shape| opens(*shape, multi)).collect();
                eprintln!("{label} multi={multi}: opens (seq, pos, pre) {counts:?}");
                let [sequential, positioned, prefetch] = counts[..] else {
                    unreachable!()
                };
                assert!(positioned <= sequential, "{label} multi={multi} {counts:?}");
                assert_eq!(prefetch, positioned, "{label} multi={multi} {counts:?}");
                assert!(sequential <= 4, "{label} multi={multi} {counts:?}");
            }
        }
    }

    #[test]
    fn disk_access_missing_file() {
        let dir = TempDir::new().unwrap();
        let file_data = b"data";
        let filename = "missing.dat";

        let (par2_set, file_id) = setup_par2_set(file_data, 1024, filename);
        let access = DiskFileAccess::new(dir.path().to_path_buf(), &par2_set);

        assert!(!access.file_exists(&file_id));
        assert_eq!(access.file_length(&file_id), None);
        assert!(access.read_file(&file_id).is_err());
    }

    #[test]
    fn disk_access_unknown_file_id() {
        let dir = TempDir::new().unwrap();
        let file_data = b"data";
        let filename = "test.dat";

        let (par2_set, _) = setup_par2_set(file_data, 1024, filename);
        let access = DiskFileAccess::new(dir.path().to_path_buf(), &par2_set);

        let unknown_id = FileId::from_bytes([0xFF; 16]);
        assert!(!access.file_exists(&unknown_id));
        assert_eq!(access.file_length(&unknown_id), None);
        assert!(access.read_file(&unknown_id).is_err());
    }

    #[test]
    fn disk_access_create_on_write() {
        let dir = TempDir::new().unwrap();
        let file_data = b"original";
        let filename = "newfile.dat";

        let (par2_set, file_id) = setup_par2_set(file_data, 1024, filename);
        let mut access = DiskFileAccess::new(dir.path().to_path_buf(), &par2_set);

        // File does not exist yet
        assert!(!access.file_exists(&file_id));

        // Write creates the file
        access.write_file_range(&file_id, 0, b"created").unwrap();
        assert!(access.file_exists(&file_id));

        let content = access.read_file(&file_id).unwrap();
        assert_eq!(&content, b"created");
    }

    #[test]
    fn truncate_within_base_trims_only_a_longer_regular_file() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("sub").join("data.bin");
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(&path, b"0123456789").unwrap();

        assert!(!truncate_within_base(dir.path(), &path, 10).unwrap());
        assert!(!truncate_within_base(dir.path(), &path, 11).unwrap());
        assert!(truncate_within_base(dir.path(), &path, 4).unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), b"0123");

        // Absent files and parents, and a directory, are left alone.
        assert!(!truncate_within_base(dir.path(), &dir.path().join("absent"), 0).unwrap());
        assert!(!truncate_within_base(dir.path(), &dir.path().join("no/such/file"), 0).unwrap());
        assert!(!truncate_within_base(dir.path(), &dir.path().join("sub"), 0).unwrap());
        // A path outside the base is refused.
        assert!(truncate_within_base(&dir.path().join("sub"), &path.join("../../x"), 0).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn truncate_within_base_never_follows_a_link() {
        let dir = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        let outside_path = outside.path().join("outside.dat");
        std::fs::write(&outside_path, b"outside stays unchanged").unwrap();

        // A link as the file itself is not a regular file: left alone.
        let link = dir.path().join("victim.dat");
        std::os::unix::fs::symlink(&outside_path, &link).unwrap();
        assert!(!truncate_within_base(dir.path(), &link, 3).unwrap());

        // A link as a parent directory is refused.
        std::os::unix::fs::symlink(outside.path(), dir.path().join("sub")).unwrap();
        let nested = dir.path().join("sub").join("outside.dat");
        assert!(truncate_within_base(dir.path(), &nested, 3).is_err());

        assert_eq!(
            std::fs::read(&outside_path).unwrap(),
            b"outside stays unchanged"
        );
    }

    #[cfg(unix)]
    #[test]
    fn disk_access_rejects_symlink_destination() {
        let dir = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        let outside_path = outside.path().join("outside.dat");
        std::fs::write(&outside_path, b"outside stays unchanged").unwrap();
        std::os::unix::fs::symlink(&outside_path, dir.path().join("victim.dat")).unwrap();

        let (par2_set, file_id) = setup_par2_set(b"repaired data", 1024, "victim.dat");
        let mut access = DiskFileAccess::new(dir.path().to_path_buf(), &par2_set);

        assert!(
            access
                .write_file_range(&file_id, 0, b"repaired data")
                .is_err()
        );
        assert_eq!(
            std::fs::read(&outside_path).unwrap(),
            b"outside stays unchanged"
        );
        assert!(
            std::fs::symlink_metadata(dir.path().join("victim.dat"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[cfg(unix)]
    #[test]
    fn disk_access_rejects_symlink_parent() {
        let dir = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        let outside_path = outside.path().join("victim.dat");
        std::fs::write(&outside_path, b"outside stays unchanged").unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("nested")).unwrap();

        let (par2_set, file_id) = setup_par2_set(b"repaired data", 1024, "nested/victim.dat");
        let mut access = DiskFileAccess::new(dir.path().to_path_buf(), &par2_set);

        assert!(
            access
                .write_file_range(&file_id, 0, b"repaired data")
                .is_err()
        );
        assert_eq!(
            std::fs::read(&outside_path).unwrap(),
            b"outside stays unchanged"
        );
        assert!(
            std::fs::symlink_metadata(dir.path().join("nested"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[cfg(unix)]
    #[test]
    fn rename_within_base_rejects_symlink_parent() {
        let dir = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        let source = dir.path().join("source.dat");
        let outside_target = outside.path().join("victim.dat");
        std::fs::write(&source, b"repaired data").unwrap();
        std::fs::write(&outside_target, b"outside stays unchanged").unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("nested")).unwrap();

        assert!(
            rename_within_base(dir.path(), &source, &dir.path().join("nested/victim.dat")).is_err()
        );
        assert_eq!(std::fs::read(&source).unwrap(), b"repaired data");
        assert_eq!(
            std::fs::read(&outside_target).unwrap(),
            b"outside stays unchanged"
        );
    }

    #[cfg(unix)]
    #[test]
    fn repair_root_stays_on_the_directory_it_opened() {
        let parent = TempDir::new().unwrap();
        let base = parent.path().join("job");
        let moved = parent.path().join("moved");
        let staging = base.join("staging");
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::write(base.join("target.dat"), b"original").unwrap();
        std::fs::write(staging.join("target.dat"), b"repaired").unwrap();

        let root = RepairRoot::open(&base).unwrap();
        let staged = root.staging(&staging).unwrap();
        // The path now names another directory with entries of the same names.
        std::fs::rename(&base, &moved).unwrap();
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::write(base.join("target.dat"), b"unrelated").unwrap();
        std::fs::write(base.join("target.dat.1"), b"unrelated backup").unwrap();
        std::fs::write(staging.join("target.dat"), b"unrelated staged").unwrap();

        let target = base.join("target.dat");
        let backup = base.join("target.dat.1");
        root.rename(&target, &backup).unwrap();
        staged.install(Path::new("target.dat"), &target).unwrap();
        assert_eq!(
            std::fs::read(moved.join("target.dat")).unwrap(),
            b"repaired"
        );
        assert_eq!(
            std::fs::read(moved.join("target.dat.1")).unwrap(),
            b"original"
        );
        root.remove_file(&backup).unwrap();
        assert!(!moved.join("target.dat.1").exists());

        assert_eq!(std::fs::read(&target).unwrap(), b"unrelated");
        assert_eq!(std::fs::read(&backup).unwrap(), b"unrelated backup");
        assert_eq!(
            std::fs::read(staging.join("target.dat")).unwrap(),
            b"unrelated staged"
        );
    }

    #[cfg(unix)]
    #[test]
    fn staged_mode_never_follows_a_link() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let dir = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        let victim = outside.path().join("victim.dat");
        std::fs::write(&victim, b"outside").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o600)).unwrap();
        let staging = dir.path().join("staging");
        std::fs::create_dir(&staging).unwrap();
        std::fs::write(staging.join("staged.dat"), b"staged").unwrap();
        std::os::unix::fs::symlink(&victim, staging.join("link.dat")).unwrap();
        std::os::unix::fs::symlink(outside.path(), staging.join("nested")).unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("swapped")).unwrap();

        let root = RepairRoot::open(dir.path()).unwrap();
        assert!(root.staging(&dir.path().join("swapped")).is_err());
        let staged = root.staging(&staging).unwrap();
        assert!(staged.set_mode(Path::new("link.dat"), 0o666).is_err());
        assert!(
            staged
                .set_mode(Path::new("nested/victim.dat"), 0o666)
                .is_err()
        );
        assert_eq!(mode(&victim), 0o600);
        staged.set_mode(Path::new("staged.dat"), 0o640).unwrap();
        assert_eq!(mode(&staging.join("staged.dat")), 0o640);
    }

    #[cfg(unix)]
    #[test]
    fn disk_access_allows_caller_selected_symlink_base() {
        let parent = TempDir::new().unwrap();
        let base = TempDir::new().unwrap();
        let base_link = parent.path().join("base-link");
        std::os::unix::fs::symlink(base.path(), &base_link).unwrap();

        let (par2_set, file_id) = setup_par2_set(b"repaired data", 1024, "created.dat");
        let mut access = DiskFileAccess::new(base_link, &par2_set);

        access
            .write_file_range(&file_id, 0, b"repaired data")
            .unwrap();
        assert_eq!(
            std::fs::read(base.path().join("created.dat")).unwrap(),
            b"repaired data"
        );
    }

    #[test]
    fn multi_dir_finds_file_in_secondary() {
        let primary = TempDir::new().unwrap();
        let secondary = TempDir::new().unwrap();
        let file_data = b"found in secondary";
        let filename = "target.dat";

        let (par2_set, file_id) = setup_par2_set(file_data, 1024, filename);

        // File only in secondary
        std::fs::write(secondary.path().join(filename), file_data).unwrap();

        let access = MultiDirectoryFileAccess::new(
            primary.path().to_path_buf(),
            vec![secondary.path().to_path_buf()],
            &par2_set,
        );

        assert!(access.file_exists(&file_id));
        assert_eq!(access.read_file(&file_id).unwrap(), file_data);
    }

    #[test]
    fn multi_dir_primary_wins() {
        let primary = TempDir::new().unwrap();
        let secondary = TempDir::new().unwrap();
        let filename = "target.dat";

        let (par2_set, file_id) = setup_par2_set(b"primary", 1024, filename);

        std::fs::write(primary.path().join(filename), b"primary").unwrap();
        std::fs::write(secondary.path().join(filename), b"secondary").unwrap();

        let access = MultiDirectoryFileAccess::new(
            primary.path().to_path_buf(),
            vec![secondary.path().to_path_buf()],
            &par2_set,
        );

        let content = access.read_file(&file_id).unwrap();
        assert_eq!(&content, b"primary");
    }

    #[test]
    fn multi_dir_write_goes_to_primary() {
        let primary = TempDir::new().unwrap();
        let secondary = TempDir::new().unwrap();
        let filename = "target.dat";

        let (par2_set, file_id) = setup_par2_set(b"data", 1024, filename);

        let mut access = MultiDirectoryFileAccess::new(
            primary.path().to_path_buf(),
            vec![secondary.path().to_path_buf()],
            &par2_set,
        );

        access.write_file_range(&file_id, 0, b"written").unwrap();
        assert!(primary.path().join(filename).exists());
        assert!(!secondary.path().join(filename).exists());
    }

    /// Reads of a file keep the directory they first found it in, and a write
    /// to the primary directory moves later reads there.
    #[test]
    fn multi_dir_reads_follow_a_write_to_primary() {
        let primary = TempDir::new().unwrap();
        let secondary = TempDir::new().unwrap();
        let filename = "target.dat";
        std::fs::write(secondary.path().join(filename), b"old!").unwrap();
        let (par2_set, file_id) = setup_par2_set(b"old!", 1024, filename);
        let mut access = MultiDirectoryFileAccess::new(
            primary.path().to_path_buf(),
            vec![secondary.path().to_path_buf()],
            &par2_set,
        );
        assert_eq!(access.read_file_range(&file_id, 0, 4).unwrap(), b"old!");
        assert_eq!(access.found.lock().unwrap().get(&file_id), Some(&1));
        access.write_file_range(&file_id, 0, b"new!").unwrap();
        assert_eq!(access.read_file_range(&file_id, 0, 4).unwrap(), b"new!");
        assert_eq!(access.found.lock().unwrap().get(&file_id), Some(&0));
    }

    #[test]
    fn multi_dir_not_found_anywhere() {
        let primary = TempDir::new().unwrap();
        let secondary = TempDir::new().unwrap();

        let (par2_set, file_id) = setup_par2_set(b"data", 1024, "missing.dat");

        let access = MultiDirectoryFileAccess::new(
            primary.path().to_path_buf(),
            vec![secondary.path().to_path_buf()],
            &par2_set,
        );

        assert!(!access.file_exists(&file_id));
        assert!(access.read_file(&file_id).is_err());
    }

    /// A reader that hands back at most `cap` bytes per `read`, the way
    /// wasmtime's WASI preview1 `fd_read` caps every transfer at 64 KiB for a
    /// guest with shared linear memory (`wasm32-wasip1-threads`).
    struct CappedReader<'a> {
        data: &'a [u8],
        cap: usize,
    }

    impl Read for CappedReader<'_> {
        fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
            let take = dst.len().min(self.cap).min(self.data.len());
            dst[..take].copy_from_slice(&self.data[..take]);
            self.data = &self.data[take..];
            Ok(take)
        }
    }

    #[test]
    fn read_filled_fills_across_short_reads() {
        let data: Vec<u8> = (0..200_000u32).map(|i| i as u8).collect();
        let mut reader = CappedReader {
            data: &data,
            cap: 65_536,
        };
        let mut dst = vec![0u8; data.len()];

        let filled = read_filled(&mut reader, &mut dst).unwrap();

        assert_eq!(filled, data.len(), "a capped reader must still fill dst");
        assert_eq!(dst, data);
    }

    #[test]
    fn read_filled_stops_at_end_of_input() {
        let data = vec![7u8; 100];
        let mut reader = CappedReader {
            data: &data,
            cap: 8,
        };
        let mut dst = vec![0u8; 512];

        let filled = read_filled(&mut reader, &mut dst).unwrap();

        assert_eq!(filled, data.len());
        assert!(dst[data.len()..].iter().all(|&byte| byte == 0));
    }

    /// A truncated `read_file_range_into` is read as end-of-file by every
    /// caller in `verify.rs`, so a disk-backed [`FileAccess`] that returns one
    /// short read reports intact slices as damaged. This is the contract that
    /// PAR2 repair on `wasm32-wasip1-threads` violated: the host capped each
    /// `fd_read` at 64 KiB and the staged file — byte-perfect on disk — failed
    /// its own post-repair readback.
    #[test]
    fn disk_access_read_file_range_fills_beyond_one_host_read() {
        let dir = TempDir::new().unwrap();
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let (par2_set, file_id) = setup_par2_set(&data, 65_536, "big.dat");
        std::fs::write(dir.path().join("big.dat"), &data).unwrap();

        let access = DiskFileAccess::new(dir.path().to_path_buf(), &par2_set);

        let mut dst = vec![0u8; data.len()];
        let read = access.read_file_range_into(&file_id, 0, &mut dst).unwrap();
        assert_eq!(read, data.len());
        assert_eq!(dst, data);

        let owned = access
            .read_file_range(&file_id, 0, data.len() as u64)
            .unwrap();
        assert_eq!(owned, data);
    }

    #[test]
    fn placement_access_verifies_swapped_valid_names() {
        let dir = TempDir::new().unwrap();
        let data_a = b"placement-aware file A data";
        let data_b = b"placement-aware file B data";

        let (par2_set, _ids) =
            setup_par2_set_multi(&[(data_a, "file_a.rar"), (data_b, "file_b.rar")], 1024);

        std::fs::write(dir.path().join("file_a.rar"), data_b).unwrap();
        std::fs::write(dir.path().join("file_b.rar"), data_a).unwrap();

        let plan = scan_placement(dir.path(), &par2_set).unwrap();
        let access = PlacementFileAccess::from_plan(dir.path().to_path_buf(), &par2_set, &plan);
        let result = verify_all(&par2_set, &access);

        assert_eq!(result.total_missing_blocks, 0);
        assert!(
            result
                .files
                .iter()
                .all(|file| matches!(file.status, FileStatus::Complete))
        );
    }
}
