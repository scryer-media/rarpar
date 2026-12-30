//! Whole-file clones for repair staging, and the other calls the staging needs
//! straight from the system: a no-replace rename, a directory open that follows
//! no link, and a mode change by name. A clone shares the original's extents;
//! only the blocks a repair later writes are copied.

use std::io;
use std::os::fd::{AsFd, AsRawFd};

use crate::source::SourceSnapshot;

/// Whether a refused clone means only that this file cannot be cloned here:
/// the filesystem has no clones, the two files are on different devices, or
/// the file refuses the operation. The caller stages by copying instead.
pub(crate) fn unsupported(error: &io::Error) -> bool {
    error.raw_os_error().is_some_and(|code| {
        code == libc::EOPNOTSUPP
            || code == libc::ENOTSUP
            || code == libc::EXDEV
            || code == libc::EINVAL
            || code == libc::ENOTTY
            || code == libc::EPERM
    })
}

/// Whether a refused clone says the staging filesystem has no clones at all,
/// so no later output of the same repair asks again. `EINVAL` is not one: a
/// reflink filesystem can refuse a single file (an inline extent, say) and
/// still clone the next.
pub(super) fn never(error: &io::Error) -> bool {
    error.raw_os_error().is_some_and(|code| {
        code == libc::EOPNOTSUPP || code == libc::ENOTSUP || code == libc::ENOTTY
    })
}

/// Whether the open file with `metadata` is the regular file `source`
/// snapshots, so that a clone of it holds the bytes that snapshot describes.
/// A macOS clone also keeps the original's mode and file flags, and the staged
/// file must be writable and removable.
pub(crate) fn is_source(metadata: &std::fs::Metadata, source: SourceSnapshot) -> bool {
    #[cfg(target_os = "macos")]
    let writable = {
        use std::os::macos::fs::MetadataExt;
        use std::os::unix::fs::PermissionsExt;
        // An immutable or append-only clone could be neither written nor
        // removed.
        const LOCKED: u32 =
            libc::UF_IMMUTABLE | libc::UF_APPEND | libc::SF_IMMUTABLE | libc::SF_APPEND;
        metadata.permissions().mode() & 0o200 != 0 && metadata.st_flags() & LOCKED == 0
    };
    #[cfg(target_os = "linux")]
    let writable = true;
    metadata.is_file() && writable && crate::source::disk_snapshot(metadata) == source
}

/// Create `name` in `directory` as a clone of the open file `source`. The
/// name must not exist, exactly as for a `create_new` open.
#[cfg(target_os = "macos")]
pub(super) fn clone_new(
    source: &impl AsFd,
    directory: &impl AsFd,
    name: &std::ffi::OsStr,
) -> io::Result<()> {
    clone_at(source, directory.as_fd().as_raw_fd(), name)
}

/// Create `path` as a clone of the open file `source`, relative to the
/// working directory when it is relative. It must not exist.
#[cfg(target_os = "macos")]
pub(crate) fn clone_path(source: &impl AsFd, path: &std::path::Path) -> io::Result<()> {
    clone_at(source, libc::AT_FDCWD, path.as_os_str())
}

#[cfg(target_os = "macos")]
fn clone_at(
    source: &impl AsFd,
    directory: std::os::fd::RawFd,
    name: &std::ffi::OsStr,
) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    // <sys/clonefile.h>
    const CLONE_NOFOLLOW: u32 = 0x0001;
    const CLONE_NOOWNERCOPY: u32 = 0x0002;
    let name = std::ffi::CString::new(name.as_bytes())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: the source descriptor is borrowed for the duration of the call,
    // `directory` is a descriptor the caller holds or `AT_FDCWD`, and `name`
    // is a NUL-terminated string that outlives the call.
    let result = unsafe {
        libc::fclonefileat(
            source.as_fd().as_raw_fd(),
            directory,
            name.as_ptr(),
            CLONE_NOFOLLOW | CLONE_NOOWNERCOPY,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Replace the contents of the open, writable file `target` with a clone of
/// the open file `source`.
#[cfg(target_os = "linux")]
pub(crate) fn clone_into(source: &impl AsFd, target: &impl AsFd) -> io::Result<()> {
    // SAFETY: both descriptors are borrowed for the duration of the call, and
    // FICLONE takes the source descriptor by value.
    let result = unsafe {
        libc::ioctl(
            target.as_fd().as_raw_fd(),
            libc::FICLONE,
            source.as_fd().as_raw_fd(),
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Copy up to `len` bytes at `from` in the open file `source` to `to` in the
/// open, writable file `target`, inside the kernel, and return how many it
/// copied: zero only at the end of `source`.
#[cfg(target_os = "linux")]
pub(crate) fn copy_range(
    source: &impl AsFd,
    from: u64,
    target: &impl AsFd,
    to: u64,
    len: u64,
) -> io::Result<usize> {
    let offset =
        |at: u64| i64::try_from(at).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput));
    let (mut from, mut to) = (offset(from)?, offset(to)?);
    let len = usize::try_from(len).unwrap_or(usize::MAX).min(1 << 30);
    // SAFETY: both descriptors are borrowed for the duration of the call, and
    // the two offsets are 64-bit locals the call reads and advances.
    let copied = unsafe {
        libc::copy_file_range(
            source.as_fd().as_raw_fd(),
            (&raw mut from).cast(),
            target.as_fd().as_raw_fd(),
            (&raw mut to).cast(),
            len,
            0,
        )
    };
    usize::try_from(copied).map_err(|_| io::Error::last_os_error())
}

/// Whether a refused in-kernel copy means only that these two files cannot
/// be copied that way: an old kernel, two filesystems the kernel will not
/// copy between, or a file that refuses it. The caller copies through a
/// buffer instead.
#[cfg(target_os = "linux")]
pub(crate) fn copy_unsupported(error: &io::Error) -> bool {
    error.raw_os_error().is_some_and(|code| {
        code == libc::ENOSYS
            || code == libc::EXDEV
            || code == libc::EINVAL
            || code == libc::EOPNOTSUPP
            || code == libc::EBADF
            || code == libc::EPERM
            || code == libc::ETXTBSY
    })
}

/// Rename `from` in `from_dir` to `to` in `to_dir` without replacing a file
/// already at `to`: the kernel claims the name in the rename itself, and an
/// occupied name fails with `AlreadyExists`.
pub(super) fn rename_noreplace(
    from_dir: &impl AsFd,
    from: &std::ffi::OsStr,
    to_dir: &impl AsFd,
    to: &std::ffi::OsStr,
) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let from = std::ffi::CString::new(from.as_bytes())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let to = std::ffi::CString::new(to.as_bytes())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: both directory descriptors are borrowed for the duration of the
    // call, and both names are NUL-terminated strings that outlive it.
    #[cfg(target_os = "linux")]
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            from_dir.as_fd().as_raw_fd(),
            from.as_ptr(),
            to_dir.as_fd().as_raw_fd(),
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    // SAFETY: as above.
    #[cfg(target_os = "macos")]
    let result = unsafe {
        libc::renameatx_np(
            from_dir.as_fd().as_raw_fd(),
            from.as_ptr(),
            to_dir.as_fd().as_raw_fd(),
            to.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Open the directory `name` in `parent`, failing with `ELOOP` or `ENOTDIR`
/// when a link or anything else is at the name. `name` is one component.
pub(super) fn open_dir_nofollow(
    parent: &impl AsFd,
    name: &std::ffi::OsStr,
) -> io::Result<std::fs::File> {
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;
    // A path-only handle, which a directory without read permission allows.
    #[cfg(target_os = "linux")]
    const ACCESS: libc::c_int = libc::O_PATH;
    #[cfg(target_os = "macos")]
    const ACCESS: libc::c_int = libc::O_RDONLY;
    let name = std::ffi::CString::new(name.as_bytes())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: the directory descriptor is borrowed for the duration of the
    // call, and `name` is a NUL-terminated string that outlives it. Without
    // `O_CREAT` the call takes no mode.
    let descriptor = unsafe {
        libc::openat(
            parent.as_fd().as_raw_fd(),
            name.as_ptr(),
            ACCESS | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if descriptor < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call returned a new descriptor nothing else owns.
    Ok(unsafe { std::fs::File::from_raw_fd(descriptor) })
}

/// Set the permission bits of the file `name` in `directory`, which the caller
/// keeps private: the call follows a link at the name.
pub(super) fn set_mode(directory: &impl AsFd, name: &std::ffi::OsStr, mode: u32) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let name = std::ffi::CString::new(name.as_bytes())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // `mode_t` is 16 bits on macOS; the permission bits fit either way.
    #[allow(clippy::unnecessary_cast, clippy::cast_possible_truncation)]
    let mode = (mode & 0o777) as libc::mode_t;
    // SAFETY: the directory descriptor is borrowed for the duration of the
    // call, and `name` is a NUL-terminated string that outlives it.
    let result = unsafe { libc::fchmodat(directory.as_fd().as_raw_fd(), name.as_ptr(), mode, 0) };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Whether a refused no-replace rename means only that this kernel or
/// filesystem has no such rename, so the caller checks the name instead.
pub(super) fn noreplace_unsupported(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(code) if code == libc::EINVAL
        || code == libc::ENOSYS
        || code == libc::ENOTSUP
        || code == libc::EOPNOTSUPP)
}
