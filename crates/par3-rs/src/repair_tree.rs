//! Capability-relative destination and staging operations for repair.

use cap_std::ambient_authority;
#[cfg(unix)]
use cap_std::fs::DirBuilder;
use cap_std::fs::{Dir, OpenOptions};
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[path = "repair_tree_clone.rs"]
#[allow(unsafe_code)]
pub(crate) mod clone;
#[cfg(windows)]
#[path = "repair_tree_windows.rs"]
#[allow(unsafe_code)]
pub(crate) mod windows;
#[cfg(unix)]
use cap_std::fs::DirBuilderExt;
use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs::File as StdFile;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use unicode_normalization::UnicodeNormalization;

use crate::runtime::{EngineError, EngineFile, EngineResult, ExecutionOptions};
use crate::source::{SourceAccess, SourceId, SourceSnapshot};

static STAGE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

// Makes every clone attempt on this thread fail as one across devices does,
// so the copy fallback is exercised without a second filesystem.
#[cfg(test)]
thread_local! {
    pub(crate) static REFUSE_CLONES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

// Makes only the next repair clone attempt on this thread fail with this error.
#[cfg(test)]
thread_local! {
    pub(crate) static REFUSE_NEXT_CLONE: std::cell::Cell<Option<i32>> = const { std::cell::Cell::new(None) };
}

// Directory capabilities consume the same budget as data files. Field order
// closes the OS handle before its reservation is returned.
struct BudgetedDir {
    dir: Dir,
    _lease: Option<crate::runtime::HandleLease>,
    options: Option<ExecutionOptions>,
}

impl std::ops::Deref for BudgetedDir {
    type Target = Dir;
    fn deref(&self) -> &Dir {
        &self.dir
    }
}

impl BudgetedDir {
    fn lease(
        options: Option<&ExecutionOptions>,
    ) -> io::Result<Option<crate::runtime::HandleLease>> {
        let Some(options) = options else {
            return Ok(None);
        };
        // Cleanup and identity checks still need capabilities after cancellation.
        // Their leases obey the ceiling without restarting canceled data work.
        // Idle cached handles are closed before a capability is refused.
        let lease = options
            .handles
            .acquire_within(options.open_handles)
            .map_err(io::Error::other)?;
        Ok(Some(lease))
    }

    fn acquire(&self) -> io::Result<Option<crate::runtime::HandleLease>> {
        Self::lease(self.options.as_ref())
    }

    fn open(
        options: Option<ExecutionOptions>,
        open: impl FnOnce() -> io::Result<Dir>,
    ) -> io::Result<Self> {
        let lease = Self::lease(options.as_ref())?;
        Ok(Self {
            dir: open()?,
            _lease: lease,
            options,
        })
    }

    #[cfg(test)]
    fn try_clone(&self) -> io::Result<Self> {
        Self::open(self.options.clone(), || self.dir.try_clone())
    }

    /// Open the directory `name` in this one, refusing a link there.
    fn open_child(&self, name: &OsStr) -> io::Result<Self> {
        Self::open(self.options.clone(), || open_dir_nofollow(&self.dir, name))
    }

    /// [`Self::open_child`] under a lease the caller already holds, so that a
    /// directory is never created that the budget then refuses to open.
    fn open_child_leased(
        &self,
        lease: Option<crate::runtime::HandleLease>,
        name: &OsStr,
    ) -> io::Result<Self> {
        Ok(Self {
            dir: open_dir_nofollow(&self.dir, name)?,
            _lease: lease,
            options: self.options.clone(),
        })
    }

    fn create_private_dir(&self, name: &OsStr) -> io::Result<Self> {
        Self::open(self.options.clone(), || {
            #[cfg(windows)]
            {
                windows::create_private_dir(&self.dir, name)
            }
            #[cfg(unix)]
            {
                use cap_std::fs::PermissionsExt;
                let mut builder = DirBuilder::new();
                builder.mode(0o700);
                self.dir.create_dir_with(name, &builder)?;
                let stage = open_dir_nofollow(&self.dir, name)?;
                if stage.dir_metadata()?.permissions().mode() & 0o077 != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "staging directory is not private",
                    ));
                }
                Ok(stage)
            }
        })
    }
}

/// Open the directory `name`, one component, in `parent`. The open itself
/// refuses a link, so one put there after the caller looked at the name is
/// never followed.
fn open_dir_nofollow(parent: &Dir, name: &OsStr) -> io::Result<Dir> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        clone::open_dir_nofollow(parent, name)
            .map(Dir::from_std_file)
            .map_err(|error| match error.raw_os_error() {
                Some(libc::ELOOP | libc::ENOTDIR) => replaced_parent(),
                _ => error,
            })
    }
    #[cfg(windows)]
    {
        let directory = windows::open_dir_nofollow(parent, name)?;
        let metadata = directory.metadata()?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(replaced_parent());
        }
        Ok(Dir::from_std_file(directory))
    }
    // No way to ask for such an open here: what was opened must be the
    // directory the name itself holds.
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        use cap_std::fs::MetadataExt;
        let directory = parent.open_dir(name)?;
        let opened = directory.dir_metadata()?;
        let named = parent.symlink_metadata(name)?;
        if !named.is_dir() || (named.dev(), named.ino()) != (opened.dev(), opened.ino()) {
            return Err(replaced_parent());
        }
        Ok(directory)
    }
}

fn replaced_parent() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "repair destination parent was replaced by a link or a file",
    )
}

/// The device and inode of a file a repair patches in place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
pub(crate) struct FileIdentity(u64, u64);

pub(crate) struct Destination {
    pub(crate) relative: PathBuf,
    pub(crate) display: PathBuf,
}

pub(crate) struct RepairTree {
    base: PathBuf,
    root: BudgetedDir,
    stage_component: OsString,
    stage: Option<BudgetedDir>,
    /// The staging filesystem refused a clone outright; stop asking.
    #[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
    clones_refused: AtomicBool,
}

impl RepairTree {
    pub(crate) fn new<'a>(
        base: &Path,
        protected_paths: impl IntoIterator<Item = &'a str>,
    ) -> io::Result<Self> {
        Self::with_options(base, protected_paths, None)
    }

    pub(crate) fn new_budgeted<'a>(
        base: &Path,
        protected_paths: impl IntoIterator<Item = &'a str>,
        options: &ExecutionOptions,
    ) -> io::Result<Self> {
        Self::with_options(base, protected_paths, Some(options.clone()))
    }

    fn with_options<'a>(
        base: &Path,
        protected_paths: impl IntoIterator<Item = &'a str>,
        options: Option<ExecutionOptions>,
    ) -> io::Result<Self> {
        let root = BudgetedDir::open(options, || Dir::open_ambient_dir(base, ambient_authority()))?;
        let reserved: HashSet<String> = protected_paths
            .into_iter()
            .filter_map(|path| path.split('/').next())
            .map(canonical_key)
            .collect();
        for _ in 0..128 {
            let sequence = STAGE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let candidate = format!(".par3-stage-{}-{sequence}", std::process::id());
            if reserved.contains(&canonical_key(&candidate)) {
                continue;
            }
            match root.create_private_dir(OsStr::new(&candidate)) {
                Ok(stage) => {
                    return Ok(Self {
                        base: base.to_owned(),
                        root,
                        stage_component: candidate.into(),
                        stage: Some(stage),
                        clones_refused: AtomicBool::new(false),
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "repair staging directory names exhausted",
        ))
    }

    pub(crate) fn destination(&self, relative: &str) -> io::Result<Destination> {
        let destination = self.unresolved_destination(relative)?;
        let _ = self.destination_parent(&destination.relative, true)?;
        Ok(destination)
    }

    pub(crate) fn unresolved_destination(&self, relative: &str) -> io::Result<Destination> {
        crate::paths::validate_relative_path(relative)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let relative = PathBuf::from(relative);
        Ok(Destination {
            display: self.base.join(&relative),
            relative,
        })
    }

    pub(crate) fn check_existing_destination(&self, destination: &Destination) -> io::Result<()> {
        let mut components: Vec<_> = destination
            .relative
            .components()
            .filter_map(|component| match component {
                Component::Normal(component) => Some(component.to_os_string()),
                _ => None,
            })
            .collect();
        let filename = components
            .pop()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "repair path is empty"))?;
        let mut directory = ParentDir::Root(&self.root);
        for component in components {
            match directory.symlink_metadata(&component) {
                Ok(metadata) if metadata.file_type().is_symlink() => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "repair destination traverses a symbolic link",
                    ));
                }
                Ok(metadata) if !metadata.is_dir() => {
                    return Err(io::Error::new(
                        io::ErrorKind::NotADirectory,
                        "repair destination parent is not a directory",
                    ));
                }
                Ok(_) => directory = ParentDir::Below(directory.open_child(&component)?),
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(error) => return Err(error),
            }
        }
        match directory.symlink_metadata(filename) {
            Ok(metadata) if metadata.file_type().is_symlink() => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "repair destination is a symbolic link",
            )),
            Ok(_) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    #[cfg(test)]
    pub(crate) fn create_stage(
        &self,
        index: usize,
        len: u64,
        options: &ExecutionOptions,
    ) -> EngineResult<(OsString, PathBuf)> {
        self.create_stage_registered(index, len, options, &mut Vec::new())
    }

    pub(crate) fn create_stage_registered(
        &self,
        index: usize,
        len: u64,
        options: &ExecutionOptions,
        outputs: &mut Vec<PathBuf>,
    ) -> EngineResult<(OsString, PathBuf)> {
        let name = format!(".par3-repair-{index}.tmp");
        let mut open = OpenOptions::new();
        open.write(true).create_new(true);
        let file = EngineFile::open_with(options, || {
            self.stage()
                .open_with(&name, &open)
                .map(cap_std::fs::File::into_std)
        })?;
        let display = self.base.join(&self.stage_component).join(&name);
        outputs.push(display.clone());
        if let Err(error) = file.set_len(len) {
            drop(file);
            if self.stage().remove_file(&name).is_ok() {
                outputs.retain(|path| path != &display);
            }
            return Err(error.into());
        }
        Ok((name.into(), display))
    }

    /// Stage output `index` as [`Self::create_stage_registered`] does, or, given
    /// `clone_from`, as a clone of that source's local file when its registry
    /// hands one over through [`SourceAccess::open_file`], it is the regular
    /// file the snapshot describes, and the filesystem can share its extents.
    /// Returns whether the staged file is such a clone; one holds the
    /// snapshot's bytes, cut or zero-extended to `len`.
    ///
    /// The file is identified from the registry's own handle and the clone is
    /// taken from the same handle, so neither a name swapped after the check
    /// nor a file the registry did not hand over is ever cloned. The clone
    /// holds the bytes as they were when it was taken, so the caller still
    /// checks the source afterwards.
    ///
    /// [`SourceAccess::open_file`]: crate::source::SourceAccess::open_file
    pub(crate) fn create_stage_from(
        &self,
        index: usize,
        len: u64,
        options: &ExecutionOptions,
        outputs: &mut Vec<PathBuf>,
        clone_from: Option<(&dyn SourceAccess, SourceId, SourceSnapshot)>,
    ) -> EngineResult<(OsString, PathBuf, bool)> {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        if let Some((access, id, source)) = clone_from
            && let Some(staged) =
                self.clone_stage(index, len, options, outputs, access, id, source)?
        {
            return Ok(staged);
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        let _ = clone_from;
        let (name, display) = self.create_stage_registered(index, len, options, outputs)?;
        Ok((name, display, false))
    }

    /// The clone half of [`Self::create_stage_from`]; `None` when nothing was
    /// staged and the caller should create the file instead.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[allow(clippy::too_many_arguments)]
    fn clone_stage(
        &self,
        index: usize,
        len: u64,
        options: &ExecutionOptions,
        outputs: &mut Vec<PathBuf>,
        access: &dyn SourceAccess,
        id: SourceId,
        source: SourceSnapshot,
    ) -> EngineResult<Option<(OsString, PathBuf, bool)>> {
        if self.clones_refused.load(Ordering::Relaxed) {
            return Ok(None);
        }
        // The registry's own handle: a disk registry returns the one it caches,
        // so a clone costs no open and a refused one costs nothing.
        let Some(original) = access.open_file(id).ok().flatten() else {
            return Ok(None);
        };
        if !clone::is_source(&original.0.metadata()?, source) {
            return Ok(None);
        }
        let name = format!(".par3-repair-{index}.tmp");
        let display = self.base.join(&self.stage_component).join(&name);
        #[cfg(test)]
        let refused = REFUSE_NEXT_CLONE.with(std::cell::Cell::take).or_else(|| {
            REFUSE_CLONES
                .with(std::cell::Cell::get)
                .then_some(libc::EXDEV)
        });
        #[cfg(not(test))]
        let refused: Option<i32> = None;
        let refusal = |error: &io::Error| {
            tracing::debug!(%error, "PAR3 repair staging copies instead of cloning");
            if clone::never(error) {
                self.clones_refused.store(true, Ordering::Relaxed);
            }
        };
        let discard = |file: Option<EngineFile>, outputs: &mut Vec<PathBuf>| {
            drop(file);
            if self.stage().remove_file(&name).is_ok() {
                outputs.retain(|path| path != &display);
            }
        };
        #[cfg(target_os = "macos")]
        {
            let cloned = if let Some(code) = refused {
                Err(io::Error::from_raw_os_error(code))
            } else {
                clone::clone_new(&*original.0, &self.stage().dir, OsStr::new(&name))
            };
            drop(original);
            match cloned {
                Ok(()) => {}
                Err(error) if clone::unsupported(&error) => {
                    refusal(&error);
                    return Ok(None);
                }
                Err(error) => return Err(error.into()),
            }
            outputs.push(display.clone());
            if source.len != len {
                let mut open = OpenOptions::new();
                open.write(true);
                let resized = EngineFile::open_with(options, || {
                    self.stage()
                        .open_with(&name, &open)
                        .map(cap_std::fs::File::into_std)
                })
                .and_then(|file| Ok(file.set_len(len)?));
                if let Err(error) = resized {
                    discard(None, outputs);
                    // A clone that kept something denying its owner writes,
                    // once removed, is staged by copying instead.
                    if matches!(&error, EngineError::Io(error) if error.kind() == io::ErrorKind::PermissionDenied)
                        && !outputs.contains(&display)
                    {
                        return Ok(None);
                    }
                    return Err(error);
                }
            }
            options.diagnostics.note_clone();
            Ok(Some((name.into(), display, true)))
        }
        #[cfg(target_os = "linux")]
        {
            let mut open = OpenOptions::new();
            open.write(true).create_new(true);
            let file = EngineFile::open_with(options, || {
                self.stage()
                    .open_with(&name, &open)
                    .map(cap_std::fs::File::into_std)
            })?;
            outputs.push(display.clone());
            let cloned = if let Some(code) = refused {
                Err(io::Error::from_raw_os_error(code))
            } else {
                clone::clone_into(&*original.0, &file)
            };
            drop(original);
            // A refused clone leaves the file empty, exactly as a fresh stage
            // is created, so it is kept and sized rather than made again.
            let cloned = match cloned {
                Ok(()) => true,
                Err(error) if clone::unsupported(&error) => {
                    refusal(&error);
                    false
                }
                Err(error) => {
                    discard(Some(file), outputs);
                    return Err(error.into());
                }
            };
            if (!cloned || source.len != len)
                && let Err(error) = file.set_len(len)
            {
                discard(Some(file), outputs);
                return Err(error.into());
            }
            if cloned {
                options.diagnostics.note_clone();
            }
            Ok(Some((name.into(), display, cloned)))
        }
    }

    /// Prepare `destination` to be repaired in place, or say it cannot be:
    /// `None` leaves the destination untouched. It must be the very file the
    /// registry hands over for `id`, unchanged since `source` was snapshotted,
    /// writable through the tree, and its only link, so no other name sees
    /// the patch. It is cut or zero-extended to `len`, and the returned
    /// identity is what every later open of it must match.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub(crate) fn prepare_in_place(
        &self,
        destination: &Destination,
        len: u64,
        options: &ExecutionOptions,
        (access, id, source): (&dyn SourceAccess, SourceId, SourceSnapshot),
    ) -> EngineResult<Option<FileIdentity>> {
        use std::os::unix::fs::MetadataExt;
        let Some(original) = access.open_file(id).ok().flatten() else {
            return Ok(None);
        };
        let registered = original.0.metadata()?;
        drop(original);
        if !clone::is_source(&registered, source) {
            return Ok(None);
        }
        let identity = FileIdentity(registered.dev(), registered.ino());
        // Any refusal to open it for writing leaves the staged path, which
        // reports whatever that refusal means for the install.
        let Ok(file) = self.open_destination_with(destination, true, true, options) else {
            return Ok(None);
        };
        let metadata = file.metadata()?;
        if FileIdentity(metadata.dev(), metadata.ino()) != identity
            || metadata.nlink() != 1
            || !clone::is_source(&metadata, source)
        {
            return Ok(None);
        }
        if metadata.len() != len {
            file.set_len(len)?;
        }
        Ok(Some(identity))
    }

    /// Open the file [`Self::prepare_in_place`] prepared, refusing anything
    /// that has since taken its name.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub(crate) fn open_in_place(
        &self,
        destination: &Destination,
        identity: FileIdentity,
        read: bool,
        write: bool,
        options: &ExecutionOptions,
    ) -> EngineResult<EngineFile> {
        use std::os::unix::fs::MetadataExt;
        let file = self.open_destination_with(destination, read, write, options)?;
        let metadata = file.metadata()?;
        if FileIdentity(metadata.dev(), metadata.ino()) != identity {
            return Err(EngineError::InvalidState(
                "a file being repaired in place was replaced",
            ));
        }
        Ok(file)
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn open_destination_with(
        &self,
        destination: &Destination,
        read: bool,
        write: bool,
        options: &ExecutionOptions,
    ) -> EngineResult<EngineFile> {
        // Resolved inside the tree's own capability, and the callers check
        // the file's identity, so no extra directory handle is held.
        let mut open = OpenOptions::new();
        open.read(read).write(write);
        EngineFile::open_with(options, || {
            self.root
                .open_with(&destination.relative, &open)
                .map(cap_std::fs::File::into_std)
        })
    }

    /// Remove a staged file nothing will use, as a refused stage is removed.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub(crate) fn discard_stage(&self, name: &OsStr, display: &Path, outputs: &mut Vec<PathBuf>) {
        if self.stage().remove_file(name).is_ok() {
            outputs.retain(|path| path != display);
        }
    }

    pub(crate) fn create_stage_file(
        &self,
        index: usize,
    ) -> io::Result<(OsString, PathBuf, StdFile)> {
        let name = format!(".par3-repair-{index}.tmp");
        let mut open = OpenOptions::new();
        open.write(true).create_new(true);
        let file = self.stage().open_with(&name, &open)?.into_std();
        let display = self.base.join(&self.stage_component).join(&name);
        Ok((name.into(), display, file))
    }

    pub(crate) fn open_stage(
        &self,
        name: &OsStr,
        read: bool,
        write: bool,
        options: &ExecutionOptions,
    ) -> EngineResult<EngineFile> {
        let mut open = OpenOptions::new();
        open.read(read).write(write);
        EngineFile::open_with(options, || {
            self.stage()
                .open_with(name, &open)
                .map(cap_std::fs::File::into_std)
        })
    }

    pub(crate) fn open_stage_file(
        &self,
        name: &OsStr,
        read: bool,
        write: bool,
    ) -> io::Result<StdFile> {
        let mut open = OpenOptions::new();
        open.read(read).write(write);
        self.stage()
            .open_with(name, &open)
            .map(cap_std::fs::File::into_std)
    }

    pub(crate) fn open_destination(&self, destination: &Destination) -> io::Result<StdFile> {
        self.root
            .open(&destination.relative)
            .map(cap_std::fs::File::into_std)
    }

    /// Move the verified stage `stage_name` to `destination`, and return the
    /// numbered backup kept of what was there.
    ///
    /// With `backup`, an existing destination keeps its bytes under the first
    /// free name of `.1`, `.2`, ...: the name is claimed with a hard link (or,
    /// where the filesystem has none, a rename into a name found free), the
    /// destination name is released, and the stage moves into it. The stage
    /// never renames over a file there: on ext4 a rename over an existing file
    /// writes the whole new file back to disk inside the rename
    /// (`auto_da_alloc`), so a kept backup would cost a full flush before the
    /// repair returns. The stage claims the name with a no-replace rename (see
    /// `rename_noreplace`), so a file another process creates there meanwhile
    /// fails the install instead of being replaced. Without `backup`, the
    /// stage replaces the destination in one rename. The stage takes the
    /// permission bits of the file it replaces while it is still in the
    /// private staging directory. If the stage cannot be
    /// moved, the original goes back under its name, again without replacing
    /// a file there.
    pub(crate) fn install(
        &self,
        stage_name: &OsStr,
        destination: &Destination,
        backup: bool,
    ) -> io::Result<Option<PathBuf>> {
        let (parent, filename) = self.destination_parent(&destination.relative, true)?;
        let mut saved = None;
        let existing = match parent.symlink_metadata(&filename) {
            Ok(metadata) if !metadata.is_file() || metadata.file_type().is_symlink() => {
                return Err(io::Error::other(EngineError::InvalidState(
                    "destination is not a regular file",
                )));
            }
            Ok(metadata) => Some(metadata),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        // Before the original is touched, so a refusal leaves it in place.
        #[cfg(unix)]
        let mode = existing.as_ref().map(|metadata| {
            use cap_std::fs::PermissionsExt;
            metadata.permissions().mode() & 0o777
        });
        #[cfg(not(unix))]
        let mode = None;
        #[cfg(unix)]
        if let Some(mode) = mode {
            self.set_stage_mode(stage_name, mode)?;
        }
        if existing.is_some() && backup {
            let suffix = format!(".{}", move_to_backup(&parent, &filename)?);
            let mut backup_name = filename.to_os_string();
            backup_name.push(&suffix);
            let mut display = destination.display.as_os_str().to_os_string();
            display.push(&suffix);
            saved = Some((backup_name, PathBuf::from(display)));
        }
        if let Err(error) = self.move_stage(stage_name, &parent, &filename, !backup, mode) {
            if let Some((backup_name, _)) = &saved {
                rename_noreplace(&parent, backup_name, &parent, &filename)?;
            }
            return Err(error);
        }
        Ok(saved.map(|(_, display)| display))
    }

    /// Give the stage `name` the permission bits `mode`. A filesystem that
    /// keeps no modes refuses the change; the stage is then used as it is only
    /// if it grants nothing `mode` does not.
    #[cfg(unix)]
    fn set_stage_mode(&self, name: &OsStr, mode: u32) -> io::Result<()> {
        use cap_std::fs::PermissionsExt;
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        let changed = clone::set_mode(&self.stage().dir, name, mode);
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        let changed = self
            .stage()
            .set_permissions(name, cap_std::fs::Permissions::from_mode(mode));
        let Err(error) = changed else {
            return Ok(());
        };
        let staged = self.stage().symlink_metadata(name)?.permissions().mode();
        if staged & 0o777 & !mode != 0 {
            return Err(error);
        }
        tracing::debug!(%error, "PAR3 output keeps its staging mode");
        Ok(())
    }

    // `replace` lets the stage rename over a file at the destination;
    // without it the name is claimed with `rename_noreplace`. `mode` is what
    // the stage was given, for a copy made to install it.
    fn move_stage(
        &self,
        name: &OsStr,
        parent: &BudgetedDir,
        filename: &OsStr,
        replace: bool,
        mode: Option<u32>,
    ) -> io::Result<()> {
        let moved = if replace {
            self.stage().rename(name, parent, filename)
        } else {
            rename_noreplace(self.stage(), name, parent, filename)
        };
        match moved {
            Err(error) if error.kind() == io::ErrorKind::CrossesDevices => {
                self.copy_stage(name, parent, filename, replace, mode)
            }
            outcome => outcome,
        }
    }

    // A nested mount needs a destination-local temporary before atomic rename.
    // The staged file was verified before installation began, and every byte
    // read from it here is handed to `write_all`, which fails rather than
    // writing less, so the copy is not read back.
    fn copy_stage(
        &self,
        name: &OsStr,
        parent: &BudgetedDir,
        filename: &OsStr,
        replace: bool,
        mode: Option<u32>,
    ) -> io::Result<()> {
        use std::io::{Read, Write};
        let local = PrivateInstall::new(parent, filename)?;
        let options = self.root.options.clone().unwrap_or_default();
        let _memory = options
            .memory
            .reserve_as(crate::runtime::MemoryCategory::OutputStaging, 8192)
            .map_err(io::Error::other)?;
        let mut source = self
            .open_stage(name, true, false, &options)
            .map_err(io::Error::other)?;
        let mut open = OpenOptions::new();
        open.write(true).create_new(true);
        let mut output = EngineFile::open_with(&options, || {
            local
                .dir()
                .open_with("output", &open)
                .map(cap_std::fs::File::into_std)
        })
        .map_err(io::Error::other)?;
        let mut buffer = [0u8; 8192];
        loop {
            options.cancel.check().map_err(io::Error::other)?;
            let read = source.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            output.write_all(&buffer[..read])?;
        }
        drop(source);
        output.flush()?;
        #[cfg(unix)]
        if let Some(mode) = mode
            && let Err(error) = output.set_mode(mode)
        {
            use std::os::unix::fs::PermissionsExt;
            if output.metadata()?.permissions().mode() & 0o777 & !mode != 0 {
                return Err(error);
            }
        }
        #[cfg(not(unix))]
        let _ = mode;
        drop(output);
        // The local copy now owns the rebuilt bytes. Remove the
        // original before installation so a cleanup error cannot hide an
        // already-installed output from the repair report.
        self.stage().remove_file(name)?;
        if replace {
            local.dir().rename("output", parent, filename)
        } else {
            rename_noreplace(local.dir(), OsStr::new("output"), parent, filename)
        }
    }

    /// Whether the destination filesystem opens two of `files`, each a path and
    /// whether the repair writes it, as one file that would be written.
    ///
    /// Each group of names that could be one is probed in the actual parent
    /// directories, since directory-local case folding need not match a freshly
    /// created child of the repair root. A name costs one probe however many it
    /// shares its group with. `check` runs before each.
    pub(crate) fn destinations_alias(
        &self,
        files: &[(&str, bool)],
        mut check: impl FnMut() -> EngineResult<()>,
    ) -> EngineResult<bool> {
        check()?;
        for group in crate::paths::alias_groups(files) {
            if self.group_aliases(files, &group, &mut check)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Every file to be written, the last name aside, leaves an empty probe
    /// beside where it goes. A later name that finds one there is an alias of
    /// an earlier one. No probe outlives the call.
    fn group_aliases(
        &self,
        files: &[(&str, bool)],
        group: &[usize],
        check: &mut impl FnMut() -> EngineResult<()>,
    ) -> EngineResult<bool> {
        let sequence = STAGE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let suffix = format!(".par3-{:x}-{sequence:x}", std::process::id());
        let mut created = Vec::new();
        let mut probe = || -> EngineResult<bool> {
            for (position, &index) in group.iter().enumerate() {
                check()?;
                let (path, written) = files[index];
                let (parent, mut name) = self.destination_parent(Path::new(path), true)?;
                name.push(&suffix);
                if written && position + 1 < group.len() {
                    let mut open = OpenOptions::new();
                    open.write(true).create_new(true);
                    let _lease = parent.acquire()?;
                    match parent.open_with(&name, &open) {
                        Ok(file) => {
                            drop(file);
                            created.push(path);
                        }
                        Err(error)
                            if position != 0 && error.kind() == io::ErrorKind::AlreadyExists =>
                        {
                            return Ok(true);
                        }
                        Err(error) => return Err(error.into()),
                    }
                } else {
                    match parent.symlink_metadata(&name) {
                        Ok(_) => return Ok(true),
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Err(error) => return Err(error.into()),
                    }
                }
            }
            Ok(false)
        };
        let result = probe();
        let mut cleanup = Ok(());
        for path in created {
            let removed =
                self.destination_parent(Path::new(path), false)
                    .and_then(|(parent, mut name)| {
                        name.push(&suffix);
                        parent.remove_file(&name)
                    });
            cleanup = cleanup.and(removed);
        }
        let aliases = result?;
        cleanup?;
        Ok(aliases)
    }

    #[cfg(test)]
    pub(crate) fn paths_alias(&self, first: &str, second: &str) -> io::Result<bool> {
        self.group_aliases(&[(first, true), (second, true)], &[0, 1], &mut || Ok(()))
            .map_err(EngineError::into_io)
    }

    // A stale ambient spelling must never be returned as a cleanup target.
    // Keep all removal relative to the original staging capability.
    pub(crate) fn sanitize_temporary_outputs(&self, outputs: &mut Vec<PathBuf>) -> io::Result<()> {
        let display = self.base.join(&self.stage_component);
        let matches = (|| {
            let current = BudgetedDir::open(self.root.options.clone(), || {
                Dir::open_ambient_dir(&display, ambient_authority())
            })?;
            same_directory(&self.stage().dir, &current.dir)
        })()
        .unwrap_or(false);
        if matches {
            return Ok(());
        }
        let paths = std::mem::take(outputs);
        for path in paths {
            if let Some(name) = path.file_name() {
                match self.stage().remove_file(name) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(())
    }

    /// Remove staged outputs a refused repair leaves no host a reason to keep,
    /// through the staging capability. A path that cannot be removed stays in
    /// `outputs`, so the host is still told about it.
    pub(crate) fn discard_temporary_outputs(&self, outputs: &mut Vec<PathBuf>) {
        outputs.retain(|path| {
            path.file_name()
                .is_none_or(|name| match self.stage().remove_file(name) {
                    Ok(()) => false,
                    Err(error) => error.kind() != io::ErrorKind::NotFound,
                })
        });
    }

    fn stage(&self) -> &BudgetedDir {
        self.stage.as_ref().expect("staging directory is open")
    }

    fn destination_parent(
        &self,
        relative: &Path,
        create: bool,
    ) -> io::Result<(ParentDir<'_>, OsString)> {
        relative_parent(&self.root, relative, create)
    }
}

impl Drop for RepairTree {
    fn drop(&mut self) {
        // A successful repair leaves the private directory empty. Interrupted
        // output remains available at the reported paths for host cleanup.
        drop(self.stage.take());
        let _ = self.root.remove_dir(&self.stage_component);
    }
}

struct PrivateInstall<'a> {
    parent: &'a BudgetedDir,
    name: OsString,
    dir: Option<BudgetedDir>,
}

impl<'a> PrivateInstall<'a> {
    fn new(parent: &'a BudgetedDir, destination: &OsStr) -> io::Result<Self> {
        for _ in 0..128 {
            let sequence = STAGE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let name = OsString::from(format!(".par3-install-{}-{sequence}", std::process::id()));
            if name == destination {
                continue;
            }
            match parent.create_private_dir(&name) {
                Ok(dir) => {
                    return Ok(Self {
                        parent,
                        name,
                        dir: Some(dir),
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "installation staging names exhausted",
        ))
    }
    fn dir(&self) -> &BudgetedDir {
        self.dir.as_ref().expect("installation directory is open")
    }
}

impl Drop for PrivateInstall<'_> {
    fn drop(&mut self) {
        let _ = self.dir().remove_file("output");
        drop(self.dir.take());
        let _ = self.parent.remove_dir(&self.name);
    }
}

pub(crate) const MIN_REPAIR_HANDLES: usize = 5;

fn same_directory(first: &Dir, second: &Dir) -> io::Result<bool> {
    #[cfg(unix)]
    {
        use cap_std::fs::MetadataExt;
        let first = first.dir_metadata()?;
        let second = second.dir_metadata()?;
        Ok(first.dev() == second.dev() && first.ino() == second.ino())
    }
    #[cfg(windows)]
    {
        windows::same_directory(first, second)
    }
}

pub(crate) fn normalization_key(path: &str) -> String {
    path.nfc().collect()
}

pub(crate) fn case_normalization_key(path: &str) -> String {
    path.nfc().flat_map(char::to_lowercase).nfc().collect()
}

fn canonical_key(path: &str) -> String {
    case_normalization_key(path)
}

/// Create the directory `relative` under `base` one component at a time,
/// relative to an open handle on `base`, refusing any symbolic link on the
/// way.
pub(crate) fn create_directory(base: &Path, relative: &str) -> io::Result<()> {
    crate::paths::validate_relative_path(relative)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let root = BudgetedDir::open(None, || Dir::open_ambient_dir(base, ambient_authority()))?;
    // Every component of `relative` is a parent of the placeholder name,
    // which itself is never touched.
    relative_parent(&root, &Path::new(relative).join("_"), true).map(|_| ())
}

/// A destination's parent directory: the root itself for a file directly in
/// it, a directory opened beneath it otherwise.
///
/// The root is borrowed, not duplicated: duplicating a handle is
/// `Unsupported` on every wasm32 target, Emscripten included.
enum ParentDir<'a> {
    Root(&'a BudgetedDir),
    Below(BudgetedDir),
}

impl std::ops::Deref for ParentDir<'_> {
    type Target = BudgetedDir;
    fn deref(&self) -> &BudgetedDir {
        match self {
            Self::Root(directory) => directory,
            Self::Below(directory) => directory,
        }
    }
}

fn relative_parent<'a>(
    root: &'a BudgetedDir,
    relative: &Path,
    create: bool,
) -> io::Result<(ParentDir<'a>, OsString)> {
    let mut components = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(component) => components.push(component.to_os_string()),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "repair destination is not relative",
                ));
            }
        }
    }
    let (filename, parents) = components
        .split_last()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "repair path is empty"))?;
    let mut directory = ParentDir::Root(root);
    for component in parents {
        // Taken before anything is created: a budget with no room left
        // refuses the destination and leaves the tree as it was.
        let lease = directory.acquire()?;
        match directory.symlink_metadata(component) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "repair destination traverses a symbolic link",
                ));
            }
            Ok(metadata) if !metadata.is_dir() => {
                return Err(io::Error::new(
                    io::ErrorKind::NotADirectory,
                    "repair destination parent is not a directory",
                ));
            }
            Ok(_) => {}
            Err(error) if create && error.kind() == io::ErrorKind::NotFound => {
                directory.create_dir(component)?;
            }
            Err(error) => return Err(error),
        }
        directory = ParentDir::Below(directory.open_child_leased(lease, component)?);
    }
    Ok((directory, filename.clone()))
}

/// Move `filename` in `parent` to the first free numbered backup name,
/// `filename.1` to `filename.99999`, and return the number. The name is
/// claimed with a hard link, which never replaces a file, and the original
/// name released after it; a filesystem without hard links gets a no-replace
/// rename into it instead (see `rename_noreplace`).
fn move_to_backup(parent: &Dir, filename: &OsStr) -> io::Result<u32> {
    for index in 1..100_000u32 {
        let mut backup_name = filename.to_os_string();
        backup_name.push(format!(".{index}"));
        match parent.hard_link(filename, parent, &backup_name) {
            Ok(()) => {
                if let Err(error) = parent.remove_file(filename) {
                    parent.remove_file(&backup_name)?;
                    return Err(error);
                }
                return Ok(index);
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(_) => match rename_noreplace(parent, filename, parent, &backup_name) {
                Ok(()) => return Ok(index),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            },
        }
    }
    Err(io::Error::other(EngineError::resource_limit(
        "backup names",
    )))
}

/// Rename `from` in `from_dir` to `to` in `to_dir`, failing with
/// `AlreadyExists` instead of replacing a file at `to`. Linux
/// (`renameat2(RENAME_NOREPLACE)`) and macOS (`renameatx_np(RENAME_EXCL)`)
/// claim the name in the rename itself. Elsewhere, and on a filesystem that
/// refuses the flag, the name is checked free just before an ordinary rename,
/// which narrows the window in which another process could create it but
/// does not close it.
fn rename_noreplace(from_dir: &Dir, from: &OsStr, to_dir: &Dir, to: &OsStr) -> io::Result<()> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    match clone::rename_noreplace(from_dir, from, to_dir, to) {
        Err(error) if clone::noreplace_unsupported(&error) => {}
        outcome => return outcome,
    }
    match to_dir.symlink_metadata(to) {
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "rename destination exists",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => from_dir.rename(from, to_dir, to),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    struct TestRoot(PathBuf);

    impl TestRoot {
        fn new(label: &str) -> Self {
            for _ in 0..128 {
                let sequence = STAGE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
                let path = std::env::temp_dir().join(format!(
                    "par3-repair-tree-{label}-{}-{sequence}",
                    std::process::id()
                ));
                match std::fs::create_dir(&path) {
                    Ok(()) => return Self(path),
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(error) => panic!("test directory could not be created: {error}"),
                }
            }
            panic!("test directory names exhausted");
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestRoot {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_destination_named_like_a_stage_file_cannot_replace_it() {
        let root = TestRoot::new("stage-name");
        let tree = RepairTree::new(root.path(), [".par3-repair-0.tmp"]).unwrap();
        let destination = tree.unresolved_destination(".par3-repair-0.tmp").unwrap();
        let (stage_name, _, mut output) = tree.create_stage_file(0).unwrap();
        output.write_all(b"verified output").unwrap();
        drop(output);

        tree.install(&stage_name, &destination, false).unwrap();

        assert_eq!(
            std::fs::read(root.path().join(".par3-repair-0.tmp")).unwrap(),
            b"verified output"
        );
    }

    #[cfg(unix)]
    #[test]
    fn replacing_the_root_path_cannot_redirect_installation() {
        use std::os::unix::fs::symlink;

        let outer = TestRoot::new("root-replacement");
        let base = outer.path().join("base");
        let moved = outer.path().join("held-root");
        let outside = outer.path().join("outside");
        std::fs::create_dir(&base).unwrap();
        std::fs::create_dir(&outside).unwrap();

        let tree = RepairTree::new(&base, ["nested/file.bin"]).unwrap();
        let destination = tree.unresolved_destination("nested/file.bin").unwrap();
        let (stage_name, _, mut output) = tree.create_stage_file(0).unwrap();
        output.write_all(b"contained").unwrap();
        drop(output);

        std::fs::rename(&base, &moved).unwrap();
        symlink(&outside, &base).unwrap();
        tree.install(&stage_name, &destination, false).unwrap();

        assert_eq!(
            std::fs::read(moved.join("nested/file.bin")).unwrap(),
            b"contained"
        );
        assert!(!outside.join("nested/file.bin").exists());
    }

    #[cfg(unix)]
    #[test]
    fn replacing_a_parent_with_a_link_is_refused() {
        use std::os::unix::fs::symlink;

        let root = TestRoot::new("parent-replacement");
        let outside = root.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        let tree = RepairTree::new(root.path(), ["nested/file.bin"]).unwrap();
        let destination = tree.destination("nested/file.bin").unwrap();
        let (stage_name, _, mut output) = tree.create_stage_file(0).unwrap();
        output.write_all(b"contained").unwrap();
        drop(output);

        std::fs::rename(root.path().join("nested"), root.path().join("old-parent")).unwrap();
        symlink(&outside, root.path().join("nested")).unwrap();
        let error = tree
            .install(&stage_name, &destination, false)
            .expect_err("a replaced parent must not be followed");

        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(!outside.join("file.bin").exists());
        assert!(!root.path().join("old-parent/file.bin").exists());
    }

    /// The open refuses a link by itself, with no earlier look at the name.
    #[cfg(unix)]
    #[test]
    fn a_link_to_a_directory_is_never_opened_as_a_parent() {
        use std::os::unix::fs::symlink;

        let root = TestRoot::new("nofollow-open");
        std::fs::create_dir(root.path().join("real")).unwrap();
        std::fs::write(root.path().join("file"), b"x").unwrap();
        // Inside the root, where following it would not leave the tree.
        symlink("real", root.path().join("linked")).unwrap();
        let dir = Dir::open_ambient_dir(root.path(), ambient_authority()).unwrap();
        let opened = open_dir_nofollow(&dir, OsStr::new("real")).unwrap();
        opened.create("inside").unwrap();
        assert!(root.path().join("real/inside").is_file());
        for name in ["linked", "file"] {
            let error = open_dir_nofollow(&dir, OsStr::new(name)).expect_err(name);
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{name}: {error}");
        }
        let error = open_dir_nofollow(&dir, OsStr::new("absent")).expect_err("absent");
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    /// A repaired file is as private, or as shared, as the one it replaces;
    /// one that was missing gets what any new file gets.
    #[cfg(unix)]
    #[test]
    fn installation_keeps_the_mode_of_the_file_it_replaces() {
        use std::os::unix::fs::PermissionsExt;

        let root = TestRoot::new("install-mode");
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        let tree = RepairTree::new(root.path(), ["file.bin", "copied.bin", "new.bin"]).unwrap();
        for (index, (expected, backup)) in
            [(0o600, false), (0o600, true), (0o664, false), (0o755, true)]
                .into_iter()
                .enumerate()
        {
            for copied in [false, true] {
                let name = format!("{index}-{copied}.bin");
                let target = root.path().join(&name);
                std::fs::write(&target, b"damaged").unwrap();
                std::fs::set_permissions(&target, std::fs::Permissions::from_mode(expected))
                    .unwrap();
                let destination = tree.unresolved_destination(&name).unwrap();
                let (stage, _, mut output) = tree.create_stage_file(index).unwrap();
                output.write_all(b"repaired").unwrap();
                drop(output);
                if copied {
                    let (parent, filename) = tree
                        .destination_parent(&destination.relative, true)
                        .unwrap();
                    tree.copy_stage(&stage, &parent, &filename, true, Some(expected))
                        .unwrap();
                } else {
                    let saved = tree.install(&stage, &destination, backup).unwrap();
                    assert_eq!(saved.is_some(), backup);
                    if let Some(saved) = saved {
                        assert_eq!(mode(&saved), expected, "the backup keeps its own");
                    }
                }
                assert_eq!(std::fs::read(&target).unwrap(), b"repaired");
                assert_eq!(mode(&target), expected, "copied {copied}");
            }
        }
        let plain = root.path().join("plain");
        std::fs::write(&plain, b"").unwrap();
        let destination = tree.unresolved_destination("new.bin").unwrap();
        let (stage, _, output) = tree.create_stage_file(9).unwrap();
        drop(output);
        tree.install(&stage, &destination, false).unwrap();
        assert_eq!(mode(&root.path().join("new.bin")), mode(&plain));
    }

    #[cfg(unix)]
    #[test]
    fn directories_are_created_without_following_links() {
        use std::os::unix::fs::symlink;

        let root = TestRoot::new("directory-creation");
        let outside = root.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        let base = root.path().join("base");
        std::fs::create_dir(&base).unwrap();
        create_directory(&base, "shelf/drawer").unwrap();
        assert!(base.join("shelf/drawer").is_dir());

        symlink(&outside, base.join("linked")).unwrap();
        let error = create_directory(&base, "linked/drawer").expect_err("a link is refused");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(!outside.join("drawer").exists());
        assert!(create_directory(&base, "../escape").is_err());
    }

    #[test]
    fn unsuccessful_sizing_removes_the_unreported_stage() {
        let root = TestRoot::new("failed-sizing");
        let tree = RepairTree::new(root.path(), ["file.bin"]).unwrap();
        let error = tree.create_stage(0, u64::MAX, &ExecutionOptions::default());
        assert!(error.is_err(), "an unrepresentable file length must fail");
        assert_eq!(tree.stage().entries().unwrap().count(), 0);
        drop(tree);
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
    }

    #[test]
    fn an_empty_stage_is_removed_after_its_handle_is_closed() {
        let root = TestRoot::new("empty-stage");
        let tree = RepairTree::new(root.path(), ["file.bin"]).unwrap();
        let stage = root.path().join(&tree.stage_component);
        assert!(stage.is_dir());
        drop(tree);
        assert!(!stage.exists());
    }

    #[test]
    fn capability_handles_share_the_data_file_budget() {
        let root = TestRoot::new("handle-budget");
        let options = ExecutionOptions {
            handles: crate::runtime::HandleBudget::new(5),
            open_handles: 5,
            ..ExecutionOptions::default()
        };
        let tree =
            RepairTree::new_budgeted(root.path(), ["nested/deeper/file.bin"], &options).unwrap();
        assert_eq!(options.handles.used(), 2);
        tree.destination("nested/deeper/file.bin").unwrap();
        assert_eq!(options.handles.used(), 2);
        assert_eq!(options.handles.peak(), 4);
        let (stage, path) = tree.create_stage(0, 1, &options).unwrap();
        let file = tree.open_stage(&stage, true, false, &options).unwrap();
        assert_eq!(options.handles.used(), 3);
        let held1 = options.handles.acquire().unwrap();
        let held2 = options.handles.acquire().unwrap();
        assert!(tree.destination("another/file.bin").is_err());
        assert!(!root.path().join("another").exists());
        drop((file, held1, held2));
        assert_eq!(options.handles.used(), 2);
        std::fs::remove_file(path).unwrap();
        drop(tree);
        assert_eq!(options.handles.used(), 0);
        assert_eq!(options.handles.peak(), 5);
    }

    #[cfg(unix)]
    #[test]
    fn staging_permissions_exclude_group_and_other_access() {
        use std::os::unix::fs::PermissionsExt;
        let root = TestRoot::new("private-stage");
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let tree = RepairTree::new(root.path(), ["file.bin"]).unwrap();
        let permissions = std::fs::metadata(root.path().join(&tree.stage_component))
            .unwrap()
            .permissions();
        assert_eq!(permissions.mode() & 0o777, 0o700);
    }

    #[cfg(unix)]
    #[test]
    fn alias_probes_refuse_links_in_the_actual_destination_parent() {
        use std::os::unix::fs::symlink;
        let root = TestRoot::new("alias-parent");
        let outside = TestRoot::new("alias-outside");
        symlink(outside.path(), root.path().join("nested")).unwrap();
        let tree = RepairTree::new(root.path(), ["nested/Readme", "nested/README"]).unwrap();
        assert_eq!(
            tree.paths_alias("nested/Readme", "nested/README")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn interrupted_cleanup_never_reports_a_replacement_roots_file() {
        let outer = TestRoot::new("cleanup-root");
        let base = outer.path().join("base");
        let moved = outer.path().join("held-root");
        std::fs::create_dir(&base).unwrap();
        let tree = RepairTree::new(&base, ["file.bin"]).unwrap();
        let (_, temporary) = tree
            .create_stage(0, 4, &ExecutionOptions::default())
            .unwrap();
        std::fs::rename(&base, &moved).unwrap();
        std::fs::create_dir_all(temporary.parent().unwrap()).unwrap();
        std::fs::write(&temporary, b"unrelated replacement").unwrap();
        let mut reported = vec![temporary.clone()];
        tree.sanitize_temporary_outputs(&mut reported).unwrap();
        assert!(reported.is_empty());
        assert_eq!(std::fs::read(&temporary).unwrap(), b"unrelated replacement");
        assert!(
            !moved
                .join(&tree.stage_component)
                .join(temporary.file_name().unwrap())
                .exists()
        );
        let old_stage = moved.join(&tree.stage_component);
        drop(tree);
        assert!(!old_stage.exists());
        assert_eq!(std::fs::read(&temporary).unwrap(), b"unrelated replacement");
    }

    #[test]
    fn a_no_replace_rename_never_replaces_a_file() {
        let root = TestRoot::new("noreplace");
        std::fs::write(root.path().join("from"), b"moved").unwrap();
        std::fs::write(root.path().join("taken"), b"kept").unwrap();
        let dir = Dir::open_ambient_dir(root.path(), ambient_authority()).unwrap();
        let error =
            rename_noreplace(&dir, OsStr::new("from"), &dir, OsStr::new("taken")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(root.path().join("taken")).unwrap(), b"kept");
        assert_eq!(std::fs::read(root.path().join("from")).unwrap(), b"moved");
        rename_noreplace(&dir, OsStr::new("from"), &dir, OsStr::new("free")).unwrap();
        assert_eq!(std::fs::read(root.path().join("free")).unwrap(), b"moved");
        assert!(!root.path().join("from").exists());
    }

    #[test]
    fn a_no_replace_local_copy_keeps_a_file_that_appeared_at_the_destination() {
        let root = TestRoot::new("local-copy-noreplace");
        let tree = RepairTree::new(root.path(), ["nested/file.bin"]).unwrap();
        let destination = tree.destination("nested/file.bin").unwrap();
        let options = ExecutionOptions::default();
        let (name, path) = tree.create_stage(0, 4, &options).unwrap();
        std::fs::write(&path, b"made").unwrap();
        let (parent, filename) = tree
            .destination_parent(&destination.relative, true)
            .unwrap();
        std::fs::write(&destination.display, b"theirs").unwrap();
        let error = tree
            .copy_stage(&name, &parent, &filename, false, None)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&destination.display).unwrap(), b"theirs");
        assert_eq!(parent.entries().unwrap().count(), 1);
    }

    #[test]
    fn destination_local_copy_is_installed_without_leaving_staging() {
        let root = TestRoot::new("local-copy");
        let options = ExecutionOptions {
            handles: crate::runtime::HandleBudget::new(6),
            open_handles: 6,
            ..ExecutionOptions::default()
        };
        let tree = RepairTree::new_budgeted(root.path(), ["nested/file.bin"], &options).unwrap();
        let destination = tree.destination("nested/file.bin").unwrap();
        let (name, path) = tree.create_stage(0, 32769, &options).unwrap();
        let bytes: Vec<u8> = (0..32769).map(|i| (i % 251) as u8).collect();
        std::fs::write(&path, &bytes).unwrap();
        let (parent, filename) = tree
            .destination_parent(&destination.relative, true)
            .unwrap();
        tree.copy_stage(&name, &parent, &filename, true, None)
            .unwrap();
        assert_eq!(std::fs::read(&destination.display).unwrap(), bytes);
        assert!(!path.exists());
        assert_eq!(parent.entries().unwrap().count(), 1);
        assert_eq!(options.handles.peak(), 6);
        drop(parent);
        drop(tree);
        assert_eq!(options.handles.used(), 0);
    }

    #[test]
    fn failed_destination_local_copy_leaves_the_original_and_cleans_its_private_directory() {
        let root = TestRoot::new("local-copy-budget");
        let options = ExecutionOptions {
            handles: crate::runtime::HandleBudget::new(5),
            open_handles: 5,
            ..ExecutionOptions::default()
        };
        let tree = RepairTree::new_budgeted(root.path(), ["nested/file.bin"], &options).unwrap();
        let destination = tree.destination("nested/file.bin").unwrap();
        let (name, path) = tree.create_stage(0, 4, &options).unwrap();
        std::fs::write(&path, b"safe").unwrap();
        let (parent, filename) = tree
            .destination_parent(&destination.relative, true)
            .unwrap();
        assert!(
            tree.copy_stage(&name, &parent, &filename, true, None)
                .is_err()
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"safe");
        assert_eq!(parent.entries().unwrap().count(), 0);
        assert_eq!(options.handles.used(), 3);
        std::fs::remove_file(path).unwrap();
        drop(parent);
        drop(tree);
        assert_eq!(options.handles.used(), 0);
    }

    /// A kept backup is the original file itself under the first free
    /// numbered name, and the stage moves into the name it vacated.
    #[cfg(unix)]
    #[test]
    fn install_with_backup_moves_the_original_to_the_first_free_number() {
        use std::os::unix::fs::MetadataExt;

        let root = TestRoot::new("backup-move");
        let tree = RepairTree::new(root.path(), ["file.bin"]).unwrap();
        let destination = tree.destination("file.bin").unwrap();
        std::fs::write(&destination.display, b"damaged").unwrap();
        std::fs::write(root.path().join("file.bin.1"), b"earlier backup").unwrap();
        let original = std::fs::metadata(&destination.display).unwrap().ino();
        let (stage_name, staged, mut output) = tree.create_stage_file(0).unwrap();
        output.write_all(b"repaired").unwrap();
        drop(output);
        let stage = std::fs::metadata(&staged).unwrap().ino();

        let saved = tree.install(&stage_name, &destination, true).unwrap();

        assert_eq!(saved, Some(root.path().join("file.bin.2")));
        assert_eq!(std::fs::read(&destination.display).unwrap(), b"repaired");
        assert_eq!(
            std::fs::metadata(&destination.display).unwrap().ino(),
            stage
        );
        let kept = std::fs::metadata(root.path().join("file.bin.2")).unwrap();
        assert_eq!((kept.ino(), kept.nlink()), (original, 1));
        assert_eq!(
            std::fs::read(root.path().join("file.bin.2")).unwrap(),
            b"damaged"
        );
        assert_eq!(
            std::fs::read(root.path().join("file.bin.1")).unwrap(),
            b"earlier backup"
        );
    }

    #[test]
    fn failed_install_removes_a_new_backup_and_preserves_the_original() {
        let root = TestRoot::new("backup-failure");
        let tree = RepairTree::new(root.path(), ["file.bin"]).unwrap();
        let destination = tree.destination("file.bin").unwrap();
        std::fs::write(&destination.display, b"original").unwrap();
        assert!(
            tree.install(OsStr::new("missing-stage"), &destination, true)
                .is_err()
        );
        assert_eq!(std::fs::read(&destination.display).unwrap(), b"original");
        assert!(!root.path().join("file.bin.1").exists());
    }

    #[cfg(windows)]
    #[test]
    fn staging_has_a_protected_owner_only_windows_acl() {
        let root = TestRoot::new("private-acl");
        let tree = RepairTree::new(root.path(), ["file.bin"]).unwrap();
        assert_eq!(
            windows::dacl_string(&tree.stage().dir).unwrap(),
            "D:P(A;OICI;FA;;;OW)"
        );
    }

    #[test]
    fn cancellation_keeps_valid_cleanup_paths_available_for_inspection() {
        let root = TestRoot::new("canceled-cleanup");
        let options = ExecutionOptions::default();
        let tree = RepairTree::new_budgeted(root.path(), ["file.bin"], &options).unwrap();
        let (_, path) = tree.create_stage(0, 4, &options).unwrap();
        let mut outputs = vec![path.clone()];
        options.cancel.cancel();
        tree.sanitize_temporary_outputs(&mut outputs).unwrap();
        assert_eq!(outputs, vec![path.clone()]);
        assert!(path.exists());
        std::fs::remove_file(path).unwrap();
        drop(tree);
        assert_eq!(options.handles.used(), 0);
    }

    #[test]
    fn directory_identity_distinguishes_a_clone_from_another_directory() {
        let root = TestRoot::new("directory-identity");
        let tree = RepairTree::new(root.path(), ["file.bin"]).unwrap();
        let clone = tree.stage().try_clone().unwrap();
        let reopened =
            Dir::open_ambient_dir(tree.base.join(&tree.stage_component), ambient_authority())
                .unwrap();
        assert!(same_directory(&tree.stage().dir, &clone.dir).unwrap());
        assert!(same_directory(&tree.stage().dir, &reopened).unwrap());
        assert!(!same_directory(&tree.stage().dir, &tree.root.dir).unwrap());
    }

    #[cfg(windows)]
    #[test]
    fn a_live_staging_capability_prevents_directory_rename() {
        let root = TestRoot::new("stage-rename");
        let tree = RepairTree::new(root.path(), ["file.bin"]).unwrap();
        let stage = tree.base.join(&tree.stage_component);
        let renamed = root.path().join("renamed-stage");
        let error = std::fs::rename(&stage, &renamed).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(32)); // ERROR_SHARING_VIOLATION
        assert!(stage.is_dir());
        assert!(!renamed.exists());
        drop(tree);
        assert!(!stage.exists());
    }
}
