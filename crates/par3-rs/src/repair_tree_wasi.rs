//! WASI repair staging under the runtime's preopened-directory capability.
//!
//! `wasm32-unknown-unknown` builds this module too, so the crate compiles
//! there: it needs only the standard library, whose file calls all fail on a
//! target with no filesystem.

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs::{File as StdFile, OpenOptions};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use unicode_normalization::UnicodeNormalization;

use crate::runtime::{EngineError, EngineFile, EngineResult, ExecutionOptions};

static STAGE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

// WASI has no clones; the hook exists so the shared copy-path tests build.
#[cfg(test)]
thread_local! {
    pub(crate) static REFUSE_CLONES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The device and inode of a file a repair patches in place. WASI never
/// repairs in place; the type exists so the shared staging code builds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct FileIdentity(u64, u64);

pub(crate) struct Destination {
    pub(crate) relative: PathBuf,
    pub(crate) display: PathBuf,
}

pub(crate) struct RepairTree {
    base: PathBuf,
    stage_component: OsString,
    stage: PathBuf,
}

impl RepairTree {
    pub(crate) fn new<'a>(
        base: &Path,
        protected_paths: impl IntoIterator<Item = &'a str>,
    ) -> io::Result<Self> {
        let reserved: HashSet<String> = protected_paths
            .into_iter()
            .filter_map(|path| path.split('/').next())
            .map(canonical_key)
            .collect();
        for _ in 0..128 {
            let sequence = STAGE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let candidate = format!(".par3-stage-{sequence}");
            if reserved.contains(&canonical_key(&candidate)) {
                continue;
            }
            let stage = base.join(&candidate);
            match std::fs::create_dir(&stage) {
                Ok(()) => {
                    return Ok(Self {
                        base: base.to_owned(),
                        stage_component: candidate.into(),
                        stage,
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

    pub(crate) fn new_budgeted<'a>(
        base: &Path,
        protected_paths: impl IntoIterator<Item = &'a str>,
        _options: &ExecutionOptions,
    ) -> io::Result<Self> {
        Self::new(base, protected_paths)
    }

    pub(crate) fn sanitize_temporary_outputs(&self, _outputs: &mut Vec<PathBuf>) -> io::Result<()> {
        // WASI paths are resolved within the runtime's preopened capability.
        Ok(())
    }

    pub(crate) fn destination(&self, relative: &str) -> io::Result<Destination> {
        let destination = self.unresolved_destination(relative)?;
        let _ = relative_parent(&self.base, &destination.relative, true)?;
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
        check_existing_destination(&self.base, &destination.relative)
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
        let display = self.stage.join(&name);
        let file = EngineFile::open_with(options, || {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&display)
        })?;
        outputs.push(display.clone());
        if let Err(error) = file.set_len(len) {
            drop(file);
            if std::fs::remove_file(&display).is_ok() {
                outputs.retain(|path| path != &display);
            }
            return Err(error.into());
        }
        Ok((name.into(), display))
    }

    /// WASI has no file clones; every output is created and written.
    pub(crate) fn create_stage_from(
        &self,
        index: usize,
        len: u64,
        options: &ExecutionOptions,
        outputs: &mut Vec<PathBuf>,
        _clone_from: Option<(
            &dyn crate::source::SourceAccess,
            crate::source::SourceId,
            crate::source::SourceSnapshot,
        )>,
    ) -> EngineResult<(OsString, PathBuf, bool)> {
        let (name, display) = self.create_stage_registered(index, len, options, outputs)?;
        Ok((name, display, false))
    }

    /// Remove staged outputs a refused repair leaves no host a reason to keep.
    /// A path that cannot be removed stays in `outputs`, so the host is still
    /// told about it.
    pub(crate) fn discard_temporary_outputs(&self, outputs: &mut Vec<PathBuf>) {
        outputs.retain(|path| {
            path.file_name()
                .is_none_or(|name| match std::fs::remove_file(self.stage.join(name)) {
                    Ok(()) => false,
                    Err(error) => error.kind() != io::ErrorKind::NotFound,
                })
        });
    }

    pub(crate) fn create_stage_file(
        &self,
        index: usize,
    ) -> io::Result<(OsString, PathBuf, StdFile)> {
        let name = format!(".par3-repair-{index}.tmp");
        let display = self.stage.join(&name);
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&display)?;
        Ok((name.into(), display, file))
    }

    pub(crate) fn open_stage(
        &self,
        name: &OsStr,
        read: bool,
        write: bool,
        options: &ExecutionOptions,
    ) -> EngineResult<EngineFile> {
        EngineFile::open_with(options, || {
            OpenOptions::new()
                .read(read)
                .write(write)
                .open(self.stage.join(name))
        })
    }

    pub(crate) fn open_stage_file(
        &self,
        name: &OsStr,
        read: bool,
        write: bool,
    ) -> io::Result<StdFile> {
        OpenOptions::new()
            .read(read)
            .write(write)
            .open(self.stage.join(name))
    }

    pub(crate) fn open_destination(&self, destination: &Destination) -> io::Result<StdFile> {
        StdFile::open(&destination.display)
    }

    /// Move the verified stage to `destination`; see the native tree's
    /// `install`. With `backup`, the original moves to the first free `.N`
    /// and the stage into the name it vacated, never renaming over a file.
    pub(crate) fn install(
        &self,
        stage_name: &OsStr,
        destination: &Destination,
        backup: bool,
    ) -> io::Result<Option<PathBuf>> {
        let (parent, filename) = relative_parent(&self.base, &destination.relative, true)?;
        let target = parent.join(&filename);
        let mut saved = None;
        match std::fs::symlink_metadata(&target) {
            Ok(metadata) if !metadata.is_file() || metadata.file_type().is_symlink() => {
                return Err(io::Error::other(EngineError::InvalidState(
                    "destination is not a regular file",
                )));
            }
            Ok(_) if backup => {
                for index in 1..100_000u32 {
                    let mut backup_name = filename.to_os_string();
                    backup_name.push(format!(".{index}"));
                    let backup_path = parent.join(backup_name);
                    match std::fs::hard_link(&target, &backup_path) {
                        Ok(()) => {
                            if let Err(error) = std::fs::remove_file(&target) {
                                std::fs::remove_file(&backup_path)?;
                                return Err(error);
                            }
                        }
                        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                        Err(_) => match std::fs::symlink_metadata(&backup_path) {
                            Ok(_) => continue,
                            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                                std::fs::rename(&target, &backup_path)?;
                            }
                            Err(error) => return Err(error),
                        },
                    }
                    saved = Some(backup_path);
                    break;
                }
                if saved.is_none() {
                    return Err(io::Error::other(EngineError::resource_limit(
                        "backup names",
                    )));
                }
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        // WASI has no no-replace rename: with `backup` the vacated name is
        // checked free just before each rename into it, as the native tree
        // does where the filesystem refuses one.
        let moved = if backup {
            rename_checked(&self.stage.join(stage_name), &target)
        } else {
            std::fs::rename(self.stage.join(stage_name), &target)
        };
        if let Err(error) = moved {
            if let Some(backup_path) = &saved {
                rename_checked(backup_path, &target)?;
            }
            return Err(error);
        }
        Ok(saved)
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
        let suffix = format!(".par3-alias-{sequence:x}");
        let mut created = Vec::new();
        let mut probe = || -> EngineResult<bool> {
            for (position, &index) in group.iter().enumerate() {
                check()?;
                let (path, written) = files[index];
                let (parent, mut name) = relative_parent(&self.base, Path::new(path), true)?;
                name.push(&suffix);
                if written && position + 1 < group.len() {
                    match OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(parent.join(&name))
                    {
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
                    match std::fs::symlink_metadata(parent.join(&name)) {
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
            let removed = relative_parent(&self.base, Path::new(path), false).and_then(
                |(parent, mut name)| {
                    name.push(&suffix);
                    std::fs::remove_file(parent.join(&name))
                },
            );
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
}

impl Drop for RepairTree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(self.base.join(&self.stage_component));
    }
}

pub(crate) const MIN_REPAIR_HANDLES: usize = 2;

/// Rename `from` to `to` only when `to` is free, failing with
/// `AlreadyExists` instead of replacing a file there.
fn rename_checked(from: &Path, to: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(to) {
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "rename destination exists",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => std::fs::rename(from, to),
        Err(error) => Err(error),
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

fn check_existing_destination(root: &Path, relative: &Path) -> io::Result<()> {
    let (parents, filename) = split_relative(relative)?;
    let mut directory = root.to_owned();
    for component in parents {
        directory.push(component);
        match std::fs::symlink_metadata(&directory) {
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
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        }
    }
    match std::fs::symlink_metadata(directory.join(filename)) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "repair destination is a symbolic link",
        )),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn relative_parent(root: &Path, relative: &Path, create: bool) -> io::Result<(PathBuf, OsString)> {
    let (parents, filename) = split_relative(relative)?;
    let mut directory = root.to_owned();
    for component in parents {
        directory.push(component);
        match std::fs::symlink_metadata(&directory) {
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
                std::fs::create_dir(&directory)?;
            }
            Err(error) => return Err(error),
        }
    }
    Ok((directory, filename))
}

fn split_relative(relative: &Path) -> io::Result<(Vec<OsString>, OsString)> {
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
    let filename = components
        .pop()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "repair path is empty"))?;
    Ok((components, filename))
}
