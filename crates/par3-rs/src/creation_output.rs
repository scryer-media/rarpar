//! Where a created set goes, and the one sequence every destination is
//! written through.

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::runtime::{
    EngineError, EngineFile, EngineResult, ExecutionOptions, OpenBudgeted, StageGuard,
};
use crate::session_repair::ScratchFile;

/// Where a set's files go. Nothing counts as published until [`Self::commit`].
///
/// [`CreationPlan::execute_to`](crate::creation::CreationPlan::execute_to)
/// creates one file at a time, each finished before the next is created, and
/// commits once every file is finished and the sources are known not to have
/// changed. When it fails after calling [`Self::create`], whatever failed, it
/// calls [`Self::abort`] once and never commits. It does not abort after a
/// commit that failed: only the output knows what that published, so its
/// commit cleans up after itself, and returns
/// [`EngineError::OutputsCommitted`] when part of the set stays published.
pub trait CreationOutput: Send + Sync {
    /// Begin the file `name`, which will hold exactly `len` bytes. Files are
    /// created in the engine's order, not that of the names returned.
    fn create(&self, name: &str, len: u64) -> EngineResult<Box<dyn OutputFile>>;

    /// Publish every finished file.
    fn commit(&self) -> EngineResult<()> {
        Ok(())
    }

    /// Discard whatever was created. The file being written, if any, has been
    /// dropped unfinished.
    fn abort(&self) {}
}

/// One file of a set as it is written.
pub trait OutputFile: Send + Sync {
    /// Write all of `data` at `offset`. Offsets ascend from zero with no gap
    /// and no rewrite, so an append-only store can ignore `offset`. After an
    /// error the file is dropped without another call.
    fn write_at(&self, offset: u64, data: &[u8]) -> EngineResult<()>;

    /// Every byte has been written.
    fn finish(self: Box<Self>) -> EngineResult<()>;
}

/// Finished carriers, one after another in the order of
/// [`CreationPlan::output_names`](crate::creation::CreationPlan::output_names),
/// each front to back: an archive, a socket, a buffer.
///
/// There is no undo. The sources are checked once more after the last
/// carrier, so what a sink received is a set only when
/// [`CreationPlan::write_carriers`](crate::creation::CreationPlan::write_carriers)
/// returns `Ok`.
pub trait CarrierSink {
    /// Begin the carrier `name`, which will hold exactly `len` bytes.
    fn begin(&mut self, name: &str, len: u64) -> EngineResult<()>;

    /// The next bytes of the carrier.
    fn write(&mut self, bytes: &[u8]) -> EngineResult<()>;

    /// The carrier is whole.
    fn finish(&mut self) -> EngineResult<()>;
}

/// Where recovery rows wait between encoding and writing.
#[non_exhaustive]
#[derive(Clone, Copy, Debug)]
pub enum CreationScratch<'a> {
    /// Memory when the budget has room for every row beside the encode,
    /// otherwise a file in this folder, removed before the call returns.
    Directory(&'a Path),
    /// Memory only: the block size times the recovery count, from the plan's
    /// budget. Refused with [`EngineError::ResourceLimit`], before anything
    /// is encoded or created, when it does not fit.
    Memory,
}

impl CreationScratch<'_> {
    /// Length of the folder's path, which staging paths are charged by.
    pub(crate) fn path_len(&self) -> usize {
        match self {
            Self::Directory(path) => path.as_os_str().len(),
            Self::Memory => 0,
        }
    }
}

/// A folder outputs are staged in and then linked to their names.
///
/// An existing file is never replaced: creating one refuses it with
/// [`AlreadyExists`](io::ErrorKind::AlreadyExists). Files appear under their
/// names at the commit, and a commit that stops part way returns
/// [`EngineError::OutputInterrupted`] with the paths installed. Nothing is
/// synchronized to storage. A name's folders must exist.
///
/// One execution at a time writes through a `LocalFiles`; share a plan, not
/// this. It opens one file at a time, outside the plan's handle budget;
/// [`CreationPlan::execute`](crate::creation::CreationPlan::execute) writes
/// the same files within it, and refuses existing ones before it encodes.
#[derive(Debug)]
pub struct LocalFiles {
    directory: PathBuf,
    /// Handles of its own, and nothing to cancel: the engine checks the
    /// plan's token between writes.
    options: ExecutionOptions,
    staged: Arc<Staged>,
}

/// Finished files waiting for the commit, each with its destination.
#[derive(Default)]
struct Staged(Mutex<Vec<(ScratchFile, PathBuf)>>);

impl Staged {
    fn lock(&self) -> MutexGuard<'_, Vec<(ScratchFile, PathBuf)>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl std::fmt::Debug for Staged {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} staged", self.lock().len())
    }
}

impl LocalFiles {
    /// Outputs named within `directory`, which must exist.
    pub fn new(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: directory.into(),
            options: ExecutionOptions::default(),
            staged: Arc::default(),
        }
    }
}

impl CreationOutput for LocalFiles {
    fn create(&self, name: &str, _len: u64) -> EngineResult<Box<dyn OutputFile>> {
        let destination = self.directory.join(name);
        refuse_existing(&destination)?;
        let (file, temporary) = stage(&destination, &self.options)?;
        Ok(Box::new(LocalFile {
            file,
            temporary,
            destination,
            staged: Arc::clone(&self.staged),
        }))
    }

    fn commit(&self) -> EngineResult<()> {
        let staged = std::mem::take(&mut *self.staged.lock());
        install(
            staged
                .iter()
                .map(|(temporary, destination)| (temporary, destination.as_path())),
            || {},
        )
    }

    fn abort(&self) {
        let staged = std::mem::take(&mut *self.staged.lock());
        drop(staged);
    }
}

/// Fields drop in order, so the file closes before its path goes.
struct LocalFile {
    file: EngineFile,
    temporary: ScratchFile,
    destination: PathBuf,
    staged: Arc<Staged>,
}

impl OutputFile for LocalFile {
    fn write_at(&self, offset: u64, data: &[u8]) -> EngineResult<()> {
        Ok(self.file.write_all_at(offset, data)?)
    }

    fn finish(self: Box<Self>) -> EngineResult<()> {
        let Self {
            file,
            temporary,
            destination,
            staged,
        } = *self;
        drop(file);
        staged.lock().push((temporary, destination));
        Ok(())
    }
}

fn refuse_existing(destination: &Path) -> EngineResult<()> {
    match std::fs::symlink_metadata(destination) {
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("output exists: {}", destination.display()),
        )
        .into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// An empty file beside `destination`, open for writing.
fn stage(
    destination: &Path,
    options: &ExecutionOptions,
) -> EngineResult<(EngineFile, ScratchFile)> {
    let temporary = ScratchFile::new(destination, options)?;
    let file = OpenOptions::new()
        .write(true)
        .open_budgeted(temporary.path(), options)?;
    Ok((file, temporary))
}

/// Link each staged file to its destination, calling `linked` after each.
fn install<'a>(
    staged: impl Iterator<Item = (&'a ScratchFile, &'a Path)>,
    mut linked: impl FnMut(),
) -> EngineResult<()> {
    let mut installed = Vec::new();
    for (temporary, destination) in staged {
        if let Err(cause) = std::fs::hard_link(temporary.path(), destination) {
            let cause = EngineError::from(cause);
            return Err(if installed.is_empty() {
                cause
            } else {
                EngineError::OutputInterrupted {
                    installed,
                    cause: Box::new(cause),
                }
            });
        }
        installed.push(destination.to_path_buf());
        linked();
    }
    Ok(())
}

/// The order a target takes a set's outputs in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OutputOrder {
    /// Recovery carriers last first, so a spool on the outputs' filesystem
    /// shrinks as they are staged.
    SpoolShrinks,
    /// As the outputs are named.
    Named,
}

/// One destination of an execution. The bytes of the output begun last are
/// written to the target itself.
pub(crate) trait CarrierTarget: Write {
    const ORDER: OutputOrder;

    /// Refuse what can be refused before anything is encoded.
    fn prepare(&mut self) -> EngineResult<()> {
        Ok(())
    }

    /// Begin output `number`, of `len` bytes.
    fn begin(&mut self, number: usize, len: u64) -> EngineResult<()>;

    /// The output begun last holds every byte.
    fn finish(&mut self) -> EngineResult<()>;

    /// Every output is finished and the sources have not changed. Advances
    /// `progress` by each output published.
    fn commit(&mut self, progress: &mut StageGuard) -> EngineResult<()>;
}

fn unopened() -> io::Error {
    EngineError::InvalidState("no output is open").into_io()
}

/// A caller's failure to take bytes, as the writer above it sees it. That
/// writer repeats an interrupted write, and a caller's is not to be repeated.
fn refused(error: EngineError) -> io::Error {
    match error {
        EngineError::Io(error) if error.kind() == io::ErrorKind::Interrupted => {
            io::Error::other(error)
        }
        error => error.into_io(),
    }
}

/// The local files [`CreationPlan::execute`] writes, charged to the plan's
/// own budgets.
///
/// [`CreationPlan::execute`]: crate::creation::CreationPlan::execute
pub(crate) struct LocalTarget<'a> {
    destinations: &'a [PathBuf],
    options: &'a ExecutionOptions,
    current: Option<(EngineFile, ScratchFile, usize)>,
    staged: Vec<Option<ScratchFile>>,
}

impl<'a> LocalTarget<'a> {
    pub(crate) fn new(destinations: &'a [PathBuf], options: &'a ExecutionOptions) -> Self {
        Self {
            destinations,
            options,
            current: None,
            staged: destinations.iter().map(|_| None).collect(),
        }
    }
}

impl CarrierTarget for LocalTarget<'_> {
    const ORDER: OutputOrder = OutputOrder::SpoolShrinks;

    fn prepare(&mut self) -> EngineResult<()> {
        self.destinations
            .iter()
            .try_for_each(|destination| refuse_existing(destination))
    }

    fn begin(&mut self, number: usize, _len: u64) -> EngineResult<()> {
        let (file, temporary) = stage(&self.destinations[number], self.options)?;
        self.current = Some((file, temporary, number));
        Ok(())
    }

    fn finish(&mut self) -> EngineResult<()> {
        let (file, temporary, number) = self.current.take().ok_or_else(unopened)?;
        drop(file);
        self.staged[number] = Some(temporary);
        Ok(())
    }

    fn commit(&mut self, progress: &mut StageGuard) -> EngineResult<()> {
        install(
            self.staged
                .iter()
                .flatten()
                .zip(self.destinations.iter().map(PathBuf::as_path)),
            || progress.advance(1),
        )
    }
}

impl Write for LocalTarget<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.current.as_mut().ok_or_else(unopened)?.0.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A caller's output, aborted unless it is committed.
pub(crate) struct CallerTarget<'a> {
    output: &'a dyn CreationOutput,
    names: &'a [String],
    current: Option<(Box<dyn OutputFile>, u64)>,
    /// Whether a file was asked for and neither published nor given up.
    pending: bool,
}

impl<'a> CallerTarget<'a> {
    pub(crate) fn new(output: &'a dyn CreationOutput, names: &'a [String]) -> Self {
        Self {
            output,
            names,
            current: None,
            pending: false,
        }
    }
}

impl CarrierTarget for CallerTarget<'_> {
    const ORDER: OutputOrder = OutputOrder::SpoolShrinks;

    fn begin(&mut self, number: usize, len: u64) -> EngineResult<()> {
        self.pending = true;
        self.current = Some((self.output.create(&self.names[number], len)?, 0));
        Ok(())
    }

    fn finish(&mut self) -> EngineResult<()> {
        self.current.take().ok_or_else(unopened)?.0.finish()
    }

    fn commit(&mut self, progress: &mut StageGuard) -> EngineResult<()> {
        self.pending = false;
        self.output.commit()?;
        progress.advance(self.names.len() as u64);
        Ok(())
    }
}

impl Write for CallerTarget<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let (file, at) = self.current.as_mut().ok_or_else(unopened)?;
        file.write_at(*at, bytes).map_err(refused)?;
        *at += bytes.len() as u64;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for CallerTarget<'_> {
    fn drop(&mut self) {
        self.current = None;
        if self.pending {
            self.output.abort();
        }
    }
}

/// A caller's sink.
pub(crate) struct SinkTarget<'a> {
    sink: &'a mut dyn CarrierSink,
    names: &'a [String],
}

impl<'a> SinkTarget<'a> {
    pub(crate) fn new(sink: &'a mut dyn CarrierSink, names: &'a [String]) -> Self {
        Self { sink, names }
    }
}

impl CarrierTarget for SinkTarget<'_> {
    const ORDER: OutputOrder = OutputOrder::Named;

    fn begin(&mut self, number: usize, len: u64) -> EngineResult<()> {
        self.sink.begin(&self.names[number], len)
    }

    fn finish(&mut self) -> EngineResult<()> {
        self.sink.finish()
    }

    fn commit(&mut self, progress: &mut StageGuard) -> EngineResult<()> {
        progress.advance(self.names.len() as u64);
        Ok(())
    }
}

impl Write for SinkTarget<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.sink.write(bytes).map_err(refused)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
