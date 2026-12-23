//! Where a creation's files go: the local filesystem, or a place its caller
//! writes to.

use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

use crate::error::{Par2Error, Result};
use crate::types::CancellationToken;

use super::output::LocalTransaction;
use super::plan::writable_target;

/// Receives the files of one set from
/// [`Par2Creator::create_to`](super::Par2Creator::create_to).
///
/// Every file is created before any recovery data is computed, and all of
/// them stay open together until the set is complete. Then every file is
/// finished, and [`commit`](Self::commit) makes the set visible.
pub trait CreationOutput: Send + Sync {
    /// Open the output file `name`, which will hold exactly `len` bytes.
    fn create(&self, name: &str, len: u64) -> Result<Box<dyn OutputFile>>;

    /// Every file is finished: publish the set. An error is the creation's
    /// result, and what to clean up is then for the implementation to decide;
    /// [`abort`](Self::abort) is not called.
    fn commit(&self) -> Result<()> {
        Ok(())
    }

    /// The creation failed or was cancelled before `commit` was called:
    /// discard what was written. Called once, when at least one file was
    /// asked for, after every [`OutputFile`] has been dropped.
    fn abort(&self) {}
}

/// One output file being written.
pub trait OutputFile: Send + Sync {
    /// Write all of `data` at `offset`. Called from several threads at once.
    /// A range may be written again before [`finish`](Self::finish), and the
    /// last write is the one that counts. Every byte of the announced length
    /// is written, and none past it.
    fn write_at(&self, offset: u64, data: &[u8]) -> Result<()>;

    /// Every byte is written.
    fn finish(self: Box<Self>) -> Result<()>;
}

/// Writes a set into a local directory, staged and published as
/// [`Par2Creator::create`](super::Par2Creator::create) does it: no output
/// appears under its name before the whole set is written, and a failure
/// leaves neither an output nor a staged file.
///
/// It serves one creation at a time. An output that exists is refused, unless
/// [`overwrite`](Self::overwrite) is set. Creation cannot tell whether an
/// output is one of the set's sources: with `overwrite` set, keep the two
/// apart.
pub struct LocalFiles {
    directory: PathBuf,
    overwrite: bool,
    transaction: Mutex<Option<LocalTransaction>>,
}

impl LocalFiles {
    /// Write into `directory`, which must exist.
    pub fn new(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: directory.into(),
            overwrite: false,
            transaction: Mutex::new(None),
        }
    }

    /// Whether files that exist are replaced. The default is to refuse them.
    pub fn overwrite(mut self, overwrite: bool) -> Self {
        self.overwrite = overwrite;
        self
    }

    fn take(&self) -> Option<LocalTransaction> {
        self.lock().take()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<LocalTransaction>> {
        self.transaction
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl CreationOutput for LocalFiles {
    fn create(&self, name: &str, len: u64) -> Result<Box<dyn OutputFile>> {
        let mut components = Path::new(name).components();
        if !matches!(
            (components.next(), components.next()),
            (Some(Component::Normal(_)), None)
        ) {
            return Err(Par2Error::UnsafeCreationOutput {
                path: name.to_string(),
                reason: "output is not a file name without a directory".to_string(),
            });
        }
        let target = self.directory.join(name);
        let snapshot = writable_target(&target, self.overwrite)?;
        self.lock()
            .get_or_insert_with(LocalTransaction::default)
            .stage(target, snapshot, len)
    }

    fn commit(&self) -> Result<()> {
        // Creation honours a cancel until it calls this.
        match self.take() {
            Some(transaction) => transaction.publish(self.overwrite, &CancellationToken::new()),
            None => Ok(()),
        }
    }

    fn abort(&self) {
        drop(self.take());
    }
}
