//! Where creation reads its source files: the public access trait, and the
//! local-disk implementation behind the path constructors.

use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use crate::error::{Par2Error, Result};

use super::input::{CreationInput, InputSources};

/// Caller-assigned identity of one creation source, independent of its
/// recorded name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CreationSourceId(pub u64);

/// What a creation source looked like at one moment. Creation takes one while
/// planning and refuses the source with [`Par2Error::CreationSourceChanged`]
/// when a later one differs in any field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreationSourceSnapshot {
    /// Length in bytes.
    pub len: u64,
    /// Modified time, or `None` when the storage reports none.
    pub modified: Option<SystemTime>,
    /// Which file or which content the source holds, such as a file id or a
    /// version counter. It must change when the source is replaced or
    /// rewritten in a way `len` and `modified` do not show. Use a constant
    /// when the storage has nothing to give.
    pub generation: u128,
}

/// Read-only access to the source files of a
/// [`Par2Creator`](super::Par2Creator) whose bytes do not come from local
/// paths; see [`Par2Creator::with_source_access`](super::Par2Creator::with_source_access).
///
/// Methods are called from several threads at once, for the same source and
/// for different ones. An error is returned to the caller of the creator as
/// [`Par2Error::Io`]; `Interrupted` is retried.
pub trait CreationSourceAccess: Send + Sync {
    /// The source as it is now, or `None` when it is absent or is not a
    /// readable file.
    fn snapshot(&self, source: CreationSourceId) -> io::Result<Option<CreationSourceSnapshot>>;

    /// Read up to `out.len()` bytes at `offset` into `out` and return how
    /// many were read. A short read is continued; zero means the end of the
    /// source, which fails the creation with
    /// [`Par2Error::CreationSourceChanged`] when it comes before the
    /// snapshot's length.
    fn read_at(&self, source: CreationSourceId, offset: u64, out: &mut [u8]) -> io::Result<usize>;

    /// Optionally open `source` once for a run of reads. Creation takes the
    /// opened view's own [`snapshot`](Self::snapshot) before it reads the
    /// file for the encoder or for its hashes, reads through the view, and
    /// drops it when the run ends; it only ever asks the view for `source`.
    /// Creation keeps one view of every source open while it encodes, and a
    /// second one of a source it hashes at the same time.
    ///
    /// The default returns `None`: every call then goes to this access.
    fn open(&self, _source: CreationSourceId) -> io::Result<Option<Box<dyn CreationSourceAccess>>> {
        Ok(None)
    }

    /// Optional efficient forward reader over `source` from offset zero to
    /// its end. Where creation reads a whole file in order it uses this in
    /// place of [`read_at`](Self::read_at); every other read is positional.
    /// The default returns `None`.
    fn open_sequential(
        &self,
        _source: CreationSourceId,
    ) -> io::Result<Option<Box<dyn Read + Send>>> {
        Ok(None)
    }
}

/// One source given to
/// [`Par2Creator::with_source_access`](super::Par2Creator::with_source_access).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamedCreationSource {
    /// The id the access knows the source by.
    pub id: CreationSourceId,
    /// The name recorded in the PAR2 set.
    pub name: String,
}

/// The sources of a creator built over a caller's access: `ids[i]` is
/// recorded as `names[i]`.
#[derive(Clone)]
pub(crate) struct AccessSources {
    pub(crate) access: Arc<dyn CreationSourceAccess>,
    pub(crate) ids: Vec<CreationSourceId>,
    pub(crate) names: Vec<String>,
    /// The inputs behind `access` when the creator was given
    /// [`CreationInput`](super::CreationInput)s.
    pub(crate) inputs: Option<Arc<InputSources>>,
}

impl AccessSources {
    pub(crate) fn of_inputs(inputs: Vec<CreationInput>) -> Self {
        let inputs = Arc::new(InputSources::new(inputs));
        let names = inputs.names();
        Self {
            access: Arc::clone(&inputs) as Arc<dyn CreationSourceAccess>,
            ids: (0..names.len() as u64).map(CreationSourceId).collect(),
            names,
            inputs: Some(inputs),
        }
    }
}

/// Where a creator's sources come from.
#[derive(Clone)]
pub(crate) enum CreatorSources {
    /// The paths in the options' `inputs`, recorded under `names` by input
    /// index when the caller chose them.
    Paths {
        names: Option<Vec<String>>,
    },
    Access(AccessSources),
}

impl CreatorSources {
    /// The bytes held for the sources that can be read only once, or `None`
    /// when every source can be read again.
    pub(crate) fn forward_prefix_bytes(&self) -> Option<u64> {
        match self {
            Self::Paths { .. } => None,
            Self::Access(sources) => sources.forward_prefix_bytes(),
        }
    }
}

impl AccessSources {
    // Kept out of line so that `inputs` is read only once the sources are
    // known to be this variant. Inlined, the optimiser folds the variant test
    // and the `inputs` test into one conditional compare, reading bytes the
    // path variant leaves unwritten; the outcome never depends on them, but
    // Memcheck on ARM64 reports the jump.
    #[inline(never)]
    fn forward_prefix_bytes(&self) -> Option<u64> {
        self.inputs.as_ref()?.forward_prefix_bytes()
    }
}

/// The local-disk access behind the path constructors: source `i` is the
/// canonical path of input `i`.
pub(crate) struct DiskCreationAccess {
    pub(crate) paths: Vec<PathBuf>,
}

impl DiskCreationAccess {
    fn path(&self, source: CreationSourceId) -> io::Result<&Path> {
        usize::try_from(source.0)
            .ok()
            .and_then(|index| self.paths.get(index))
            .map(PathBuf::as_path)
            .ok_or_else(unknown_source)
    }
}

impl CreationSourceAccess for DiskCreationAccess {
    fn snapshot(&self, source: CreationSourceId) -> io::Result<Option<CreationSourceSnapshot>> {
        disk_snapshot(self.path(source)?)
    }

    fn read_at(&self, source: CreationSourceId, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        crate::repairer::read_file_at(&File::open(self.path(source)?)?, out, offset)
    }

    fn open(&self, source: CreationSourceId) -> io::Result<Option<Box<dyn CreationSourceAccess>>> {
        let file = File::open(self.path(source)?)?;
        Ok(Some(Box::new(OpenDiskSource { source, file })))
    }

    // A file on disk is read by position through its opened view.
    fn open_sequential(
        &self,
        _source: CreationSourceId,
    ) -> io::Result<Option<Box<dyn Read + Send>>> {
        Ok(None)
    }
}

/// One open source file. Its snapshot is the handle's own metadata, so a file
/// swapped under the path cannot pass for the one being read.
pub(crate) struct OpenDiskSource {
    pub(crate) source: CreationSourceId,
    pub(crate) file: File,
}

impl CreationSourceAccess for OpenDiskSource {
    fn snapshot(&self, source: CreationSourceId) -> io::Result<Option<CreationSourceSnapshot>> {
        if source != self.source {
            return Ok(None);
        }
        Ok(metadata_snapshot(&self.file.metadata()?))
    }

    fn read_at(&self, source: CreationSourceId, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        if source != self.source {
            return Err(unknown_source());
        }
        crate::repairer::read_file_at(&self.file, out, offset)
    }

    // This is the opened view; reads go to its own handle.
    fn open(&self, _source: CreationSourceId) -> io::Result<Option<Box<dyn CreationSourceAccess>>> {
        Ok(None)
    }

    // The handle is read by position, so several readers can share it.
    fn open_sequential(
        &self,
        _source: CreationSourceId,
    ) -> io::Result<Option<Box<dyn Read + Send>>> {
        Ok(None)
    }
}

pub(crate) fn unknown_source() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, "unregistered PAR2 source")
}

/// The snapshot of the file `path` names; `None` when it is not a regular
/// file.
pub(crate) fn disk_snapshot(path: &Path) -> io::Result<Option<CreationSourceSnapshot>> {
    Ok(metadata_snapshot(&fs::metadata(path)?))
}

/// Length, modified time, and on Unix the device and inode.
fn metadata_snapshot(metadata: &Metadata) -> Option<CreationSourceSnapshot> {
    if !metadata.is_file() {
        return None;
    }
    #[cfg(unix)]
    let generation = {
        use std::os::unix::fs::MetadataExt;
        (u128::from(metadata.dev()) << 64) | u128::from(metadata.ino())
    };
    #[cfg(not(unix))]
    let generation = 0;
    Some(CreationSourceSnapshot {
        len: metadata.len(),
        modified: metadata.modified().ok(),
        generation,
    })
}

/// One source opened for a run of reads: the access's own view of it, or the
/// access itself when it opens none.
pub(crate) struct OpenSource<'a> {
    access: &'a dyn CreationSourceAccess,
    view: Option<Box<dyn CreationSourceAccess>>,
    id: CreationSourceId,
}

impl<'a> OpenSource<'a> {
    pub(crate) fn open(
        access: &'a dyn CreationSourceAccess,
        id: CreationSourceId,
    ) -> io::Result<Self> {
        Ok(Self {
            access,
            view: access.open(id)?,
            id,
        })
    }

    fn reads(&self) -> &dyn CreationSourceAccess {
        self.view.as_deref().unwrap_or(self.access)
    }

    pub(crate) fn snapshot(&self) -> io::Result<Option<CreationSourceSnapshot>> {
        self.reads().snapshot(self.id)
    }

    /// Positional `read_exact` of one source range; a source that ends short
    /// of it changed under the create.
    pub(crate) fn read_exact_at(&self, buffer: &mut [u8], offset: u64, label: &Path) -> Result<()> {
        let reads = self.reads();
        fill(buffer, label, |done, rest| {
            reads.read_at(self.id, offset + done as u64, rest)
        })
    }

    /// The access's forward reader over this source, when it has one.
    pub(crate) fn forward(&self) -> Result<Option<ForwardReader>> {
        Ok(self
            .reads()
            .open_sequential(self.id)
            .map_err(Par2Error::Io)?
            .map(|reader| ForwardReader {
                reader: Mutex::new(reader),
                position: 0,
            }))
    }
}

/// A forward reader and the offset its next byte has. The mutex is never
/// locked: it only makes the holder shareable, and reads go through `get_mut`.
pub(crate) struct ForwardReader {
    reader: Mutex<Box<dyn Read + Send>>,
    position: u64,
}

impl ForwardReader {
    pub(crate) fn position(&self) -> u64 {
        self.position
    }

    pub(crate) fn read_exact(&mut self, buffer: &mut [u8], label: &Path) -> Result<()> {
        let reader = self
            .reader
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        fill(buffer, label, |_, rest| reader.read(rest))?;
        self.position += buffer.len() as u64;
        Ok(())
    }
}

/// Fill `buffer` from `read(done, rest)`.
fn fill(
    buffer: &mut [u8],
    label: &Path,
    mut read: impl FnMut(usize, &mut [u8]) -> io::Result<usize>,
) -> Result<()> {
    let changed = || Par2Error::CreationSourceChanged {
        path: label.display().to_string(),
    };
    let mut done = 0;
    while done < buffer.len() {
        let rest = &mut buffer[done..];
        let wanted = rest.len();
        match read(done, rest) {
            Ok(0) => return Err(changed()),
            Ok(count) if count > wanted => {
                return Err(Par2Error::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "source returned an invalid read length",
                )));
            }
            Ok(count) => done += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Err(changed()),
            Err(error) => return Err(Par2Error::Io(error)),
        }
    }
    Ok(())
}
