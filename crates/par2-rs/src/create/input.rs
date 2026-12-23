//! One protected file of a [`Par2Creator`](super::Par2Creator) as its caller
//! has it: a local path, a reader that can be read at any offset, or a reader
//! that can only be read once from front to back.

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::UNIX_EPOCH;

use crate::error::{ForwardSourceError, Par2Error, Result};

use super::access::{
    CreationSourceAccess, CreationSourceId, CreationSourceSnapshot, OpenDiskSource, disk_snapshot,
    unknown_source,
};
use super::source::FIRST_HASH_BYTES;

/// Bytes that can be read at any offset, from several threads at once.
///
/// Implemented for [`File`], byte slices and vectors, and for references,
/// boxes and [`Arc`]s of anything that implements it.
pub trait ReadAt: Send + Sync {
    /// Read up to `out.len()` bytes at `offset` into `out` and return how
    /// many were read. A short read is continued, `Interrupted` is retried,
    /// and zero means the end.
    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize>;

    /// How many bytes there are.
    fn size(&self) -> io::Result<u64>;

    /// A value that changes when the bytes do. Creation reads it while
    /// planning, before it reads the bytes and after its last read, and
    /// refuses the source when it moved. The default is for bytes that never
    /// change.
    fn version(&self) -> io::Result<u64> {
        Ok(0)
    }
}

/// The version of a file is its modified time.
impl ReadAt for File {
    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        crate::repairer::read_file_at(self, out, offset)
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.metadata()?.len())
    }

    fn version(&self) -> io::Result<u64> {
        // Storage without modified times leaves the length as the only check.
        Ok(self
            .metadata()?
            .modified()
            .ok()
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |age| age.as_nanos() as u64))
    }
}

impl ReadAt for [u8] {
    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        let rest = usize::try_from(offset)
            .ok()
            .and_then(|start| self.get(start..))
            .unwrap_or_default();
        let count = rest.len().min(out.len());
        out[..count].copy_from_slice(&rest[..count]);
        Ok(count)
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.len() as u64)
    }
}

impl ReadAt for Vec<u8> {
    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        self.as_slice().read_at(offset, out)
    }

    fn size(&self) -> io::Result<u64> {
        self.as_slice().size()
    }
}

macro_rules! read_at_through {
    ($($pointer:ty),*) => {$(
        impl<T: ReadAt + ?Sized> ReadAt for $pointer {
            fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
                (**self).read_at(offset, out)
            }

            fn size(&self) -> io::Result<u64> {
                (**self).size()
            }

            fn version(&self) -> io::Result<u64> {
                (**self).version()
            }
        }
    )*};
}

read_at_through!(&T, Box<T>, Arc<T>);

/// One file to protect: the name recorded in the set, and where its bytes
/// come from. See [`Par2Creator::with_inputs`](super::Par2Creator::with_inputs).
pub struct CreationInput {
    name: String,
    source: InputSource,
}

enum InputSource {
    Path(PathBuf),
    Positioned {
        reader: Box<dyn ReadAt>,
        /// How many of the reader's bytes to protect; all when `None`.
        len: Option<u64>,
    },
    Forward(ForwardInput),
}

impl CreationInput {
    /// The local file at `path`. A relative path is relative to the
    /// process's current directory.
    pub fn path(name: impl Into<String>, path: impl Into<PathBuf>) -> Self {
        Self {
            name: name.into(),
            source: InputSource::Path(path.into()),
        }
    }

    /// Everything `reader` holds, read at the offsets creation chooses,
    /// several at once and some more than once.
    pub fn positioned(name: impl Into<String>, reader: impl ReadAt + 'static) -> Self {
        Self {
            name: name.into(),
            source: InputSource::Positioned {
                reader: Box::new(reader),
                len: None,
            },
        }
    }

    /// The first `len` bytes of `reader`. Planning refuses a reader that
    /// holds fewer.
    pub fn positioned_with_len(
        name: impl Into<String>,
        len: u64,
        reader: impl ReadAt + 'static,
    ) -> Self {
        Self {
            name: name.into(),
            source: InputSource::Positioned {
                reader: Box::new(reader),
                len: Some(len),
            },
        }
    }

    /// Bytes that arrive once, in order, such as a pipe, a socket or a
    /// decompressor. `reader` must end after exactly `len` bytes; anything
    /// else fails the creation with a
    /// [`ForwardSourceError`](crate::ForwardSourceError).
    ///
    /// - Every forward reader of a set must be live at once: they are not
    ///   read in the order given, and none may wait for another to finish.
    ///   Forward readers may also be read on different threads at the same
    ///   time.
    /// - [`plan`](super::Par2Creator::plan) reads each one's first 16 KiB,
    ///   from which PAR2 derives the file's identity, and keeps it until the
    ///   bytes are used.
    /// - One byte past `len` is asked for, so that a reader holding more than
    ///   it declared is caught. A reader must therefore reach its end, not
    ///   wait there for more.
    /// - The bytes are gone once a creation has read them: one plan can be
    ///   created once.
    ///
    /// A set with a forward input is encoded in one pass, which holds every
    /// recovery block in memory. Planning refuses a set for which that does
    /// not fit the memory limit; prefer
    /// [`positioned`](Self::positioned) or [`path`](Self::path) wherever the
    /// bytes can be read again.
    pub fn forward(name: impl Into<String>, len: u64, reader: impl Read + Send + 'static) -> Self {
        Self {
            name: name.into(),
            source: InputSource::Forward(ForwardInput {
                len,
                state: Mutex::new(ForwardState::Unread(Box::new(reader))),
            }),
        }
    }

    /// The name recorded in the set.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether the bytes can be read only once.
    pub fn is_forward(&self) -> bool {
        matches!(self.source, InputSource::Forward(_))
    }
}

impl fmt::Debug for CreationInput {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = formatter.debug_struct("CreationInput");
        debug.field("name", &self.name);
        match &self.source {
            InputSource::Path(path) => debug.field("path", path),
            InputSource::Positioned { len: Some(len), .. } => debug.field("positioned", len),
            InputSource::Positioned { len: None, .. } => debug.field("positioned", &"whole"),
            InputSource::Forward(input) => debug.field("forward", &input.len),
        };
        debug.finish()
    }
}

/// A creator's inputs as the access it reads through; source `i` is input
/// `i`.
pub(crate) struct InputSources {
    inputs: Vec<CreationInput>,
}

impl InputSources {
    pub(crate) fn new(inputs: Vec<CreationInput>) -> Self {
        Self { inputs }
    }

    pub(crate) fn names(&self) -> Vec<String> {
        self.inputs.iter().map(|input| input.name.clone()).collect()
    }

    /// The bytes held between planning and creation for the forward inputs,
    /// or `None` when there is no forward input.
    pub(crate) fn forward_prefix_bytes(&self) -> Option<u64> {
        let mut forward_inputs = false;
        let mut total = 0u64;
        for input in &self.inputs {
            match &input.source {
                InputSource::Forward(forward) => {
                    forward_inputs = true;
                    total = total.saturating_add(forward.prefix_len());
                }
                InputSource::Path(_) | InputSource::Positioned { .. } => {}
            }
        }
        forward_inputs.then_some(total)
    }

    /// The path an input is known by: the canonical path of a local file, so
    /// that an output over it is refused, else its name.
    pub(crate) fn resolve(&self, index: usize) -> Result<PathBuf> {
        let input = &self.inputs[index];
        match &input.source {
            InputSource::Path(path) => fs::canonicalize(path).map_err(Par2Error::Io),
            InputSource::Positioned {
                reader,
                len: Some(len),
            } => {
                let size = reader.size().map_err(Par2Error::Io)?;
                if size < *len {
                    return Err(Par2Error::UnsafeCreationSource {
                        path: input.name.clone(),
                        reason: format!("the reader holds {size} of the {len} bytes declared"),
                    });
                }
                Ok(PathBuf::from(&input.name))
            }
            InputSource::Positioned { len: None, .. } => Ok(PathBuf::from(&input.name)),
            InputSource::Forward(forward) => {
                // Refused here, before any output is opened.
                if matches!(*forward.lock(), ForwardState::Spent) {
                    return Err(Par2Error::Io(spent(&input.name)));
                }
                Ok(PathBuf::from(&input.name))
            }
        }
    }

    fn input(&self, source: CreationSourceId) -> io::Result<&CreationInput> {
        usize::try_from(source.0)
            .ok()
            .and_then(|index| self.inputs.get(index))
            .ok_or_else(unknown_source)
    }
}

impl CreationSourceAccess for InputSources {
    fn snapshot(&self, source: CreationSourceId) -> io::Result<Option<CreationSourceSnapshot>> {
        let input = self.input(source)?;
        let (len, version) = match &input.source {
            InputSource::Path(path) => return disk_snapshot(path),
            InputSource::Positioned { reader, len } => {
                let size = reader.size()?;
                (len.map_or(size, |len| len.min(size)), reader.version()?)
            }
            InputSource::Forward(forward) => {
                // An empty file is left out of the set, so no read would
                // ever find that its reader holds something.
                if forward.len == 0 {
                    forward.with_prefix(&input.name, |_| ())?;
                }
                (forward.len, 0)
            }
        };
        Ok(Some(CreationSourceSnapshot {
            len,
            modified: None,
            generation: u128::from(version),
        }))
    }

    fn read_at(&self, source: CreationSourceId, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        let input = self.input(source)?;
        match &input.source {
            InputSource::Path(path) => {
                crate::repairer::read_file_at(&File::open(path)?, out, offset)
            }
            InputSource::Positioned { reader, .. } => reader.read_at(offset, out),
            InputSource::Forward(forward) => {
                if offset >= forward.prefix_len() {
                    return Err(io::ErrorKind::Unsupported.into());
                }
                forward.with_prefix(&input.name, |prefix| prefix.read_at(offset, out))?
            }
        }
    }

    fn open(&self, source: CreationSourceId) -> io::Result<Option<Box<dyn CreationSourceAccess>>> {
        match &self.input(source)?.source {
            InputSource::Path(path) => Ok(Some(Box::new(OpenDiskSource {
                source,
                file: File::open(path)?,
            }))),
            InputSource::Positioned { .. } | InputSource::Forward(_) => Ok(None),
        }
    }

    fn open_sequential(
        &self,
        source: CreationSourceId,
    ) -> io::Result<Option<Box<dyn Read + Send>>> {
        let input = self.input(source)?;
        match &input.source {
            InputSource::Forward(forward) => Ok(Some(Box::new(forward.take(&input.name)?))),
            InputSource::Path(_) | InputSource::Positioned { .. } => Ok(None),
        }
    }
}

type ForwardReader = Box<dyn Read + Send>;

struct ForwardInput {
    len: u64,
    state: Mutex<ForwardState>,
}

enum ForwardState {
    Unread(ForwardReader),
    /// The first 16 KiB is read and kept; the reader stands behind it.
    Identified {
        prefix: Vec<u8>,
        reader: ForwardReader,
    },
    /// The reader was handed to a creation, or failed.
    Spent,
}

impl ForwardInput {
    fn prefix_len(&self) -> u64 {
        self.len.min(FIRST_HASH_BYTES)
    }

    fn lock(&self) -> MutexGuard<'_, ForwardState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The state once the prefix has been read, or the error that the reader
    /// is spent.
    fn identified(&self, name: &str) -> io::Result<MutexGuard<'_, ForwardState>> {
        let mut state = self.lock();
        *state = match std::mem::replace(&mut *state, ForwardState::Spent) {
            ForwardState::Unread(mut reader) => {
                let mut prefix = vec![0; self.prefix_len() as usize];
                let mut done = 0;
                while done < prefix.len() {
                    match read_some(&mut reader, &mut prefix[done..]) {
                        Ok(0) => {
                            return Err(ForwardSourceError::EndedEarly {
                                name: name.to_string(),
                                declared: self.len,
                                read: done as u64,
                            }
                            .into());
                        }
                        Ok(count) => done += count,
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                        Err(error) => return Err(error),
                    }
                }
                if self.len == 0 {
                    expect_end(&mut reader, name, 0)?;
                }
                ForwardState::Identified { prefix, reader }
            }
            ForwardState::Spent => return Err(spent(name)),
            identified @ ForwardState::Identified { .. } => identified,
        };
        Ok(state)
    }

    fn with_prefix<T>(&self, name: &str, read: impl FnOnce(&[u8]) -> T) -> io::Result<T> {
        match &*self.identified(name)? {
            ForwardState::Identified { prefix, .. } => Ok(read(prefix)),
            ForwardState::Unread(_) | ForwardState::Spent => Err(spent(name)),
        }
    }

    /// Hand the bytes over, from the first one on, for their only read.
    fn take(&self, name: &str) -> io::Result<ForwardPass> {
        match std::mem::replace(&mut *self.identified(name)?, ForwardState::Spent) {
            ForwardState::Identified { prefix, reader } => Ok(ForwardPass {
                name: name.to_string(),
                declared: self.len,
                read: 0,
                prefix,
                reader,
            }),
            ForwardState::Unread(_) | ForwardState::Spent => Err(spent(name)),
        }
    }
}

/// The one read of a forward input. It delivers exactly the declared bytes,
/// and the read that would deliver the last of them fails instead when the
/// reader holds more.
struct ForwardPass {
    name: String,
    declared: u64,
    read: u64,
    /// Freed once delivered.
    prefix: Vec<u8>,
    reader: ForwardReader,
}

impl Read for ForwardPass {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let left = self.declared - self.read;
        let wanted = usize::try_from(left).map_or(out.len(), |left| left.min(out.len()));
        if wanted == 0 {
            return Ok(0);
        }
        let out = &mut out[..wanted];
        let count = if self.prefix.is_empty() {
            read_some(&mut self.reader, out)?
        } else {
            let count = self.prefix.read_at(self.read, out)?;
            if self.read + count as u64 == self.prefix.len() as u64 {
                self.prefix = Vec::new();
            }
            count
        };
        if count == 0 {
            return Err(ForwardSourceError::EndedEarly {
                name: self.name.clone(),
                declared: self.declared,
                read: self.read,
            }
            .into());
        }
        self.read += count as u64;
        if self.read == self.declared {
            expect_end(&mut self.reader, &self.name, self.declared)?;
        }
        Ok(count)
    }
}

fn spent(name: &str) -> io::Error {
    ForwardSourceError::Spent {
        name: name.to_string(),
    }
    .into()
}

/// One read, refusing a count larger than the buffer.
fn read_some(reader: &mut ForwardReader, out: &mut [u8]) -> io::Result<usize> {
    let count = reader.read(out)?;
    if count > out.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "source returned an invalid read length",
        ));
    }
    Ok(count)
}

/// Refuse a reader that has a byte left.
fn expect_end(reader: &mut ForwardReader, name: &str, declared: u64) -> io::Result<()> {
    loop {
        match reader.read(&mut [0]) {
            Ok(0) => return Ok(()),
            Ok(_) => {
                return Err(ForwardSourceError::RanLong {
                    name: name.to_string(),
                    declared,
                }
                .into());
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}
