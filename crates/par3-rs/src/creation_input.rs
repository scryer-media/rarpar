//! Creation inputs by what the caller holds: a path, a reader at any offset,
//! or a stream.

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::ops::Range;
use std::path::PathBuf;
use std::sync::Arc;

use crate::creation::{CreationOptions, CreationSource, Deduplication};
use crate::creation_forward::ForwardReader;
use crate::mount::MountKind;
use crate::runtime::{EngineError, EngineResult, ExecutionOptions, ForwardUnsupported};
use crate::source::{DiskSourceAccess, SourceAccess, SourceFile, SourceId, SourceSnapshot};

/// Bytes readable at any offset, from several threads at once.
///
/// Implemented for [`std::fs::File`], byte slices and vectors, and for
/// references, boxes and [`Arc`]s of anything that implements it.
pub trait ReadAt: Send + Sync {
    /// Read up to `out.len()` bytes at `offset`. A short read is continued
    /// and an [`Interrupted`](io::ErrorKind::Interrupted) one repeated; 0 is
    /// the end.
    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize>;

    /// Length in bytes now.
    fn size(&self) -> io::Result<u64>;

    /// A value that changes when the bytes do. Creation compares it, with the
    /// length, around its reads and refuses a set whose source changed. The
    /// default declares the bytes immutable.
    fn version(&self) -> io::Result<u64> {
        Ok(0)
    }
}

/// Reads leave the file's own position alone on Unix. The version is the
/// modified time in nanoseconds, so a change the filesystem's clock does not
/// separate from the one before it goes unseen; [`CreationInput::path`] also
/// checks the file's identity and change time.
impl ReadAt for std::fs::File {
    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        #[cfg(unix)]
        {
            std::os::unix::fs::FileExt::read_at(self, out, offset)
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::FileExt::seek_read(self, out, offset)
        }
        #[cfg(not(any(unix, windows)))]
        {
            // One position serves every reader of the handle, so a seek and
            // its read are one step.
            use std::io::{Seek, SeekFrom};
            static POSITION: std::sync::Mutex<()> = std::sync::Mutex::new(());
            let _position = POSITION
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut file = self;
            file.seek(SeekFrom::Start(offset))?;
            file.read(out)
        }
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.metadata()?.len())
    }

    fn version(&self) -> io::Result<u64> {
        let modified = self.metadata()?.modified()?;
        Ok(match modified.duration_since(std::time::UNIX_EPOCH) {
            Ok(after) => after.as_nanos() as u64,
            Err(before) => (before.duration().as_nanos() as u64).wrapping_neg(),
        })
    }
}

impl ReadAt for [u8] {
    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(self.len());
        let take = out.len().min(self.len() - start);
        out[..take].copy_from_slice(&self[start..start + take]);
        Ok(take)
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

impl<T: ReadAt + ?Sized> ReadAt for &T {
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

impl<T: ReadAt + ?Sized> ReadAt for Box<T> {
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

impl<T: ReadAt + ?Sized> ReadAt for Arc<T> {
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

/// One file to protect: the name recorded in the set, and where its bytes
/// are. Hand creation what the caller has; it reads each kind the fastest way
/// that kind allows, and the set is the same bytes whichever it is.
///
/// ```no_run
/// use par3_rs::creation::{CreationInput, CreationOptions, CreationPlan, CreationScratch, LocalFiles};
///
/// # fn main() -> par3_rs::runtime::EngineResult<()> {
/// # let bytes = vec![0u8; 100];
/// let plan = CreationPlan::from_inputs(
///     vec![
///         CreationInput::path("a.mkv", "/data/a.mkv"),
///         CreationInput::positioned("b.bin", bytes),
///     ],
///     CreationOptions::default(),
/// )?;
/// plan.execute_to("set", &LocalFiles::new("/out"), CreationScratch::Memory)?;
/// # Ok(())
/// # }
/// ```
pub struct CreationInput {
    name: String,
    tier: Tier,
}

/// Where an input's bytes are.
enum Tier {
    Path(PathBuf),
    Positioned {
        /// The bytes to protect, when the caller named them; otherwise the
        /// reader's size.
        declared: Option<u64>,
        reader: Arc<dyn ReadAt>,
    },
    Forward {
        declared: u64,
        reader: Box<dyn Read + Send>,
    },
}

impl CreationInput {
    /// The file at `path`, opened under the plan's handle budget as it is
    /// read, and checked by its identity and change time.
    pub fn path(name: impl Into<String>, path: impl Into<PathBuf>) -> Self {
        Self {
            name: name.into(),
            tier: Tier::Path(path.into()),
        }
    }

    /// Everything `reader` holds: its [`ReadAt::size`] when the plan is made.
    /// Read as a file is, at several offsets at once.
    pub fn positioned(name: impl Into<String>, reader: impl ReadAt + 'static) -> Self {
        Self {
            name: name.into(),
            tier: Tier::Positioned {
                declared: None,
                reader: Arc::new(reader),
            },
        }
    }

    /// The first `len` bytes of `reader`, which may hold more. A reader
    /// holding fewer is refused when the plan is made, as
    /// [`EngineError::Unavailable`].
    pub fn positioned_with_len(
        name: impl Into<String>,
        len: u64,
        reader: impl ReadAt + 'static,
    ) -> Self {
        Self {
            name: name.into(),
            tier: Tier::Positioned {
                declared: Some(len),
                reader: Arc::new(reader),
            },
        }
    }

    /// `len` bytes that can be read once, front to back, such as a socket or
    /// a pipe.
    ///
    /// The readers are read to their end, and dropped, by
    /// [`CreationPlan::from_inputs`](crate::creation::CreationPlan::from_inputs),
    /// which encodes the recovery data in the same pass; the plan it returns
    /// holds the recovery data and reads none of them again. A set with one
    /// forward input is built that way whatever the others are. The bytes of
    /// the set are those the same files make by path.
    ///
    /// Everything the plan needs is settled from the lengths first: options,
    /// names or a memory budget that cannot make the set are refused with no
    /// reader touched. Deduplication and stored data need the bytes twice and
    /// are refused as [`EngineError::ForwardSourceUnsupported`].
    ///
    /// `len` must be exact. A reader that ends early is
    /// [`EngineError::ForwardSourceEnded`]. After the last byte one more is
    /// asked for, and a reader that has it is
    /// [`EngineError::ForwardSourceRanLong`]; a stream that stays open after
    /// its last byte must therefore be cut to length, with [`Read::take`] for
    /// one, or that read waits for it. A read that reports
    /// [`Interrupted`](io::ErrorKind::Interrupted) is made again.
    ///
    /// The files are read one after another in the order the set stores them,
    /// not the order given: the longest tail (the length modulo the block
    /// size) first, then the longest file, then by name. All the forward
    /// readers of a set must therefore be live at once, such as separate
    /// connections or pipes; members read in turn from one archive stream
    /// work only if the set stores them in that turn.
    pub fn forward(name: impl Into<String>, len: u64, reader: impl Read + Send + 'static) -> Self {
        Self {
            name: name.into(),
            tier: Tier::Forward {
                declared: len,
                reader: Box::new(reader),
            },
        }
    }

    /// The name recorded in the set.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether the bytes can be read only once, front to back.
    #[must_use]
    pub fn is_forward(&self) -> bool {
        matches!(self.tier, Tier::Forward { .. })
    }
}

impl std::fmt::Debug for CreationInput {
    /// The name, the kind, and the length where the input states one; a
    /// path's is not looked up.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (tier, len) = match &self.tier {
            Tier::Path(_) => ("path", None),
            Tier::Positioned { declared, reader } => {
                ("positioned", declared.or_else(|| reader.size().ok()))
            }
            Tier::Forward { declared, .. } => ("forward", Some(*declared)),
        };
        formatter
            .debug_struct("CreationInput")
            .field("name", &self.name)
            .field("tier", &tier)
            .field("len", &len)
            .finish()
    }
}

/// Inputs as creation reads them.
pub(crate) struct Provided {
    pub(crate) access: Arc<dyn SourceAccess>,
    /// Each known by its index.
    pub(crate) sources: Vec<CreationSource>,
    /// The inputs that can be read once; `access` knows their lengths only.
    pub(crate) streams: BTreeMap<SourceId, ForwardReader>,
}

/// The provider creation reads `inputs` through, its sources and its streams.
/// No stream is read, and options no stream can serve are refused.
pub(crate) fn provide(
    inputs: Vec<CreationInput>,
    options: &CreationOptions,
) -> EngineResult<Provided> {
    if inputs.iter().any(CreationInput::is_forward) {
        if options.deduplication != Deduplication::None {
            return Err(EngineError::ForwardSourceUnsupported(
                ForwardUnsupported::Deduplication,
            ));
        }
        if options.store_data {
            return Err(EngineError::ForwardSourceUnsupported(
                ForwardUnsupported::StoredData,
            ));
        }
    }
    let mut access = InputAccess {
        disk: DiskSourceAccess::with_options(options.execution.clone()),
        positioned: BTreeMap::new(),
        forward: BTreeMap::new(),
    };
    let mut streams = BTreeMap::new();
    let mut sources = Vec::with_capacity(inputs.len());
    for (index, input) in inputs.into_iter().enumerate() {
        let source = SourceId(index as u64);
        match input.tier {
            Tier::Path(path) => access.disk.insert(source, path),
            Tier::Positioned { declared, reader } => {
                if let Some(len) = declared {
                    let size = reader.size()?;
                    if size < len {
                        return Err(EngineError::Unavailable {
                            source_id: source,
                            offset: size,
                        });
                    }
                }
                access
                    .positioned
                    .insert(source, PositionedSource { declared, reader });
            }
            Tier::Forward { declared, reader } => {
                access.forward.insert(source, declared);
                streams.insert(source, ForwardReader::new(source, declared, reader));
            }
        }
        sources.push(CreationSource {
            name: input.name,
            source,
        });
    }
    Ok(Provided {
        access: Arc::new(access),
        sources,
        streams,
    })
}

/// Files by path beside positioned readers and the lengths of streams, under
/// one numbering.
struct InputAccess {
    disk: DiskSourceAccess,
    positioned: BTreeMap<SourceId, PositionedSource>,
    forward: BTreeMap<SourceId, u64>,
}

impl InputAccess {
    /// Whether `source` is a file on disk, rather than one of the readers.
    fn on_disk(&self, source: SourceId) -> bool {
        !self.positioned.contains_key(&source) && !self.forward.contains_key(&source)
    }
}

struct PositionedSource {
    declared: Option<u64>,
    reader: Arc<dyn ReadAt>,
}

impl PositionedSource {
    /// A declared length bounds what is protected; a reader that has shrunk
    /// below it reports its size, which no longer matches the plan.
    fn snapshot(&self) -> io::Result<SourceSnapshot> {
        let size = self.reader.size()?;
        Ok(SourceSnapshot {
            len: self.declared.map_or(size, |len| len.min(size)),
            generation: self.reader.version()?,
        })
    }
}

impl SourceAccess for InputAccess {
    fn pin(
        &self,
        source: SourceId,
        options: &ExecutionOptions,
    ) -> io::Result<Option<Arc<dyn SourceAccess>>> {
        if !self.on_disk(source) {
            return Ok(None);
        }
        self.disk.pin(source, options)
    }

    fn snapshot(&self, source: SourceId) -> io::Result<Option<SourceSnapshot>> {
        if let Some(&len) = self.forward.get(&source) {
            return Ok(Some(SourceSnapshot { len, generation: 0 }));
        }
        match self.positioned.get(&source) {
            Some(input) => input.snapshot().map(Some),
            None => self.disk.snapshot(source),
        }
    }

    fn read_at(&self, source: SourceId, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        if self.forward.contains_key(&source) {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let Some(input) = self.positioned.get(&source) else {
            return self.disk.read_at(source, offset, out);
        };
        loop {
            match input.reader.read_at(offset, out) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                read => return read,
            }
        }
    }

    fn next_available(&self, source: SourceId, offset: u64) -> io::Result<Option<Range<u64>>> {
        if self.forward.contains_key(&source) {
            return Ok(None);
        }
        match self.positioned.get(&source) {
            Some(input) => {
                let len = input.snapshot()?.len;
                Ok((offset < len).then_some(offset..len))
            }
            None => self.disk.next_available(source, offset),
        }
    }

    fn open_sequential(&self, source: SourceId) -> io::Result<Option<Box<dyn Read + Send>>> {
        if !self.on_disk(source) {
            return Ok(None);
        }
        self.disk.open_sequential(source)
    }

    fn positioned_reads(&self, source: SourceId) -> bool {
        self.positioned.contains_key(&source)
            || (self.on_disk(source) && self.disk.positioned_reads(source))
    }

    fn advise(&self, source: SourceId, offset: u64, len: u64) -> io::Result<bool> {
        if !self.on_disk(source) {
            return Ok(false);
        }
        self.disk.advise(source, offset, len)
    }

    fn open_file(&self, source: SourceId) -> io::Result<Option<SourceFile>> {
        if !self.on_disk(source) {
            return Ok(None);
        }
        self.disk.open_file(source)
    }

    fn mount_kind(&self, source: SourceId) -> MountKind {
        if !self.on_disk(source) {
            return MountKind::Unknown;
        }
        self.disk.mount_kind(source)
    }
}
