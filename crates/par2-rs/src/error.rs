use thiserror::Error;

/// Errors that can occur during PAR2 parsing, verification, and repair.
#[derive(Debug, Error)]
pub enum Par2Error {
    // --- Parsing errors ---
    #[error("invalid magic sequence at offset {offset}")]
    InvalidMagic { offset: u64 },

    #[error("packet too short: expected at least {expected} bytes, got {actual}")]
    PacketTooShort { expected: u64, actual: u64 },

    #[error("packet length {length} not a multiple of 4")]
    InvalidPacketLength { length: u64 },

    #[error("packet hash mismatch at offset {offset}")]
    PacketHashMismatch { offset: u64 },

    #[error("invalid main packet: {reason}")]
    InvalidMainPacket { reason: String },

    #[error("invalid file description packet: {reason}")]
    InvalidFileDescPacket { reason: String },

    #[error("invalid IFSC packet: {reason}")]
    InvalidIfscPacket { reason: String },

    #[error("invalid recovery slice packet: {reason}")]
    InvalidRecoveryPacket { reason: String },

    #[error("invalid creator packet: {reason}")]
    InvalidCreatorPacket { reason: String },

    #[error("duplicate main packet with different recovery set ID")]
    ConflictingRecoverySet,

    #[error("no main packet found in PAR2 file set")]
    NoMainPacket,

    #[error("insufficient critical PAR2 data: {reason}")]
    InsufficientCriticalData { reason: String },

    #[error("PAR2 resource limit exceeded: {reason}")]
    ResourceLimitExceeded { reason: String },

    // --- Verification errors ---
    #[error("file not found: {filename}")]
    FileNotFound { filename: String },

    #[error("file {filename}: {damaged_slices} of {total_slices} slices damaged")]
    FileDamaged {
        filename: String,
        damaged_slices: u32,
        total_slices: u32,
    },

    /// The embedded BLAKE3 index marked a slice damaged that the set's
    /// standard checksums (the IFSC MD5 and CRC32) accept, so the index does
    /// not describe these files. Verify the set without the index instead.
    #[error("BLAKE3 index disagrees with standard checksums: {filename} slice {slice}")]
    Blake3IndexDisagreement {
        /// The file whose slice the two checks disagree on.
        file_id: crate::FileId,
        /// The file's described name.
        filename: String,
        /// The slice's index within the file.
        slice: u32,
    },

    /// Full BLAKE3 verification ([`VerifyOptions::fast_verify`](crate::VerifyOptions::fast_verify)
    /// off) found a file's full-file or first-16-KiB digest in the embedded
    /// index at odds with the index's own slice digests: the full-file digest
    /// is not the one the slice digests determine, or the file's first 16 KiB
    /// match their slice digests but not the 16 KiB digest. The index does not
    /// describe the file consistently. Verify the set without the index
    /// instead.
    #[error("BLAKE3 index is inconsistent: the {digest} digest of {filename}")]
    Blake3IndexInconsistent {
        /// The file whose digests disagree.
        file_id: crate::FileId,
        /// The file's described name.
        filename: String,
        /// Which digest disagrees: `"full-file"` or `"first-16-KiB"`.
        digest: &'static str,
    },

    // --- Repair errors ---
    #[error(
        "insufficient recovery data: need {needed} blocks, have {available} (deficit: {deficit})"
    )]
    InsufficientRecoveryData {
        needed: u32,
        available: u32,
        deficit: u32,
    },

    #[error("reed-solomon decode failed: {reason}")]
    ReedSolomonError { reason: String },

    /// A slice the repair rebuilt failed the in-memory check made as it was
    /// written. The repair stopped; the slices already written were all
    /// missing or damaged before it began.
    #[error("rebuilt slice {slice} of {filename} failed its {check} check")]
    RebuiltSliceCheckFailed {
        /// The file the slice belongs to.
        filename: String,
        /// The slice's index within its file.
        slice: u32,
        /// The check that failed.
        check: RebuiltSliceCheck,
    },

    #[error("repair target write failed for {filename} at offset {offset}: {source}")]
    RepairWriteFailed {
        filename: String,
        offset: u64,
        source: std::io::Error,
    },

    /// A column repair's rebuilt slices failed the set's MD5 or CRC32, or a
    /// source ended early outside the reported damage: the damage ranges did
    /// not cover all of the damage. Nothing was written.
    #[error(
        "damage ranges did not cover the damage: {} slice(s) failed after rebuilding; nothing was written",
        slices.len()
    )]
    DamageNotCovered {
        /// The slices that failed, as (file, slice index within the file).
        slices: Vec<(crate::types::FileId, u32)>,
    },

    // --- Cancellation ---
    #[error("operation cancelled")]
    Cancelled,

    // --- I/O ---
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    // --- Creation errors ---
    #[error("invalid PAR2 creation options: {reason}")]
    InvalidCreationOptions { reason: String },

    #[error("unsafe PAR2 source path {path}: {reason}")]
    UnsafeCreationSource { path: String, reason: String },

    #[error("source file changed while creating PAR2 data: {path}")]
    CreationSourceChanged { path: String },

    #[error("PAR2 output already exists: {path}")]
    CreationOutputExists { path: String },

    #[error("unsafe PAR2 output path {path}: {reason}")]
    UnsafeCreationOutput { path: String, reason: String },

    #[error("staged PAR2 output validation failed for {path}: {reason}")]
    CreationValidation { path: String, reason: String },

    #[error("Metal creation backend is unavailable: {reason}")]
    MetalUnavailable { reason: String },

    #[error("Metal creation failed after staging began: {reason}")]
    MetalExecutionFailed { reason: String },
}

impl Par2Error {
    /// What was wrong with a source read once from front to back
    /// ([`CreationInput::forward`](crate::CreationInput::forward)), when that
    /// is what failed the creation. It arrives inside [`Par2Error::Io`]; an
    /// error the reader itself returned is that variant too and gives `None`
    /// here.
    pub fn forward_source(&self) -> Option<&ForwardSourceError> {
        match self {
            Self::Io(error) => error.get_ref()?.downcast_ref(),
            _ => None,
        }
    }
}

/// How a source read once from front to back
/// ([`CreationInput::forward`](crate::CreationInput::forward)) broke its
/// declaration. See [`Par2Error::forward_source`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ForwardSourceError {
    /// The reader ended before its declared length.
    #[error("forward source {name} ended after {read} of the {declared} bytes declared")]
    EndedEarly {
        /// The source's name.
        name: String,
        /// The length it was declared with.
        declared: u64,
        /// The bytes it delivered.
        read: u64,
    },
    /// The reader holds more than its declared length.
    #[error("forward source {name} holds more than the {declared} bytes declared")]
    RanLong {
        /// The source's name.
        name: String,
        /// The length it was declared with.
        declared: u64,
    },
    /// The reader's bytes were already used by a creation, or an earlier read
    /// of it failed.
    #[error("forward source {name} was already read")]
    Spent {
        /// The source's name.
        name: String,
    },
}

impl From<ForwardSourceError> for std::io::Error {
    fn from(error: ForwardSourceError) -> Self {
        Self::new(std::io::ErrorKind::InvalidData, error)
    }
}

/// The check a rebuilt slice failed, in
/// [`Par2Error::RebuiltSliceCheckFailed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RebuiltSliceCheck {
    /// The slice's CRC32 from the set's IFSC packet.
    Crc32,
    /// The slice's MD5 from the set's IFSC packet.
    Md5,
    /// The slice's digest from the BLAKE3 index named by
    /// [`RebuiltCheckMode::Blake3`](crate::RebuiltCheckMode::Blake3).
    /// The standard checksums were not computed, so the index may be what is
    /// wrong: the same plan can run again with [`RebuiltCheckMode::Standard`](crate::RebuiltCheckMode::Standard).
    Blake3,
    /// The slice's bytes were not written in order.
    WriteOrder,
    /// The repair finished without writing all of the slice.
    CompleteWrite,
}

impl std::fmt::Display for RebuiltSliceCheck {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Crc32 => "CRC32",
            Self::Md5 => "MD5",
            Self::Blake3 => "BLAKE3",
            Self::WriteOrder => "in-order write",
            Self::CompleteWrite => "complete-write",
        })
    }
}

pub type Result<T> = std::result::Result<T, Par2Error>;
