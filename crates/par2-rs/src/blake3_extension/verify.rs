use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use crate::repairer::read_exact_file_at;
use crate::types::{ProgressPhase, ProgressStage, ProgressUpdate};
use crate::{
    FileAccess, FileDescription, FileStatFingerprint, FileStatus, FileVerification, Par2Error,
    Par2FileSet, Repairability, Result, SliceChecksum, SliceChecksumState, VerificationResult,
    VerifyOptions,
};

use super::hashing::{self, Source};
use super::{Blake3Verifier, Digest, flat_name, unavailable};

pub(super) const MAX_SOURCE_FILES: usize = 1024;
const LEGACY_BUFFER_BYTES: usize = 64 * 1024;

struct OpenedSource {
    path: PathBuf,
    file: File,
    before: FileStatFingerprint,
}

pub(super) fn validate_sources(set: &Par2FileSet, mut digest_count: usize) -> Result<()> {
    if !set.non_recovery_file_ids.is_empty() {
        return Err(unavailable("non-recovery members are unsupported"));
    }
    if set.recovery_file_ids.len() > MAX_SOURCE_FILES {
        return Err(unavailable("at most 1024 source files are supported"));
    }
    let mut names = std::collections::BTreeSet::new();
    for id in &set.recovery_file_ids {
        let desc = set
            .file_description(id)
            .ok_or_else(|| unavailable("missing File Description"))?;
        flat_name(&desc.filename)?;
        if !names.insert(desc.filename.as_str()) {
            return Err(unavailable("duplicate source filename"));
        }
        let count = usize::try_from(desc.length.div_ceil(set.slice_size))
            .map_err(|_| unavailable("too many source slices"))?;
        digest_count = digest_count
            .checked_sub(count)
            .ok_or_else(|| unavailable("too few source digests"))?;
        if count != 0
            && set
                .file_checksums(id)
                .is_none_or(|checksums| checksums.len() != count)
        {
            return Err(unavailable("missing or incomplete IFSC checksums"));
        }
    }
    if digest_count != 0 {
        return Err(unavailable("too many source digests"));
    }
    Ok(())
}

impl Blake3Verifier {
    /// Verify canonical sources directly beneath the selected directory.
    /// Files must be regular and match their recorded size when present.
    /// Experimental reads refuse source symlinks. Parallel reads and hashing use
    /// the current Rayon pool and occupy its workers during blocking file I/O.
    pub fn verify_directory(
        &self,
        set: &Par2FileSet,
        directory: &Path,
        options: &VerifyOptions,
    ) -> Result<VerificationResult> {
        self.check_verification_options(set, options)?;
        let opened = set
            .recovery_file_ids
            .iter()
            .map(|id| {
                check_cancel(options)?;
                let desc = &set.files[id];
                let path = directory.join(&desc.filename);
                let file = match open_regular(&path) {
                    Ok(file) => file,
                    Err(error) if error.kind() == io::ErrorKind::NotFound && !self.pinned => {
                        return Err(unavailable("source file is missing"));
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        return Ok(None);
                    }
                    Err(error) => return Err(error.into()),
                };
                let before = FileStatFingerprint::from_metadata(&file.metadata()?);
                if before.length() != desc.length {
                    return Err(unavailable(
                        "source length changed or differs from its description",
                    ));
                }
                Ok(Some(OpenedSource { path, file, before }))
            })
            .collect::<Result<Vec<_>>>()?;
        let inputs: Vec<_> = opened
            .iter()
            .flatten()
            .map(|source| Source {
                file: &source.file,
                len: source.before.length(),
            })
            .collect();
        let computed =
            hashing::hash_files(&inputs, set.slice_size as usize, options.cancel.as_ref())?;
        let mut actuals = computed.iter();
        let mut files = opened.iter();
        let mut legacy_buffer = Vec::new();
        let verdict = self.verify_sources(set, options, |desc, digests, checksums| {
            let Some(opened) = files.next().expect("sources opened in PAR2 order") else {
                return Ok(file_verification(desc, vec![false; digests.len()], true));
            };
            let mut valid_slices = Vec::with_capacity(digests.len());
            for (index, expected) in digests.iter().enumerate() {
                let actual = actuals
                    .next()
                    .ok_or_else(|| unavailable("incomplete source digest sequence"))?;
                if actual == expected {
                    valid_slices.push(true);
                    continue;
                }
                if !self.pinned {
                    return Err(unavailable("source slice differs from its embedded digest"));
                }
                check_cancel(options)?;
                let mut offset = index as u64 * set.slice_size;
                let mut remaining = (desc.length - offset).min(set.slice_size);
                let mut legacy = SliceChecksumState::new();
                legacy_buffer.resize(LEGACY_BUFFER_BYTES, 0);
                while remaining > 0 {
                    let len = remaining.min(LEGACY_BUFFER_BYTES as u64) as usize;
                    let bytes = &mut legacy_buffer[..len];
                    read_exact_file_at(&opened.file, bytes, offset)?;
                    legacy.update(bytes);
                    offset += len as u64;
                    remaining -= len as u64;
                }
                check_legacy_mismatch(legacy, &checksums[index], set.slice_size)?;
                valid_slices.push(false);
            }
            if FileStatFingerprint::from_metadata(&opened.file.metadata()?) != opened.before
                || FileStatFingerprint::capture_path(&opened.path).as_ref() != Some(&opened.before)
            {
                return Err(unavailable("source changed while being verified"));
            }
            Ok(file_verification(desc, valid_slices, false))
        })?;
        if actuals.next().is_some() {
            return Err(unavailable("excess source digests after verification"));
        }
        Ok(verdict)
    }

    /// Verify sources through a caller-supplied accessor. The accessor controls
    /// how logical file names resolve, so it must enforce its own path policy.
    pub fn verify(
        &self,
        set: &Par2FileSet,
        access: &dyn FileAccess,
        options: &VerifyOptions,
    ) -> Result<VerificationResult> {
        self.check_verification_options(set, options)?;
        let mut buffer = vec![0; self.metadata.slice_size as usize];
        self.verify_sources(set, options, |desc, digests, checksums| {
            if !access.file_exists(&desc.file_id) {
                if !self.pinned {
                    return Err(unavailable("source file is missing"));
                }
                return Ok(file_verification(desc, vec![false; digests.len()], true));
            }
            if access.file_length(&desc.file_id) != Some(desc.length) {
                return Err(unavailable("source length differs from its description"));
            }
            let mut valid_slices = Vec::with_capacity(digests.len());
            for (index, expected) in digests.iter().enumerate() {
                check_cancel(options)?;
                let offset = index as u64 * set.slice_size;
                let actual = &mut buffer[..(desc.length - offset).min(set.slice_size) as usize];
                let mut consumed = 0;
                while consumed < actual.len() {
                    let read = access.read_file_range_into(
                        &desc.file_id,
                        offset + consumed as u64,
                        &mut actual[consumed..],
                    )?;
                    if read == 0 || read > actual.len() - consumed {
                        return Err(unavailable("incomplete source read"));
                    }
                    consumed += read;
                }
                let valid = blake3::hash(actual).as_bytes() == expected;
                if !valid {
                    if !self.pinned {
                        return Err(unavailable("source slice differs from its embedded digest"));
                    }
                    let mut legacy = SliceChecksumState::new();
                    legacy.update(actual);
                    check_legacy_mismatch(legacy, &checksums[index], set.slice_size)?;
                }
                valid_slices.push(valid);
            }
            Ok(file_verification(desc, valid_slices, false))
        })
    }

    fn check_verification_options(&self, set: &Par2FileSet, options: &VerifyOptions) -> Result<()> {
        check_cancel(options)?;
        if !options.fast_verify {
            return Err(unavailable("strict mode requires legacy MD5"));
        }
        self.verify_metadata(set)
    }

    fn verify_sources(
        &self,
        set: &Par2FileSet,
        options: &VerifyOptions,
        mut verify_file: impl FnMut(
            &FileDescription,
            &[Digest],
            &[SliceChecksum],
        ) -> Result<FileVerification>,
    ) -> Result<VerificationResult> {
        let mut start = 0;
        let mut files = Vec::with_capacity(set.recovery_file_ids.len());
        let mut bytes_processed = 0;
        for (index, id) in set.recovery_file_ids.iter().enumerate() {
            check_cancel(options)?;
            let desc = &set.files[id];
            let checksums = set.file_checksums(id).unwrap_or_default();
            let end = start + desc.length.div_ceil(set.slice_size) as usize;
            files.push(verify_file(
                desc,
                &self.manifest.slices[start..end],
                checksums,
            )?);
            start = end;
            bytes_processed += desc.length;
            if let Some(progress) = &options.progress {
                progress(ProgressUpdate {
                    stage: ProgressStage::Verifying,
                    current: index as u32 + 1,
                    total: set.recovery_file_ids.len() as u32,
                    bytes_processed,
                    total_bytes: None,
                    phase: ProgressPhase::Whole,
                });
            }
        }
        let mut result = VerificationResult {
            total_missing_blocks: files.iter().map(|file| file.missing_slice_count).sum(),
            files,
            recovery_blocks_available: self.rows.len() as u32,
            repairable: Repairability::NotNeeded,
        };
        result.refresh_repairability();
        Ok(result)
    }
}

fn check_cancel(options: &VerifyOptions) -> Result<()> {
    if options
        .cancel
        .as_ref()
        .is_some_and(|cancel| cancel.is_cancelled())
    {
        return Err(Par2Error::Cancelled);
    }
    Ok(())
}

pub(super) fn open_regular(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let before = std::fs::symlink_metadata(path)?;
    if !before.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "BLAKE3 source must be a regular file",
        ));
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "BLAKE3 source is a reparse point",
            ));
        }
    }
    if !metadata.is_file()
        || FileStatFingerprint::from_metadata(&before)
            != FileStatFingerprint::from_metadata(&metadata)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "BLAKE3 source changed while opening",
        ));
    }
    Ok(file)
}

fn check_legacy_mismatch(
    state: SliceChecksumState,
    legacy: &SliceChecksum,
    slice_size: u64,
) -> Result<()> {
    let (crc32, md5) = state.finalize(Some(slice_size));
    if legacy.crc32 == crc32 && legacy.md5 == md5 {
        return Err(unavailable(
            "source slice matched legacy checksums but disagreed with the pinned digest",
        ));
    }
    Ok(())
}

fn file_verification(
    desc: &FileDescription,
    valid_slices: Vec<bool>,
    missing: bool,
) -> FileVerification {
    let missing_slice_count = valid_slices.iter().filter(|&&valid| !valid).count() as u32;
    let status = if missing {
        FileStatus::Missing
    } else if missing_slice_count == 0 {
        FileStatus::Complete
    } else {
        FileStatus::Damaged(missing_slice_count)
    };
    FileVerification {
        file_id: desc.file_id,
        filename: desc.filename.clone(),
        status,
        valid_slices,
        missing_slice_count,
    }
}
