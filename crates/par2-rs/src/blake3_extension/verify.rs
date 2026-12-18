use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use crate::types::{ProgressPhase, ProgressStage, ProgressUpdate};
use crate::{
    FileAccess, FileDescription, FileId, FileStatFingerprint, FileStatus, FileVerification,
    Par2Error, Par2FileSet, PlacementPlan, Repairability, Result, VerificationResult,
    VerifyOptions,
};

use super::hashing::{self, Source};
use super::{Blake3Verifier, Digest, unavailable};

/// Bytes covered by each file's first-16-KiB digest.
const PREFIX_BYTES: u64 = 16 * 1024;

fn inconsistent(desc: &FileDescription, digest: &'static str) -> Par2Error {
    Par2Error::Blake3IndexInconsistent {
        file_id: desc.file_id,
        filename: desc.filename.clone(),
        digest,
    }
}

struct OpenedSource {
    path: PathBuf,
    file: File,
    before: FileStatFingerprint,
    /// Bytes hashed: the on-disk length, at most the described length.
    len: u64,
    described: u64,
}

/// Where file name `name` of a set lies under `directory`: the name
/// translated as standard verification and repair translate it, so a name
/// with subfolders stays inside `directory`.
pub(super) fn source_path(directory: &Path, name: &str) -> Result<PathBuf> {
    crate::path::translate_par2_name_to_local_path(name, directory)
}

/// Fill `buffer` from byte `offset` of file `id` through `access`. `false`
/// when the file ends first.
fn fill(access: &dyn FileAccess, id: &FileId, offset: u64, buffer: &mut [u8]) -> Result<bool> {
    let mut consumed = 0;
    while consumed < buffer.len() {
        let read =
            access.read_file_range_into(id, offset + consumed as u64, &mut buffer[consumed..])?;
        if read > buffer.len() - consumed {
            return Err(unavailable("source read exceeded its buffer"));
        }
        if read == 0 {
            break;
        }
        consumed += read;
    }
    Ok(consumed == buffer.len())
}

/// Feed bytes `offset..offset + len` of file `id` to `sink` through
/// `access`, in pieces of at most `buffer.len()` bytes. `false` when the
/// file ends first; the bytes before that were fed.
fn read_pieces(
    access: &dyn FileAccess,
    id: &FileId,
    offset: u64,
    len: u64,
    buffer: &mut [u8],
    mut sink: impl FnMut(&[u8]),
) -> Result<bool> {
    let mut at = 0;
    while at < len {
        let take = (len - at).min(buffer.len() as u64) as usize;
        let bytes = &mut buffer[..take];
        if !fill(access, id, offset + at, bytes)? {
            return Ok(false);
        }
        sink(bytes);
        at += take as u64;
    }
    Ok(true)
}

/// Feed bytes `offset..offset + len` of `file` to `sink` in pieces of at
/// most `buffer.len()` bytes.
fn read_in_pieces(
    file: &File,
    offset: u64,
    len: u64,
    buffer: &mut [u8],
    mut sink: impl FnMut(&[u8]),
) -> io::Result<()> {
    let mut at = 0;
    while at < len {
        let take = (len - at).min(buffer.len() as u64) as usize;
        let bytes = &mut buffer[..take];
        crate::repairer::read_exact_file_at(file, bytes, offset + at)?;
        sink(bytes);
        at += take as u64;
    }
    Ok(())
}

pub(super) fn validate_sources(set: &Par2FileSet, mut digest_count: usize) -> Result<()> {
    if !set.non_recovery_file_ids.is_empty() {
        return Err(unavailable("non-recovery members are unsupported"));
    }
    let mut names = std::collections::BTreeSet::new();
    for id in &set.recovery_file_ids {
        let desc = set
            .file_description(id)
            .ok_or_else(|| unavailable("missing File Description"))?;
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

/// Slices that failed their BLAKE3 digest and are confirmed damaged by the
/// standard checksums before a verification stops cross-checking. An index
/// written wrong by its creator disagrees with the standard checksums on
/// every slice it got wrong, so the first failed slices already show it; a
/// heavily damaged set does not pay a standard hash for every damaged slice.
pub(super) const CROSS_CHECK_CONFIRMATIONS: usize = 4;

/// Checks slices that failed their BLAKE3 digest against the set's IFSC
/// entries, until [`CROSS_CHECK_CONFIRMATIONS`] of them fail both.
struct CrossCheck<'a> {
    set: &'a Par2FileSet,
    confirmed: usize,
}

impl<'a> CrossCheck<'a> {
    fn new(set: &'a Par2FileSet) -> Self {
        Self { set, confirmed: 0 }
    }

    fn active(&self) -> bool {
        self.confirmed < CROSS_CHECK_CONFIRMATIONS
    }

    /// `bytes` are the whole of slice `slice` of `desc`, which failed its
    /// BLAKE3 digest. An error when its IFSC checksums accept it.
    fn check(&mut self, desc: &FileDescription, slice: usize, bytes: &[u8]) -> Result<()> {
        let mut state = crate::SliceChecksumState::new();
        state.update(bytes);
        self.check_state(desc, slice, state)
    }

    /// [`Self::check`] for a slice whose bytes were fed to `state`.
    fn check_state(
        &mut self,
        desc: &FileDescription,
        slice: usize,
        state: crate::SliceChecksumState,
    ) -> Result<()> {
        let Some(expected) = self
            .set
            .file_checksums(&desc.file_id)
            .and_then(|checksums| checksums.get(slice))
        else {
            return Ok(());
        };
        let (crc32, md5) = state.finalize(Some(self.set.slice_size));
        if crc32 == expected.crc32 && md5 == expected.md5 {
            return Err(Par2Error::Blake3IndexDisagreement {
                file_id: desc.file_id,
                filename: desc.filename.clone(),
                slice: slice as u32,
            });
        }
        self.confirmed += 1;
        Ok(())
    }
}

/// Outcome of [`Blake3Verifier::verify_repaired_file`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepairedFileCheck {
    /// The file has its described length, every rewritten slice matches its
    /// index digest, and the file did not change while it was checked.
    pub matches: bool,
    /// Source bytes read: the rewritten slices, or the whole file when every
    /// slice was rewritten.
    pub bytes_read: u64,
}

impl Blake3Verifier {
    /// Check a file after a repair by reading only the slices the repair
    /// rewrote.
    ///
    /// `verified` is the file's entry from the verification that planned the
    /// repair, which must have read the same file now named in `directory`
    /// (after any placement plan moved it there): its invalid slices are the
    /// ones the repair rewrote, and its valid slices already matched their
    /// index digests then and are not read again. The file must have its
    /// described length, each rewritten slice must match its index digest,
    /// and the index's full-file digest must equal the digest its slice
    /// digests determine. A file that was missing, or whose every slice was
    /// invalid, is read in full; a file that was only longer than described
    /// has no rewritten slices and is checked by its length alone. The file
    /// is opened once and not synced. It counts as changed, and fails, when
    /// its path no longer names the opened file or its size or modification
    /// time moved while the rewritten slices were read.
    ///
    /// This detects wrong bytes written into a rewritten slice, a wrong
    /// length, and a change during the check. It does not detect a change to
    /// a valid slice made between that verification and this check, since
    /// those bytes are not read; use [`Self::verify_file`] to read the whole
    /// file.
    pub fn verify_repaired_file(
        &self,
        verified: &FileVerification,
        directory: &Path,
        options: &VerifyOptions,
    ) -> Result<RepairedFileCheck> {
        check_cancel(options)?;
        let id = &verified.file_id;
        let desc = self
            .core
            .metadata
            .files
            .get(id)
            .ok_or_else(|| unavailable("unknown repaired file"))?;
        let digests = self
            .file_digests(id)
            .ok_or_else(|| unavailable("missing file digest"))?;
        if verified.valid_slices.len() != digests.len() {
            return Err(unavailable("verification does not match the repaired file"));
        }
        let full = self
            .file_hashes(id)
            .ok_or_else(|| unavailable("missing file digest"))?
            .0;
        let slice_size = self.core.metadata.slice_size;
        let mut check = RepairedFileCheck {
            matches: false,
            bytes_read: 0,
        };
        if super::full_digest(desc.length, slice_size, digests) != full {
            return Ok(check);
        }
        let path = source_path(directory, &desc.filename)?;
        let mut file = open_regular(&path)?;
        let before = FileStatFingerprint::from_metadata(&file.metadata()?);
        if before.length() != desc.length {
            return Ok(check);
        }
        if verified.valid_slices.iter().all(|&valid| !valid) {
            // Everything was written: hash the whole file in parallel.
            check.bytes_read = desc.length;
            if file_digest(&mut file, desc.length, slice_size, options)? != full {
                return Ok(check);
            }
        } else {
            let rewritten: Vec<usize> = verified
                .valid_slices
                .iter()
                .enumerate()
                .filter_map(|(index, &valid)| (!valid).then_some(index))
                .collect();
            let source = Source {
                file: &file,
                len: desc.length,
                tree_root: super::tree_layout(slice_size).then_some(desc.length <= slice_size),
            };
            // Adjacent rewritten slices share reads, and reads and hashing
            // run on the current worker pool.
            let limit = hashing::selected_slice_limit(slice_size as usize).max(1);
            for batch in rewritten.chunks(limit) {
                check_cancel(options)?;
                let actual = hashing::hash_selected_slices(
                    &source,
                    slice_size as usize,
                    batch,
                    options.cancel.as_ref(),
                    crate::verify::Reads::of(options),
                )?;
                for (&index, actual) in batch.iter().zip(&actual) {
                    let start = index as u64 * slice_size;
                    check.bytes_read += (desc.length - start).min(slice_size);
                    if actual != &digests[index] {
                        return Ok(check);
                    }
                }
            }
        }
        check.matches = FileStatFingerprint::capture_path(&path).as_ref() == Some(&before)
            && FileStatFingerprint::from_metadata(&file.metadata()?) == before;
        Ok(check)
    }

    /// Check a file whose rewritten slices were all checked in memory against
    /// their index digests as the repair wrote them, through
    /// [`execute_repair_with_options`](crate::execute_repair_with_options)
    /// with [`RepairOptions::blake3_index`](crate::RepairOptions::blake3_index)
    /// set.
    ///
    /// Nothing is read: the file must be a regular file of its described
    /// length, and the index's full-file digest must equal the digest its
    /// slice digests determine. The in-memory check saw the bytes the repair
    /// handed to its writer, not the bytes on disk, so a write the storage
    /// stack lost or changed is not detected; use
    /// [`Self::verify_repaired_file`] or [`Self::verify_file`] to read back.
    pub fn verify_rebuilt_file(
        &self,
        verified: &FileVerification,
        directory: &Path,
    ) -> Result<RepairedFileCheck> {
        let id = &verified.file_id;
        let desc = self
            .core
            .metadata
            .files
            .get(id)
            .ok_or_else(|| unavailable("unknown repaired file"))?;
        let digests = self
            .file_digests(id)
            .ok_or_else(|| unavailable("missing file digest"))?;
        if verified.valid_slices.len() != digests.len() {
            return Err(unavailable("verification does not match the repaired file"));
        }
        let full = self
            .file_hashes(id)
            .ok_or_else(|| unavailable("missing file digest"))?
            .0;
        let consistent =
            super::full_digest(desc.length, self.core.metadata.slice_size, digests) == full;
        let metadata = std::fs::symlink_metadata(source_path(directory, &desc.filename)?)?;
        Ok(RepairedFileCheck {
            matches: consistent && metadata.is_file() && metadata.len() == desc.length,
            bytes_read: 0,
        })
    }

    /// Check a whole file against its index full-file digest, reading every
    /// byte. The file must have its described length and must not change
    /// while it is read.
    pub fn verify_file(
        &self,
        id: &crate::FileId,
        directory: &Path,
        options: &VerifyOptions,
    ) -> Result<bool> {
        check_cancel(options)?;
        let desc = self
            .core
            .metadata
            .files
            .get(id)
            .ok_or_else(|| unavailable("unknown repaired file"))?;
        let expected = self
            .file_hashes(id)
            .ok_or_else(|| unavailable("missing file digest"))?
            .0;
        let path = source_path(directory, &desc.filename)?;
        let mut file = open_regular(&path)?;
        let before = FileStatFingerprint::from_metadata(&file.metadata()?);
        if before.length() != desc.length {
            return Ok(false);
        }
        let actual = file_digest(
            &mut file,
            before.length(),
            self.core.metadata.slice_size,
            options,
        )?;
        Ok(actual == expected
            && FileStatFingerprint::capture_path(&path).as_ref() == Some(&before)
            && FileStatFingerprint::from_metadata(&file.metadata()?) == before)
    }

    /// Verify canonical sources directly beneath the selected directory.
    ///
    /// Experimental reads refuse source symlinks: a source that is a symlink
    /// or not a regular file is not read and is reported missing, so a repair
    /// writes a regular file in its place. A source longer than its
    /// description is verified over the described length and reported
    /// damaged even when every slice matches, as standard verification does.
    /// A source that changes while it is read is reported with every slice
    /// damaged. Read failures other than an absent file are errors.
    ///
    /// A whole slice that fails its BLAKE3 digest is read again and checked
    /// against the set's IFSC MD5 and CRC32. When those accept it, the index
    /// does not describe these files and a [`Par2Error::Blake3IndexDisagreement`] is
    /// returned instead of a verdict. Cross-checking stops once four failed
    /// slices fail the standard checksums too; slices that match their
    /// digest are never read again.
    ///
    /// With [`VerifyOptions::fast_verify`] off (full verification), the
    /// index's full-file digests are checked against its slice digests
    /// before any source is read, and each file whose first 16 KiB match
    /// their slice digests has those bytes read again and checked against
    /// the index's 16 KiB digest. A mismatch returns
    /// [`Par2Error::Blake3IndexInconsistent`] instead of a verdict. Parallel
    /// reads and hashing use the current Rayon pool and occupy its workers
    /// during blocking file I/O.
    pub fn verify_directory(
        &self,
        set: &Par2FileSet,
        directory: &Path,
        options: &VerifyOptions,
    ) -> Result<VerificationResult> {
        self.verify_located(set, directory, &HashMap::new(), options)
    }

    /// [`Self::verify_directory`] with each source read from where `plan`,
    /// from [`Self::scan_placement`], found it under `directory`. Files the
    /// plan renames or swaps are read at their current names; every other
    /// file is read at its described name.
    pub fn verify_placement(
        &self,
        set: &Par2FileSet,
        directory: &Path,
        plan: &PlacementPlan,
        options: &VerifyOptions,
    ) -> Result<VerificationResult> {
        let mut names = HashMap::new();
        for entry in plan.renames.iter().chain(
            plan.swaps
                .iter()
                .flat_map(|(first, second)| [first, second]),
        ) {
            names.insert(entry.file_id, entry.current_name.as_str());
        }
        self.verify_located(set, directory, &names, options)
    }

    fn verify_located(
        &self,
        set: &Par2FileSet,
        directory: &Path,
        names: &HashMap<FileId, &str>,
        options: &VerifyOptions,
    ) -> Result<VerificationResult> {
        self.check_verification_options(set, options)?;
        let opened = set
            .recovery_file_ids
            .iter()
            .map(|id| {
                check_cancel(options)?;
                let desc = &set.files[id];
                // A file the placement plan found is read at the name it has
                // on disk, as standard placement reads it.
                let path = match names.get(id) {
                    Some(name) => directory.join(name),
                    None => source_path(directory, &desc.filename)?,
                };
                let Some(file) = open_source(&path)? else {
                    return Ok(None);
                };
                let before = FileStatFingerprint::from_metadata(&file.metadata()?);
                Ok(Some(OpenedSource {
                    // Bytes past the description belong to no slice.
                    len: before.length().min(desc.length),
                    described: desc.length,
                    path,
                    file,
                    before,
                }))
            })
            .collect::<Result<Vec<_>>>()?;
        let inputs: Vec<_> = opened
            .iter()
            .flatten()
            .map(|source| Source {
                file: &source.file,
                len: source.len,
                tree_root: super::tree_layout(set.slice_size)
                    .then_some(source.described <= set.slice_size),
            })
            .collect();
        let computed = hashing::hash_files(
            &inputs,
            set.slice_size as usize,
            options.cancel.as_ref(),
            crate::verify::Reads::of(options),
        )?;
        let mut actuals = computed.iter();
        let mut files = opened.iter();
        let mut cross_check = CrossCheck::new(set);
        let mut reread = Vec::new();
        let piece = crate::verify::worker_piece_bytes().min(set.slice_size as usize);

        let verdict = self.verify_sources(set, options, |desc, digests| {
            let Some(opened) = files.next().expect("sources opened in PAR2 order") else {
                return Ok(file_verification(desc, vec![false; digests.len()], true));
            };
            let mut valid_slices = Vec::with_capacity(digests.len());
            let present = opened.len.div_ceil(set.slice_size) as usize;
            for expected in &digests[..present] {
                let actual = actuals
                    .next()
                    .ok_or_else(|| unavailable("incomplete source digest sequence"))?;
                valid_slices.push(actual == expected);
            }
            valid_slices.resize(digests.len(), false);
            if FileStatFingerprint::from_metadata(&opened.file.metadata()?) != opened.before
                || FileStatFingerprint::capture_path(&opened.path).as_ref() != Some(&opened.before)
            {
                // The digests may mix two versions of the file.
                valid_slices.fill(false);
            } else if cross_check.active() && valid_slices[..present].contains(&false) {
                // The hashing reads kept no bytes: read each failed slice
                // again through the open handle. Only slices that failed
                // their digest are read, and only until the sample is done.
                for (slice, &valid) in valid_slices[..present].iter().enumerate() {
                    if valid || !cross_check.active() {
                        continue;
                    }
                    let offset = slice as u64 * set.slice_size;
                    let len = (desc.length - offset).min(set.slice_size);
                    if offset + len > opened.len {
                        // A short final slice has nothing to compare.
                        continue;
                    }
                    // Read in pieces: a slice is never held whole.
                    reread.resize(piece, 0);
                    let mut state = crate::SliceChecksumState::new();
                    read_in_pieces(&opened.file, offset, len, &mut reread, |bytes| {
                        state.update(bytes)
                    })?;
                    cross_check.check_state(desc, slice, state)?;
                }
            }
            self.check_prefix(desc, &valid_slices, options, |bytes| {
                if (bytes.len() as u64) > opened.len {
                    return Ok(false);
                }
                crate::repairer::read_exact_file_at(&opened.file, bytes, 0)?;
                Ok(true)
            })?;
            let oversized = opened.before.length() > desc.length;
            Ok(file_verification_with_length(desc, valid_slices, oversized))
        })?;
        if actuals.next().is_some() {
            return Err(unavailable("excess source digests after verification"));
        }
        Ok(verdict)
    }

    /// Verify sources through a caller-supplied accessor. The accessor controls
    /// how logical file names resolve, so it must enforce its own path policy.
    ///
    /// A source whose length the accessor cannot give is reported with every
    /// slice damaged. A source longer than its description is verified over
    /// the described length and reported damaged, and a slice whose read ends
    /// early is reported damaged, as in [`Self::verify_directory`]. Read
    /// errors are returned. A whole slice that fails its BLAKE3 digest is
    /// checked against the IFSC checksums from the bytes already read, with
    /// the same [`Par2Error::Blake3IndexDisagreement`] result as
    /// [`Self::verify_directory`]. Full verification adds the same checks of
    /// the full-file and 16 KiB digests, reading the first 16 KiB through
    /// the accessor.
    pub fn verify(
        &self,
        set: &Par2FileSet,
        access: &dyn FileAccess,
        options: &VerifyOptions,
    ) -> Result<VerificationResult> {
        self.check_verification_options(set, options)?;
        // A slice that fits one worker's share is read whole; a larger one
        // is hashed in pieces of that share and never held.
        let piece = crate::verify::worker_piece_bytes().min(set.slice_size as usize);
        let mut buffer = vec![0; piece];
        let mut cross_check = CrossCheck::new(set);
        self.verify_sources(set, options, |desc, digests| {
            if !access.file_exists(&desc.file_id) {
                return Ok(file_verification(desc, vec![false; digests.len()], true));
            }
            let Some(length) = access.file_length(&desc.file_id) else {
                let valid = vec![false; digests.len()];
                return Ok(file_verification_with_length(desc, valid, true));
            };
            let mut valid_slices = Vec::with_capacity(digests.len());
            for (index, expected) in digests.iter().enumerate() {
                check_cancel(options)?;
                let offset = index as u64 * set.slice_size;
                let slice_len = (desc.length - offset).min(set.slice_size);
                if offset + slice_len > length {
                    valid_slices.push(false);
                    continue;
                }
                if slice_len <= buffer.len() as u64 {
                    let actual = &mut buffer[..slice_len as usize];
                    let complete = fill(access, &desc.file_id, offset, actual)?;
                    let valid = complete
                        && &super::slice_value(desc.length, set.slice_size, offset, actual)
                            == expected;
                    if complete && !valid && cross_check.active() {
                        // The failed slice is still in the buffer.
                        cross_check.check(desc, index, actual)?;
                    }
                    valid_slices.push(valid);
                    continue;
                }
                let mut hasher = super::SliceHasher::new(desc.length, set.slice_size, offset);
                let complete = read_pieces(
                    access,
                    &desc.file_id,
                    offset,
                    slice_len,
                    &mut buffer,
                    |bytes| hasher.update(bytes),
                )?;
                let valid = complete && &hasher.finalize() == expected;
                if complete && !valid && cross_check.active() {
                    // The bytes were not kept: read the slice again in pieces.
                    let mut state = crate::SliceChecksumState::new();
                    if read_pieces(
                        access,
                        &desc.file_id,
                        offset,
                        slice_len,
                        &mut buffer,
                        |bytes| state.update(bytes),
                    )? {
                        cross_check.check_state(desc, index, state)?;
                    }
                }
                valid_slices.push(valid);
            }
            self.check_prefix(desc, &valid_slices, options, |bytes| {
                let mut consumed = 0;
                while consumed < bytes.len() {
                    let read = access.read_file_range_into(
                        &desc.file_id,
                        consumed as u64,
                        &mut bytes[consumed..],
                    )?;
                    if read == 0 || read > bytes.len() - consumed {
                        return Ok(false);
                    }
                    consumed += read;
                }
                Ok(true)
            })?;
            Ok(file_verification_with_length(
                desc,
                valid_slices,
                length > desc.length,
            ))
        })
    }

    /// Checks that run before any source is read. Under full verification
    /// ([`VerifyOptions::fast_verify`] off) every file's full-file digest
    /// must be the one its slice digests determine.
    pub(super) fn check_verification_options(
        &self,
        set: &Par2FileSet,
        options: &VerifyOptions,
    ) -> Result<()> {
        check_cancel(options)?;
        self.verify_metadata(set)?;
        if options.fast_verify {
            return Ok(());
        }
        for id in &set.recovery_file_ids {
            let desc = &set.files[id];
            let digests = self
                .file_digests(id)
                .ok_or_else(|| unavailable("missing file digest"))?;
            let (full, _) = self
                .file_hashes(id)
                .ok_or_else(|| unavailable("missing file digest"))?;
            if super::full_digest(desc.length, set.slice_size, digests) != full {
                return Err(inconsistent(desc, "full-file"));
            }
        }
        Ok(())
    }

    /// Under full verification, a file whose slices over its first 16 KiB
    /// all matched their digests must match the index's 16 KiB digest too.
    /// `read` fills a buffer with the file's first bytes and returns `false`
    /// when the file ends first, which leaves nothing to compare.
    fn check_prefix(
        &self,
        desc: &FileDescription,
        valid_slices: &[bool],
        options: &VerifyOptions,
        read: impl FnOnce(&mut [u8]) -> Result<bool>,
    ) -> Result<()> {
        if options.fast_verify {
            return Ok(());
        }
        let slice_size = self.core.metadata.slice_size;
        let len = desc.length.min(PREFIX_BYTES);
        if !valid_slices[..len.div_ceil(slice_size) as usize]
            .iter()
            .all(|&valid| valid)
        {
            // The damage is already on record; the 16 KiB digest adds nothing.
            return Ok(());
        }
        let (_, expected) = self
            .file_hashes(&desc.file_id)
            .ok_or_else(|| unavailable("missing file digest"))?;
        let mut bytes = vec![0; len as usize];
        if read(&mut bytes)? && blake3::hash(&bytes).as_bytes() != &expected {
            return Err(inconsistent(desc, "first-16-KiB"));
        }
        Ok(())
    }

    fn verify_sources(
        &self,
        set: &Par2FileSet,
        options: &VerifyOptions,
        mut verify_file: impl FnMut(&FileDescription, &[Digest]) -> Result<FileVerification>,
    ) -> Result<VerificationResult> {
        let mut start = 0;
        let mut files = Vec::with_capacity(set.recovery_file_ids.len());
        let mut bytes_processed = 0;
        for (index, id) in set.recovery_file_ids.iter().enumerate() {
            check_cancel(options)?;
            let desc = &set.files[id];
            let end = start + desc.length.div_ceil(set.slice_size) as usize;
            files.push(verify_file(desc, &self.core.index.slices[start..end])?);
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

pub(super) fn check_cancel(options: &VerifyOptions) -> Result<()> {
    if options
        .cancel
        .as_ref()
        .is_some_and(|cancel| cancel.is_cancelled())
    {
        return Err(Par2Error::Cancelled);
    }
    Ok(())
}

/// Open a regular file without following a final symlink. A path that is not
/// a regular file, or changes while it is opened, gives `InvalidInput`.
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

/// Open a source for reading. `None` for a source that is absent, is a
/// symlink or other non-regular file, or was replaced while it was opened:
/// none of those is read, and each is reported missing.
pub(super) fn open_source(path: &Path) -> io::Result<Option<File>> {
    match open_regular(path) {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) if error.kind() == io::ErrorKind::InvalidInput => Ok(None),
        // O_NOFOLLOW reports a symlink that replaced the file after the check.
        #[cfg(unix)]
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => Ok(None),
        Err(error) => Err(error),
    }
}

/// The extension's full-file digest of the first `len` bytes of `file` for
/// `slice_size`: the canonical BLAKE3 in the tree layout, otherwise the
/// keyed digest of its slice digests.
pub(super) fn file_digest(
    file: &mut File,
    len: u64,
    slice_size: u64,
    options: &VerifyOptions,
) -> Result<Digest> {
    if len == 0 || super::tree_layout(slice_size) {
        return whole_file_digest(file, len, options);
    }
    let slices = hashing::hash_files(
        &[Source {
            file: &*file,
            len,
            tree_root: None,
        }],
        slice_size as usize,
        options.cancel.as_ref(),
        crate::verify::Reads::of(options),
    )?;
    Ok(super::list_digest(&slices))
}

/// Canonical BLAKE3 of the first `len` bytes of `file`, as one message. The
/// bounded positioned reader hashes aligned subtrees on the current worker
/// pool; work past its limits is hashed as a stream.
pub(super) fn whole_file_digest(
    file: &mut File,
    len: u64,
    options: &VerifyOptions,
) -> Result<Digest> {
    if len == 0 {
        return Ok(*blake3::hash(&[]).as_bytes());
    }
    if let Ok(size) = usize::try_from(len)
        && hashing::validate_source_work(size, std::iter::once(len)).is_ok()
    {
        return Ok(hashing::hash_files(
            &[Source {
                file: &*file,
                len,
                tree_root: None,
            }],
            size,
            options.cancel.as_ref(),
            crate::verify::Reads::of(options),
        )?[0]);
    }
    use std::io::{Seek, SeekFrom};
    file.seek(SeekFrom::Start(0))?;
    Ok(stream_digest(file, len)?)
}

/// Canonical BLAKE3 of up to `len` bytes read from `reader`, hashed as a
/// stream on the calling thread with the crate's own kernels.
pub(super) fn stream_digest(reader: &mut impl std::io::Read, len: u64) -> std::io::Result<Digest> {
    let mut hash = blake3_scryer_media::Hasher::new();
    let mut buffer = vec![0u8; 1 << 20];
    let mut left = len;
    while left != 0 {
        let want = buffer
            .len()
            .min(usize::try_from(left).unwrap_or(usize::MAX));
        match reader.read(&mut buffer[..want]) {
            Ok(0) => break,
            Ok(got) => {
                hash.update(&buffer[..got]);
                left -= got as u64;
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(*hash.finalize().as_bytes())
}

/// A source whose on-disk length differs from its description is never
/// complete, even when every described slice matches.
fn file_verification_with_length(
    desc: &FileDescription,
    valid_slices: Vec<bool>,
    length_differs: bool,
) -> FileVerification {
    let mut file = file_verification(desc, valid_slices, false);
    if length_differs && matches!(file.status, FileStatus::Complete) {
        file.status = FileStatus::Damaged(0);
    }
    file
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
