//! Source slices that are present in a damaged file, but not where they
//! belong.
//!
//! Bytes inserted into or deleted from a source file shift every later slice
//! off its expected offset. A positional verification then reports all of
//! those slices as damaged although their bytes are intact. This module finds
//! them with the repairer's rolling scan and rebuilds the file with every
//! found slice at its own offset, so only the slices that are genuinely gone
//! have to be rebuilt from recovery data.
//!
//! [`locate_displaced_slices`] reads only the damaged files a verification
//! named, and inside each one only the byte ranges its intact slices do not
//! account for. [`DisplacedSlices::realign`] writes the realigned file beside
//! the original and renames it over the original in one step, as the
//! repairer's own staging does; the original is not written to.

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::disk::RepairRoot;
use crate::error::{Par2Error, Result};
use crate::evidence::FileStatFingerprint;
use crate::par2_set::Par2FileSet;
use crate::repairer::{
    BlockLocationKind, EvidenceScanTrust, Par2RepairerOptions, RepairState, SourceLocation,
    padded_crc, read_exact_file_at, stat_fingerprint, write_all_file_at,
};
use crate::types::FileId;
use crate::verify::{FileStatus, VerificationResult};

/// Largest run of adjacent slices copied with one read and one write.
const COPY_RUN_BYTES: u64 = 8 * 1024 * 1024;

/// One slice of the realigned file and where its bytes are in the original.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SliceCopy {
    src: u64,
    dst: u64,
    len: u64,
    crc32: u32,
}

#[derive(Debug, Clone)]
struct DisplacedFile {
    file_id: FileId,
    /// The working directory `path` is confined to.
    base: PathBuf,
    path: PathBuf,
    length: u64,
    slice_size: u64,
    /// The file as it was scanned. Realignment refuses a file that changed.
    fingerprint: FileStatFingerprint,
    /// Local indexes of the slices found away from their own offset.
    displaced: Vec<u32>,
    /// Every slice the realigned file carries, in target order: the intact
    /// slices already in place and the displaced ones.
    copies: Vec<SliceCopy>,
}

/// Slices found intact inside damaged files at offsets other than their own.
///
/// Built by [`locate_displaced_slices`]. [`Self::mark_available`] records them
/// in the verification so a repair plan rebuilds only what is still missing;
/// [`Self::realign`] puts them in place before that repair runs.
#[derive(Debug, Clone, Default)]
pub struct DisplacedSlices {
    files: Vec<DisplacedFile>,
}

impl DisplacedSlices {
    /// Whether no displaced slice was found.
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// Number of displaced slices found across all files.
    pub fn slice_count(&self) -> usize {
        self.files.iter().map(|file| file.displaced.len()).sum()
    }

    /// The files holding at least one displaced slice.
    pub fn file_ids(&self) -> impl Iterator<Item = FileId> + '_ {
        self.files.iter().map(|file| file.file_id)
    }

    /// Whether `file_id` holds at least one displaced slice.
    pub fn contains_file(&self, file_id: &FileId) -> bool {
        self.files.iter().any(|file| file.file_id == *file_id)
    }

    /// Count every displaced slice as present in `verification`: its slice is
    /// marked valid, the file's and the total missing counts drop, and
    /// repairability is re-derived. A file keeps a damaged status, with the
    /// remaining count, until it has been realigned and verified again.
    pub fn mark_available(&self, verification: &mut VerificationResult) {
        for displaced in &self.files {
            let Some(file) = verification
                .files
                .iter_mut()
                .find(|file| file.file_id == displaced.file_id)
            else {
                continue;
            };
            let mut found = 0u32;
            for &local in &displaced.displaced {
                if let Some(valid) = file.valid_slices.get_mut(local as usize)
                    && !*valid
                {
                    *valid = true;
                    found += 1;
                }
            }
            file.missing_slice_count = file.missing_slice_count.saturating_sub(found);
            if let FileStatus::Damaged(bad) = &mut file.status {
                *bad = bad.saturating_sub(found);
            }
            verification.total_missing_blocks =
                verification.total_missing_blocks.saturating_sub(found);
        }
        verification.refresh_repairability();
    }

    /// Mark every slice of each realigned file unchecked in `verification`.
    /// [`Self::realign`] replaces those files with new copies, so a
    /// post-repair check that reads only the slices it did not already hold
    /// valid must read all of them. Totals are left alone.
    pub fn mark_unchecked(&self, verification: &mut VerificationResult) {
        for displaced in &self.files {
            if let Some(file) = verification
                .files
                .iter_mut()
                .find(|file| file.file_id == displaced.file_id)
            {
                file.valid_slices.fill(false);
            }
        }
    }

    /// Replace each file holding displaced slices with a realigned copy.
    ///
    /// The copy is written beside the original under a name the scans skip,
    /// at the file's described length, with every intact slice — those
    /// already in place and the displaced ones — at its own offset and every
    /// still-missing slice zero-filled for the repair that follows. Each
    /// slice is checked against its CRC32 as it is copied. Only when the copy
    /// is complete, and the original still carries the stat fingerprint it
    /// had when it was scanned, is the copy renamed over it. The original is
    /// only ever read, so a process stopped at any point leaves either the
    /// untouched original or the complete copy at its name. The extra disk
    /// space is one file of the described length at a time. Returns the number
    /// of bytes copied.
    pub fn realign(&self) -> Result<u64> {
        let Some(first) = self.files.first() else {
            return Ok(0);
        };
        // One search has one working directory, so every file is staged in and
        // renamed within the directory opened here.
        let root = RepairRoot::open(&first.base)?;
        let mut copied = 0u64;
        for displaced in &self.files {
            copied += realign_file(&root, displaced, None)?;
        }
        Ok(copied)
    }
}

fn staging_path(path: &Path) -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("target");
    path.with_file_name(format!(".weaver-par2-repair-{stamp}-{name}"))
}

fn changed(path: &Path) -> Par2Error {
    Par2Error::Io(io::Error::other(format!(
        "{} changed after it was scanned for displaced slices",
        path.display()
    )))
}

/// `root` is the open working directory the file is in.
/// `stop_after_writes` stops the copy after that many writes, without
/// cleaning up, as a killed process would; tests use it.
fn realign_file(
    root: &RepairRoot,
    displaced: &DisplacedFile,
    stop_after_writes: Option<usize>,
) -> Result<u64> {
    let original = File::open(&displaced.path)?;
    let metadata = original.metadata()?;
    if FileStatFingerprint::from_metadata(&metadata) != displaced.fingerprint {
        return Err(changed(&displaced.path));
    }
    let staged_path = staging_path(&displaced.path);
    // Staging and replacement resolve every component below the working
    // directory without following a link, as ordinary repair output does: a
    // described name whose parent is a link out of the directory is refused.
    let staged = root.create_new(&staged_path)?;
    let result = (|| -> Result<u64> {
        staged.set_len(displaced.length)?;
        let copied = copy_slices(displaced, &original, &staged, stop_after_writes)?;
        if FileStatFingerprint::from_metadata(&original.metadata()?) != displaced.fingerprint
            || stat_fingerprint(&displaced.path).as_ref() != Some(&displaced.fingerprint)
        {
            return Err(changed(&displaced.path));
        }
        staged.set_permissions(metadata.permissions())?;
        drop(staged);
        root.rename(&staged_path, &displaced.path)?;
        Ok(copied)
    })();
    match result {
        // A test's simulated kill leaves the staged file behind; a real
        // interrupted system call is an error like any other.
        Err(error) if stop_after_writes.is_some() => Err(error),
        Err(error) => {
            let _ = root.remove_file(&staged_path);
            Err(error)
        }
        ok => ok,
    }
}

fn copy_slices(
    displaced: &DisplacedFile,
    original: &File,
    staged: &File,
    stop_after_writes: Option<usize>,
) -> Result<u64> {
    let mut buffer = Vec::new();
    let mut copied = 0u64;
    let mut writes = 0usize;
    let mut start = 0;
    while start < displaced.copies.len() {
        // A run is a stretch of slices adjacent in both files.
        let mut end = start + 1;
        while end < displaced.copies.len() {
            let (last, next) = (displaced.copies[end - 1], displaced.copies[end]);
            if next.src != last.src + last.len
                || next.dst != last.dst + last.len
                || next.dst + next.len - displaced.copies[start].dst > COPY_RUN_BYTES
            {
                break;
            }
            end += 1;
        }
        let run = &displaced.copies[start..end];
        let first = run[0];
        let run_len = (run[run.len() - 1].dst + run[run.len() - 1].len - first.dst) as usize;
        buffer.resize(run_len, 0);
        read_exact_file_at(original, &mut buffer, first.src)?;
        for slice in run {
            let at = (slice.dst - first.dst) as usize;
            let data = &buffer[at..at + slice.len as usize];
            if padded_crc(data, displaced.slice_size) != slice.crc32 {
                return Err(changed(&displaced.path));
            }
        }
        if stop_after_writes == Some(writes) {
            return Err(Par2Error::Io(io::ErrorKind::Interrupted.into()));
        }
        write_all_file_at(staged, &buffer, first.dst)?;
        writes += 1;
        copied += run_len as u64;
        start = end;
    }
    // A stop point past the last write stops before the rename.
    if stop_after_writes.is_some() {
        return Err(Par2Error::Io(io::ErrorKind::Interrupted.into()));
    }
    Ok(copied)
}

/// Find source slices that a verification reported missing from a damaged
/// file but that are present, intact, at another offset in that same file.
///
/// `directory` is where the set's files live under their described names.
/// Only files that `verification` reports [`FileStatus::Damaged`] with at
/// least one bad slice are read, and of those only the ranges that their
/// valid slices do not cover: each valid slice is taken from `verification`
/// as given, provided the file's stat fingerprint has not changed when its
/// scan starts. Files that are complete, missing, or absent from `directory`
/// are not opened. A slice counts as found only when its CRC32 and MD5 match
/// at the new offset.
///
/// `memory_limit` bounds the scan's working memory; `None` applies the
/// crate's default repair limit.
pub fn locate_displaced_slices(
    set: &Par2FileSet,
    directory: &Path,
    verification: &VerificationResult,
    memory_limit: Option<usize>,
) -> Result<DisplacedSlices> {
    let damaged: Vec<_> = verification
        .files
        .iter()
        .filter(|file| matches!(file.status, FileStatus::Damaged(bad) if bad > 0))
        .filter_map(|file| {
            let desc = set.file_description(&file.file_id)?;
            set.slice_checksums
                .contains_key(&file.file_id)
                .then(|| (file, directory.join(&desc.filename)))
        })
        .filter(|(_, path)| fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file()))
        .collect();
    if damaged.is_empty() {
        return Ok(DisplacedSlices::default());
    }

    // The scan needs descriptions and slice checksums only; recovery payloads
    // stay out of the copy.
    let scan_set = Par2FileSet {
        recovery_set_id: set.recovery_set_id,
        slice_size: set.slice_size,
        recovery_file_ids: set.recovery_file_ids.clone(),
        non_recovery_file_ids: set.non_recovery_file_ids.clone(),
        files: set.files.clone(),
        slice_checksums: set.slice_checksums.clone(),
        recovery_slices: Default::default(),
        creator: set.creator.clone(),
        unicode_names: set.unicode_names.clone(),
        extension: set.extension.clone(),
    };
    let mut state = RepairState::from_set(directory, scan_set)?;
    let mut trust = EvidenceScanTrust::default();
    let mut fingerprints = Vec::with_capacity(damaged.len());
    for (file, path) in &damaged {
        let fingerprint = stat_fingerprint(path);
        for (local, _) in file
            .valid_slices
            .iter()
            .enumerate()
            .filter(|(_, valid)| **valid)
        {
            let local = local as u32;
            state.seed_block_location(file.file_id, local, SourceLocation::Path(path.clone()));
            if let Some(fingerprint) = &fingerprint {
                trust.record(file.file_id, path, local, fingerprint.clone());
            }
        }
        fingerprints.push(fingerprint);
    }

    let mut options = Par2RepairerOptions::new(directory.to_path_buf(), Vec::new());
    options.discover_extras = false;
    options.memory_limit = memory_limit.or(options.memory_limit);
    let paths: Vec<_> = damaged.iter().map(|(_, path)| path.clone()).collect();
    state.scan_canonical_paths(&options, &paths, &trust)?;

    let slice_size = set.slice_size;
    let mut files = Vec::new();
    for ((file, path), fingerprint) in damaged.iter().zip(fingerprints) {
        let Some(fingerprint) = fingerprint else {
            continue;
        };
        let Some(entry) = state
            .files
            .iter()
            .find(|entry| entry.file_id == file.file_id)
        else {
            continue;
        };
        let mut displaced = Vec::new();
        let mut copies = Vec::new();
        for local in 0..entry.block_count.min(file.valid_slices.len()) {
            let block = &state.blocks[entry.first_block + local];
            let dst = local as u64 * slice_size;
            let src = if file.valid_slices[local] {
                dst
            } else {
                match &block.location {
                    Some(location)
                        if location.kind == BlockLocationKind::Canonical
                            && location.source.is_path(path)
                            && location.offset != dst
                            && location.len == block.expected_len =>
                    {
                        displaced.push(local as u32);
                        location.offset
                    }
                    _ => continue,
                }
            };
            copies.push(SliceCopy {
                src,
                dst,
                len: block.expected_len,
                crc32: block.checksum.crc32,
            });
        }
        if displaced.is_empty() {
            continue;
        }
        files.push(DisplacedFile {
            file_id: file.file_id,
            base: directory.to_path_buf(),
            path: path.clone(),
            length: entry.length,
            slice_size,
            fingerprint,
            displaced,
            copies,
        });
    }
    Ok(DisplacedSlices { files })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        BlockSizing, DiskFileAccess, Par2Creator, Par2CreatorOptions, Par2Repairer, RecoveryAmount,
        verify_all,
    };
    use tempfile::tempdir;

    const SLICE: u64 = 4096;

    fn pattern(len: usize, seed: u32) -> Vec<u8> {
        let mut state = seed.wrapping_mul(2654435761).wrapping_add(1);
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect()
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        base: PathBuf,
        par2: Vec<PathBuf>,
        originals: Vec<(PathBuf, Vec<u8>)>,
    }

    fn fixture(recovery: u32) -> Fixture {
        let dir = tempdir().unwrap();
        let base = dir.path().to_path_buf();
        let mut originals = Vec::new();
        for (index, len) in [(0u32, 40 * SLICE as usize + 777), (1, 9 * SLICE as usize)] {
            let path = base.join(format!("data{index}.bin"));
            let bytes = pattern(len, index + 7);
            fs::write(&path, &bytes).unwrap();
            originals.push((path, bytes));
        }
        let mut options = Par2CreatorOptions::with_output(
            base.join("set"),
            Some(base.clone()),
            originals.iter().map(|(path, _)| path.clone()).collect(),
        );
        options.block_sizing = BlockSizing::Bytes(SLICE);
        options.recovery_amount = RecoveryAmount::Count(recovery);
        let creator = Par2Creator::new(options);
        let plan = creator.plan().unwrap();
        creator.create(&plan).unwrap();
        let mut par2: Vec<PathBuf> = fs::read_dir(&base)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "par2"))
            .collect();
        par2.sort();
        Fixture {
            _dir: dir,
            base,
            par2,
            originals,
        }
    }

    fn set(fixture: &Fixture) -> Par2FileSet {
        Par2FileSet::from_paths(&fixture.par2).unwrap()
    }

    fn verification(fixture: &Fixture, set: &Par2FileSet) -> VerificationResult {
        verify_all(set, &DiskFileAccess::new(fixture.base.clone(), set))
    }

    fn edit(path: &Path, offset: usize, delete: usize, insert: &[u8]) {
        let mut bytes = fs::read(path).unwrap();
        bytes.splice(offset..offset + delete, insert.iter().copied());
        fs::write(path, bytes).unwrap();
    }

    fn repair_with_library(fixture: &Fixture) {
        let mut options = Par2RepairerOptions::new(fixture.base.clone(), fixture.par2.clone());
        options.discover_extras = false;
        let outcome = Par2Repairer::new(options).verify_or_repair().unwrap();
        assert_eq!(outcome.status, crate::Par2RepairStatus::Repaired);
    }

    fn assert_restored(fixture: &Fixture) {
        for (path, bytes) in &fixture.originals {
            assert!(fs::read(path).unwrap() == *bytes, "{}", path.display());
        }
    }

    fn missing(verification: &VerificationResult) -> u32 {
        verification.total_missing_blocks
    }

    #[test]
    fn insertion_is_found_and_realigned() {
        let fixture = fixture(4);
        edit(
            &fixture.originals[0].0,
            10 * SLICE as usize + 5,
            0,
            &[0xa5; 1000],
        );
        let set = set(&fixture);
        let mut verified = verification(&fixture, &set);
        assert!(missing(&verified) > 25);
        let found = locate_displaced_slices(&set, &fixture.base, &verified, None).unwrap();
        found.mark_available(&mut verified);
        // Only the slice the bytes went into is gone.
        assert_eq!(missing(&verified), 1);
        let data0 = verified
            .files
            .iter()
            .find(|file| file.filename == "data0.bin")
            .unwrap();
        assert!(found.contains_file(&data0.file_id));
        assert_eq!(found.file_ids().count(), 1);
        found.realign().unwrap();
        let after = verification(&fixture, &set);
        assert_eq!(missing(&after), 1);
        repair_with_library(&fixture);
        assert_restored(&fixture);
    }

    #[test]
    fn deletion_and_insertion_at_zero_are_found() {
        // Deleting inside slice 7 loses that slice; bytes inserted before
        // slice 0 lose nothing.
        let cases: [(usize, usize, &[u8], u32); 2] = [
            (7 * SLICE as usize + 9, 1000, &[], 1),
            (0, 0, &[1u8; 333], 0),
        ];
        for (offset, delete, insert, lost) in cases {
            let fixture = fixture(4);
            edit(&fixture.originals[0].0, offset, delete, insert);
            let set = set(&fixture);
            let mut verified = verification(&fixture, &set);
            let found = locate_displaced_slices(&set, &fixture.base, &verified, None).unwrap();
            found.mark_available(&mut verified);
            assert_eq!(missing(&verified), lost, "offset {offset}");
            found.realign().unwrap();
            assert_eq!(missing(&verification(&fixture, &set)), lost);
            if lost > 0 {
                repair_with_library(&fixture);
            }
            assert_restored(&fixture);
        }
    }

    #[test]
    fn clean_and_in_place_damage_find_nothing() {
        let fixture = fixture(4);
        let set = set(&fixture);
        let clean = verification(&fixture, &set);
        assert!(
            locate_displaced_slices(&set, &fixture.base, &clean, None)
                .unwrap()
                .is_empty()
        );
        edit(&fixture.originals[0].0, 3 * SLICE as usize, 10, &[0; 10]);
        let damaged = verification(&fixture, &set);
        assert_eq!(missing(&damaged), 1);
        assert!(
            locate_displaced_slices(&set, &fixture.base, &damaged, None)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn displacement_with_corruption_beyond_capacity_stays_insufficient() {
        let fixture = fixture(2);
        let path = &fixture.originals[0].0;
        edit(path, 5 * SLICE as usize + 100, 0, &[0x11; 50]);
        // Slice 5 is lost to the insertion; three later slices are corrupted at\n        // their displaced offsets, past the two recovery blocks.
        for slice in [20usize, 25, 30] {
            edit(path, slice * SLICE as usize + 100, 8, &[0xff; 8]);
        }
        let set = set(&fixture);
        let mut verified = verification(&fixture, &set);
        let found = locate_displaced_slices(&set, &fixture.base, &verified, None).unwrap();
        found.mark_available(&mut verified);
        assert_eq!(missing(&verified), 4);
        assert!(matches!(
            verified.repairable,
            crate::Repairability::Insufficient { deficit: 2, .. }
        ));
    }

    #[test]
    fn a_changed_file_is_refused_and_left_alone() {
        let fixture = fixture(4);
        let path = fixture.originals[0].0.clone();
        edit(&path, 2 * SLICE as usize, 0, &[0x5a; 100]);
        let set = set(&fixture);
        let verified = verification(&fixture, &set);
        let found = locate_displaced_slices(&set, &fixture.base, &verified, None).unwrap();
        edit(&path, 0, 0, &[1]);
        let before = fs::read(&path).unwrap();
        assert!(found.realign().is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(
            fs::read_dir(&fixture.base).unwrap().count(),
            2 + fixture.par2.len()
        );
    }

    /// A described name whose parent directory is a link out of the working
    /// directory is refused, as ordinary repair output refuses it: nothing is
    /// staged or renamed through the link.
    #[cfg(unix)]
    #[test]
    fn realignment_refuses_a_symlinked_parent() {
        let dir = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let base = dir.path().to_path_buf();
        fs::create_dir(base.join("nested")).unwrap();
        let path = base.join("nested").join("file.bin");
        fs::write(&path, pattern(20 * SLICE as usize, 3)).unwrap();
        let mut options = Par2CreatorOptions::with_output(
            base.join("set"),
            Some(base.clone()),
            vec![path.clone()],
        );
        options.block_sizing = BlockSizing::Bytes(SLICE);
        options.recovery_amount = RecoveryAmount::Count(2);
        let creator = Par2Creator::new(options);
        let plan = creator.plan().unwrap();
        creator.create(&plan).unwrap();
        let par2: Vec<PathBuf> = fs::read_dir(&base)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "par2"))
            .collect();
        edit(&path, 4 * SLICE as usize + 5, 0, &[0xa5; 700]);

        // Move the damaged file's directory out and leave a link in its place.
        let moved = outside.path().join("elsewhere");
        fs::rename(base.join("nested"), &moved).unwrap();
        std::os::unix::fs::symlink(&moved, base.join("nested")).unwrap();
        let before = fs::read(moved.join("file.bin")).unwrap();

        let set = Par2FileSet::from_paths(&par2).unwrap();
        let verified = verify_all(&set, &DiskFileAccess::new(base.clone(), &set));
        let found = locate_displaced_slices(&set, &base, &verified, None).unwrap();
        assert!(
            !found.is_empty(),
            "the scan reads the file and finds slices"
        );
        assert!(found.realign().is_err());
        assert_eq!(fs::read(moved.join("file.bin")).unwrap(), before);
        assert_eq!(fs::read_dir(&moved).unwrap().count(), 1, "nothing staged");
        assert!(
            fs::symlink_metadata(base.join("nested"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    /// A realignment stopped after any number of writes, as a killed process
    /// would stop, leaves the original untouched; the set then still repairs
    /// to the original bytes.
    #[test]
    fn an_interrupted_realignment_loses_nothing() {
        for stop in [0usize, 1, 2, 3, 100] {
            let fixture = fixture(4);
            let path = fixture.originals[0].0.clone();
            edit(&path, 10 * SLICE as usize + 5, 0, &[0xa5; 1000]);
            let damaged = fs::read(&path).unwrap();
            let set = set(&fixture);
            let mut verified = verification(&fixture, &set);
            let missing_before = missing(&verified);
            let found = locate_displaced_slices(&set, &fixture.base, &verified, None).unwrap();
            assert!(
                realign_file(
                    &RepairRoot::open(&fixture.base).unwrap(),
                    &found.files[0],
                    Some(stop)
                )
                .is_err()
            );
            assert_eq!(fs::read(&path).unwrap(), damaged, "stop {stop}");
            // The leftover staging file is skipped, and nothing found is lost.
            let mut again = verification(&fixture, &set);
            assert_eq!(missing(&again), missing_before);
            locate_displaced_slices(&set, &fixture.base, &again, None)
                .unwrap()
                .mark_available(&mut again);
            found.mark_available(&mut verified);
            assert_eq!(missing(&again), missing(&verified));
            repair_with_library(&fixture);
            assert_restored(&fixture);
        }
    }
}
