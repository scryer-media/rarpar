//! Content-placement scan: match on-disk files to PAR2 file descriptions by hash.
//!
//! Usenet NZBs can deliver file data under the wrong filename (swapped volume
//! identities). Standard PAR2 tools detect this by scanning all candidate files
//! with a 16KB hash match followed by full-file MD5 confirmation. This module
//! implements the same approach for Weaver's verify/repair pipeline.
//!
//! Unlike [`crate::rename::scan_for_renames`], this scan checks ALL files in the
//! directory — including those whose names already match a PAR2 file description.
//! This is necessary to detect swaps where both files have valid PAR2 names but
//! each holds the other's data.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use tracing::{debug, warn};

use crate::checksum;
use crate::par2_set::Par2FileSet;
use crate::path::is_generated_par2_artifact_name;
use crate::types::FileId;

/// A planned file move: where a file currently is and where it should go.
#[derive(Debug, Clone)]
pub struct PlacementEntry {
    /// The PAR2 file ID this file's data belongs to.
    pub file_id: FileId,
    /// Current filename on disk.
    pub current_name: String,
    /// Correct filename according to PAR2 metadata.
    pub correct_name: String,
}

/// Result of scanning on-disk files against PAR2 file descriptions.
#[derive(Debug, Clone)]
pub struct PlacementPlan {
    /// Files already at the correct path: name, length and 16 KB hash agree.
    /// A file at a wrong or contested name is only ever matched by full-file
    /// MD5; one already in place is not re-hashed, so its whole content is
    /// for verification to settle.
    pub exact: Vec<FileId>,
    /// Pairs that need swapping (both exist, each has the other's data).
    pub swaps: Vec<(PlacementEntry, PlacementEntry)>,
    /// Files needing a simple rename to their correct PAR2 name.
    pub renames: Vec<PlacementEntry>,
    /// PAR2 file IDs with no matching on-disk file found.
    pub unresolved: Vec<FileId>,
    /// PAR2 file IDs where multiple on-disk files matched (ambiguous).
    pub conflicts: Vec<FileId>,
}

/// A disk file whose 16k hash and length match at least one description.
struct DiskCandidate {
    path: std::path::PathBuf,
    file_name: String,
    /// `(file_id, correct_name, hash_full)` of each description it could be.
    targets: Vec<(FileId, String, [u8; 16])>,
}

/// Scan a directory and match files to PAR2 file descriptions by content hash.
///
/// For each candidate file (non-PAR2, non-directory):
/// 1. Read first 16KB and compute MD5; match against PAR2 `hash_16k` values.
/// 2. If a 16KB match is found, confirm with full-file MD5 against `hash_full`
///    — unless the file already sits at the matched description's name and no
///    other disk file competes for that description. Such a file is reported
///    in place without being read further: confirmed or not it is read at
///    that path, and verification settles its content.
/// 3. Classify results into exact matches, swaps, renames, unresolved, and conflicts.
///
/// Only files present in the PAR2 recovery set are considered as match targets.
/// Files with `.par2` extensions are skipped (they're recovery data, not input files).
pub fn scan_placement(dir: &Path, par2_set: &Par2FileSet) -> io::Result<PlacementPlan> {
    // Build hash_16k → list of (FileId, correct_name) from PAR2 descriptions.
    // Multiple file IDs could theoretically share a 16k hash (astronomically unlikely
    // but we handle it via the conflicts path).
    let mut hash_lookup: HashMap<[u8; 16], Vec<(FileId, String)>> = HashMap::new();
    for file_id in &par2_set.recovery_file_ids {
        if let Some(desc) = par2_set.file_description(file_id) {
            hash_lookup
                .entry(desc.hash_16k)
                .or_default()
                .push((*file_id, desc.filename.clone()));
        }
    }

    // Also index non-recovery file IDs (they're still PAR2-described files).
    for file_id in &par2_set.non_recovery_file_ids {
        if let Some(desc) = par2_set.file_description(file_id) {
            hash_lookup
                .entry(desc.hash_16k)
                .or_default()
                .push((*file_id, desc.filename.clone()));
        }
    }

    // Pass 1 (cheap): every candidate file's 16k hash and length, matched
    // against the descriptions. No file is read past its first 16 KB here.
    let mut candidates: Vec<DiskCandidate> = Vec::new();
    // How many disk files could be each file ID, by 16k hash and length.
    let mut claimants: HashMap<FileId, u32> = HashMap::new();

    let entries = fs::read_dir(dir)?;
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }

        let file_name = match path.file_name().and_then(|n| n.to_str()) {
            Some(n) => n.to_string(),
            None => continue,
        };

        // Skip PAR2 files — they're recovery data, not input files.
        if file_name.to_ascii_lowercase().ends_with(".par2") {
            continue;
        }

        // Skip hidden/temp files from our own operations.
        if is_generated_par2_artifact_name(&file_name) {
            continue;
        }

        // Read first 16KB.
        let data_16k = read_first_n_bytes(&path, 16384)?;
        if data_16k.is_empty() {
            continue;
        }
        let hash_16k = checksum::md5(&data_16k);

        // Check for 16k hash match.
        let Some(described) = hash_lookup.get(&hash_16k) else {
            continue;
        };

        let actual_len = fs::metadata(&path)?.len();
        let mut targets = Vec::new();
        for (file_id, correct_name) in described {
            let Some(desc) = par2_set.file_description(file_id) else {
                continue;
            };
            if actual_len != desc.length {
                debug!(
                    file = %file_name,
                    expected_len = desc.length,
                    actual_len,
                    "16k hash matched but file length differs — skipping"
                );
                continue;
            }
            *claimants.entry(*file_id).or_default() += 1;
            targets.push((*file_id, correct_name.clone(), desc.hash_full));
        }
        if !targets.is_empty() {
            candidates.push(DiskCandidate {
                path,
                file_name,
                targets,
            });
        }
    }

    // Pass 2: settle each candidate. A file that already sits at the name of
    // the one description it could be, with no other disk file competing for
    // that description, is in place whatever its full hash says: a confirmed
    // match and a failed one both leave it read at that path, and the
    // verification that follows reads every byte of it anyway. Hashing it here
    // would read the whole set twice for nothing. Every other candidate — a
    // wrong name, a contested description — is confirmed by full-file MD5,
    // and those confirmations are independent, so they run file-parallel.
    let confirmed: Vec<io::Result<Option<(String, FileId, String)>>> = {
        use rayon::prelude::*;
        candidates
            .par_iter()
            .map(|candidate| {
                if let [(file_id, correct_name, _)] = candidate.targets.as_slice()
                    && *correct_name == candidate.file_name
                    && claimants.get(file_id) == Some(&1)
                {
                    debug!(
                        file = %candidate.file_name,
                        "in place by name, length and 16k hash — content left to verification"
                    );
                    return Ok(Some((
                        candidate.file_name.clone(),
                        *file_id,
                        correct_name.clone(),
                    )));
                }

                let full_hash = hash_file(&candidate.path)?;
                // Try each target (usually exactly one).
                for (file_id, correct_name, hash_full) in &candidate.targets {
                    if full_hash != *hash_full {
                        debug!(
                            file = %candidate.file_name,
                            target = %correct_name,
                            "16k hash matched but full MD5 differs — skipping"
                        );
                        continue;
                    }
                    debug!(
                        file = %candidate.file_name,
                        target = %correct_name,
                        "confirmed placement match (16k + full MD5)"
                    );
                    // One match per disk file is enough.
                    return Ok(Some((
                        candidate.file_name.clone(),
                        *file_id,
                        correct_name.clone(),
                    )));
                }
                Ok(None)
            })
            .collect()
    };

    // Result: disk_name → (file_id, correct_name) for settled matches.
    let mut matches: HashMap<String, (FileId, String)> = HashMap::new();
    // Track file_ids with multiple disk matches (conflicts).
    let mut match_counts: HashMap<FileId, u32> = HashMap::new();
    for settled in confirmed {
        if let Some((file_name, file_id, correct_name)) = settled? {
            matches.insert(file_name, (file_id, correct_name));
            *match_counts.entry(file_id).or_default() += 1;
        }
    }

    Ok(classify_matches(par2_set, matches, &match_counts))
}

/// Classify settled matches (disk name to file ID and correct name, and how
/// many disk files matched each ID) into a [`PlacementPlan`].
pub(crate) fn classify_matches(
    par2_set: &Par2FileSet,
    mut matches: HashMap<String, (FileId, String)>,
    match_counts: &HashMap<FileId, u32>,
) -> PlacementPlan {
    // Identify conflicts: file_ids matched by more than one disk file.
    let conflict_ids: HashSet<FileId> = match_counts
        .iter()
        .filter(|&(_, count)| *count > 1)
        .map(|(id, _)| *id)
        .collect();

    // Remove conflicting matches.
    matches.retain(|_, (file_id, _)| !conflict_ids.contains(file_id));

    // Build reverse map: file_id → disk_name (for swap detection).
    let mut id_to_disk: HashMap<FileId, String> = HashMap::new();
    for (disk_name, (file_id, _)) in &matches {
        id_to_disk.insert(*file_id, disk_name.clone());
    }

    // Classify matches.
    let mut exact = Vec::new();
    let mut swaps: Vec<(PlacementEntry, PlacementEntry)> = Vec::new();
    let mut renames = Vec::new();
    let mut seen_swap: HashSet<FileId> = HashSet::new();

    // All PAR2 file IDs we need to account for.
    let all_file_ids: Vec<FileId> = par2_set
        .recovery_file_ids
        .iter()
        .chain(par2_set.non_recovery_file_ids.iter())
        .copied()
        .collect();

    for file_id in &all_file_ids {
        if conflict_ids.contains(file_id) {
            continue; // Handled separately.
        }

        let disk_name = match id_to_disk.get(file_id) {
            Some(n) => n,
            None => continue, // Will be classified as unresolved below.
        };

        let correct_name = match par2_set.file_description(file_id) {
            Some(d) => &d.filename,
            None => continue,
        };

        if disk_name == correct_name {
            // File is already at the correct path.
            exact.push(*file_id);
        } else if !seen_swap.contains(file_id) {
            // File is at the wrong path. Check if it's a swap.
            // A swap: disk file at correct_name holds data for file_id's disk_name.
            let other_file_id = matches.get(correct_name.as_str()).map(|(id, _)| *id);

            if let Some(other_id) = other_file_id
                && other_id != *file_id
                && id_to_disk.get(&other_id).is_some_and(|n| n == correct_name)
            {
                // Mutual swap detected.
                let other_correct = par2_set
                    .file_description(&other_id)
                    .map(|d| d.filename.clone())
                    .unwrap_or_default();

                swaps.push((
                    PlacementEntry {
                        file_id: *file_id,
                        current_name: disk_name.clone(),
                        correct_name: correct_name.clone(),
                    },
                    PlacementEntry {
                        file_id: other_id,
                        current_name: correct_name.clone(),
                        correct_name: other_correct,
                    },
                ));
                seen_swap.insert(*file_id);
                seen_swap.insert(other_id);
            } else {
                // Simple rename (obfuscated name → correct name).
                renames.push(PlacementEntry {
                    file_id: *file_id,
                    current_name: disk_name.clone(),
                    correct_name: correct_name.clone(),
                });
            }
        }
    }

    // Unresolved: file IDs with no confirmed match and not conflicting.
    let matched_ids: HashSet<FileId> = id_to_disk.keys().copied().collect();
    let unresolved: Vec<FileId> = all_file_ids
        .iter()
        .filter(|id| !matched_ids.contains(id) && !conflict_ids.contains(id))
        .copied()
        .collect();

    let conflicts: Vec<FileId> = conflict_ids.into_iter().collect();

    PlacementPlan {
        exact,
        swaps,
        renames,
        unresolved,
        conflicts,
    }
}

/// Execute a placement plan by renaming/swapping files on disk.
///
/// Swaps go through a temporary name, created exclusively so that no existing
/// file is replaced. If a swap partially fails, the temporary file is moved
/// back to restore the original state.
///
/// Returns the number of files successfully moved.
pub fn apply_placement_plan(dir: &Path, plan: &PlacementPlan) -> io::Result<u32> {
    let mut moved = 0u32;
    if plan.swaps.is_empty() && plan.renames.is_empty() {
        return Ok(moved);
    }
    // Every rename acts on the directory opened here, whatever its path comes
    // to name meanwhile.
    let root = crate::disk::RepairRoot::open(dir)?;

    // Execute swaps first (most critical — these are mutual renames).
    for (entry_a, entry_b) in &plan.swaps {
        let path_a = dir.join(&entry_a.current_name);
        let path_b = dir.join(&entry_b.current_name);
        let temp = reserve_swap_name(&root, dir, &entry_a.current_name)?;

        // Atomic-ish three-step swap.
        root.rename(&path_a, &temp).map_err(|e| {
            let _ = root.remove_file(&temp);
            io::Error::new(
                e.kind(),
                format!("swap step 1 failed ({} → temp): {e}", entry_a.current_name),
            )
        })?;

        if let Err(e) = root.rename(&path_b, &path_a) {
            // Rollback: restore A from temp.
            let _ = root.rename(&temp, &path_a);
            return Err(io::Error::new(
                e.kind(),
                format!(
                    "swap step 2 failed ({} → {}): {e}",
                    entry_b.current_name, entry_a.current_name
                ),
            ));
        }

        if let Err(e) = root.rename(&temp, &path_b) {
            // Partial state: A has B's data, temp has A's data. Try to restore.
            warn!(
                "swap step 3 failed (temp → {}): {e} — attempting recovery",
                entry_b.current_name
            );
            // Best-effort: move A back to B, temp back to A.
            let _ = root.rename(&path_a, &path_b);
            let _ = root.rename(&temp, &path_a);
            return Err(io::Error::new(
                e.kind(),
                format!("swap step 3 failed (temp → {}): {e}", entry_b.current_name),
            ));
        }

        debug!(
            a = %entry_a.current_name,
            b = %entry_b.current_name,
            "swapped file pair"
        );
        moved += 2;
    }

    // Execute simple renames.
    for entry in &plan.renames {
        let src = dir.join(&entry.current_name);
        let dst = dir.join(&entry.correct_name);

        // Don't overwrite an existing file at the destination.
        if dst.exists() {
            warn!(
                src = %entry.current_name,
                dst = %entry.correct_name,
                "rename target already exists — skipping"
            );
            continue;
        }

        root.rename(&src, &dst).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "rename failed ({} → {}): {e}",
                    entry.current_name, entry.correct_name
                ),
            )
        })?;

        debug!(
            from = %entry.current_name,
            to = %entry.correct_name,
            "renamed file"
        );
        moved += 1;
    }

    Ok(moved)
}

/// How many temporary names a swap tries before it gives up.
const SWAP_NAME_ATTEMPTS: u32 = 1024;

/// Create an empty file at a temporary name nothing else holds, for a swap to
/// rename onto.
fn reserve_swap_name(
    root: &crate::disk::RepairRoot,
    dir: &Path,
    current_name: &str,
) -> io::Result<PathBuf> {
    for attempt in 0..SWAP_NAME_ATTEMPTS {
        let temp = dir.join(match attempt {
            0 => format!(".swap.{current_name}.tmp"),
            _ => format!(".swap.{current_name}.{attempt}.tmp"),
        });
        match root.create_new(&temp) {
            Ok(_) => return Ok(temp),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!("no free temporary name to swap {current_name}"),
    ))
}

/// Read up to `n` bytes from the start of a file.
fn read_first_n_bytes(path: &Path, n: usize) -> io::Result<Vec<u8>> {
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    let mut buf = vec![0u8; n];
    // Fill, don't single-read: a short read here would silently hash fewer
    // bytes than the 16k quick hash is defined over. See `disk::read_filled`.
    let bytes_read = crate::disk::read_filled(&mut file, &mut buf)?;
    crate::file_cache::drop_touched_file_cache(&file, path, file_len, 0, bytes_read as u64);
    buf.truncate(bytes_read);
    Ok(buf)
}

fn hash_file(path: &Path) -> io::Result<[u8; 16]> {
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    crate::file_cache::advise_sequential(&file, path, file_len);
    let mut hasher = checksum::FileHashState::new();
    // The 1 MiB read buffer must live on the heap on every target: wasm's shadow
    // stack is ~1 MiB total, and MSVC reserves 1 MiB for the main thread, so a
    // frame this large overflows both. One allocation per file is negligible
    // beside hashing the file's contents.
    let mut buf = vec![0u8; 1024 * 1024];
    let mut total_read = 0u64;
    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
        total_read += read as u64;
    }
    crate::file_cache::drop_touched_file_cache(&file, path, file_len, 0, total_read);
    Ok(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checksum::SliceChecksumState;
    use crate::packet::header;
    use crate::types::SliceChecksum;
    use md5::{Digest, Md5};
    use tempfile::TempDir;

    /// Helper to build a complete valid packet (header + body).
    fn make_full_packet(packet_type: &[u8; 16], body: &[u8], recovery_set_id: [u8; 16]) -> Vec<u8> {
        let length = (header::HEADER_SIZE + body.len()) as u64;
        let mut hash_input = Vec::new();
        hash_input.extend_from_slice(&recovery_set_id);
        hash_input.extend_from_slice(packet_type);
        hash_input.extend_from_slice(body);
        let packet_hash: [u8; 16] = Md5::digest(&hash_input).into();

        let mut data = Vec::new();
        data.extend_from_slice(header::MAGIC);
        data.extend_from_slice(&length.to_le_bytes());
        data.extend_from_slice(&packet_hash);
        data.extend_from_slice(&recovery_set_id);
        data.extend_from_slice(packet_type);
        data.extend_from_slice(body);
        data
    }

    /// Build a Par2FileSet with multiple files for placement testing.
    fn setup_par2_set_multi(
        files: &[(&[u8], &str)],
        slice_size: u64,
    ) -> (Par2FileSet, Vec<FileId>) {
        let mut file_ids = Vec::new();
        let mut fd_bodies = Vec::new();
        let mut ifsc_bodies = Vec::new();

        for &(file_data, filename) in files {
            let file_length = file_data.len() as u64;
            let hash_full = checksum::md5(file_data);
            let hash_16k = checksum::md5(&file_data[..file_data.len().min(16384)]);

            let mut id_input = Vec::new();
            id_input.extend_from_slice(&hash_16k);
            id_input.extend_from_slice(&file_length.to_le_bytes());
            id_input.extend_from_slice(filename.as_bytes());
            let file_id_bytes: [u8; 16] = Md5::digest(&id_input).into();
            file_ids.push(FileId::from_bytes(file_id_bytes));

            let num_slices = if file_length == 0 {
                0
            } else {
                file_length.div_ceil(slice_size) as usize
            };

            let mut checksums = Vec::new();
            for i in 0..num_slices {
                let offset = i as u64 * slice_size;
                let end = ((offset + slice_size) as usize).min(file_data.len());
                let slice_data = &file_data[offset as usize..end];
                let mut state = SliceChecksumState::new();
                state.update(slice_data);
                let pad_to = if (slice_data.len() as u64) < slice_size {
                    Some(slice_size)
                } else {
                    None
                };
                let (crc, md5) = state.finalize(pad_to);
                checksums.push(SliceChecksum { crc32: crc, md5 });
            }

            let mut fd_body = Vec::new();
            fd_body.extend_from_slice(&file_id_bytes);
            fd_body.extend_from_slice(&hash_full);
            fd_body.extend_from_slice(&hash_16k);
            fd_body.extend_from_slice(&file_length.to_le_bytes());
            fd_body.extend_from_slice(filename.as_bytes());
            while fd_body.len() % 4 != 0 {
                fd_body.push(0);
            }
            fd_bodies.push(fd_body);

            let mut ifsc_body = Vec::new();
            ifsc_body.extend_from_slice(&file_id_bytes);
            for cs in &checksums {
                ifsc_body.extend_from_slice(&cs.md5);
                ifsc_body.extend_from_slice(&cs.crc32.to_le_bytes());
            }
            ifsc_bodies.push(ifsc_body);
        }

        let file_id_bytes_list: Vec<[u8; 16]> = file_ids.iter().map(|id| *id.as_bytes()).collect();

        let mut main_body = Vec::new();
        main_body.extend_from_slice(&slice_size.to_le_bytes());
        main_body.extend_from_slice(&(file_ids.len() as u32).to_le_bytes());
        for id_bytes in &file_id_bytes_list {
            main_body.extend_from_slice(id_bytes);
        }
        let rsid: [u8; 16] = Md5::digest(&main_body).into();

        let mut stream = Vec::new();
        stream.extend_from_slice(&make_full_packet(header::TYPE_MAIN, &main_body, rsid));
        for fd_body in &fd_bodies {
            stream.extend_from_slice(&make_full_packet(header::TYPE_FILE_DESC, fd_body, rsid));
        }
        for ifsc_body in &ifsc_bodies {
            stream.extend_from_slice(&make_full_packet(header::TYPE_IFSC, ifsc_body, rsid));
        }

        let set = Par2FileSet::from_files(&[&stream]).unwrap();
        (set, file_ids)
    }

    #[test]
    fn exact_match_detected() {
        let dir = TempDir::new().unwrap();
        let data_a = b"File A content for placement test!!";
        let data_b = b"File B content for placement test!!";

        let (par2_set, _ids) =
            setup_par2_set_multi(&[(data_a, "file_a.rar"), (data_b, "file_b.rar")], 1024);

        fs::write(dir.path().join("file_a.rar"), data_a).unwrap();
        fs::write(dir.path().join("file_b.rar"), data_b).unwrap();

        let plan = scan_placement(dir.path(), &par2_set).unwrap();
        assert_eq!(plan.exact.len(), 2);
        assert!(plan.swaps.is_empty());
        assert!(plan.renames.is_empty());
        assert!(plan.unresolved.is_empty());
        assert!(plan.conflicts.is_empty());
    }

    #[test]
    fn swap_detected() {
        let dir = TempDir::new().unwrap();
        let data_a = b"File A content for swap testing!!!!";
        let data_b = b"File B content for swap testing!!!!";

        let (par2_set, ids) =
            setup_par2_set_multi(&[(data_a, "file_a.rar"), (data_b, "file_b.rar")], 1024);

        // Write data at SWAPPED paths.
        fs::write(dir.path().join("file_a.rar"), data_b).unwrap();
        fs::write(dir.path().join("file_b.rar"), data_a).unwrap();

        let plan = scan_placement(dir.path(), &par2_set).unwrap();
        assert!(plan.exact.is_empty());
        assert_eq!(plan.swaps.len(), 1, "should detect one swap pair");
        assert!(plan.renames.is_empty());
        assert!(plan.conflicts.is_empty());

        // Verify the swap entries reference the correct file IDs.
        let (entry_a, entry_b) = &plan.swaps[0];
        let swap_ids: HashSet<FileId> = [entry_a.file_id, entry_b.file_id].into();
        assert!(swap_ids.contains(&ids[0]));
        assert!(swap_ids.contains(&ids[1]));
    }

    #[test]
    fn swap_keeps_a_file_at_its_temporary_name() {
        let dir = TempDir::new().unwrap();
        let data_a = b"File A content for swap testing!!!!";
        let data_b = b"File B content for swap testing!!!!";
        let (par2_set, _ids) =
            setup_par2_set_multi(&[(data_a, "file_a.rar"), (data_b, "file_b.rar")], 1024);
        fs::write(dir.path().join("file_a.rar"), data_b).unwrap();
        fs::write(dir.path().join("file_b.rar"), data_a).unwrap();
        for name in [".swap.file_a.rar.tmp", ".swap.file_b.rar.tmp"] {
            fs::write(dir.path().join(name), b"unrelated").unwrap();
        }

        let plan = scan_placement(dir.path(), &par2_set).unwrap();
        assert_eq!(apply_placement_plan(dir.path(), &plan).unwrap(), 2);
        assert_eq!(fs::read(dir.path().join("file_a.rar")).unwrap(), data_a);
        assert_eq!(fs::read(dir.path().join("file_b.rar")).unwrap(), data_b);
        for name in [".swap.file_a.rar.tmp", ".swap.file_b.rar.tmp"] {
            assert_eq!(fs::read(dir.path().join(name)).unwrap(), b"unrelated");
        }
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 4);
    }

    #[test]
    fn swap_apply_resolves() {
        let dir = TempDir::new().unwrap();
        let data_a = b"File A content for apply test!!!!!!";
        let data_b = b"File B content for apply test!!!!!!";

        let (par2_set, _ids) =
            setup_par2_set_multi(&[(data_a, "file_a.rar"), (data_b, "file_b.rar")], 1024);

        // Write swapped.
        fs::write(dir.path().join("file_a.rar"), data_b).unwrap();
        fs::write(dir.path().join("file_b.rar"), data_a).unwrap();

        let plan = scan_placement(dir.path(), &par2_set).unwrap();
        assert_eq!(plan.swaps.len(), 1);

        let moved = apply_placement_plan(dir.path(), &plan).unwrap();
        assert_eq!(moved, 2);

        // Verify files are now at correct paths.
        assert_eq!(fs::read(dir.path().join("file_a.rar")).unwrap(), data_a);
        assert_eq!(fs::read(dir.path().join("file_b.rar")).unwrap(), data_b);

        // Re-scan should show exact matches.
        let plan2 = scan_placement(dir.path(), &par2_set).unwrap();
        assert_eq!(plan2.exact.len(), 2);
        assert!(plan2.swaps.is_empty());
    }

    #[test]
    fn obfuscated_rename_detected() {
        let dir = TempDir::new().unwrap();
        let data = b"Content of the file for rename test";

        let (par2_set, _ids) = setup_par2_set_multi(&[(data, "correct_name.rar")], 1024);

        // Write with obfuscated name.
        fs::write(dir.path().join("abc123random.bin"), data).unwrap();

        let plan = scan_placement(dir.path(), &par2_set).unwrap();
        assert!(plan.exact.is_empty());
        assert!(plan.swaps.is_empty());
        assert_eq!(plan.renames.len(), 1);
        assert_eq!(plan.renames[0].current_name, "abc123random.bin");
        assert_eq!(plan.renames[0].correct_name, "correct_name.rar");
    }

    #[test]
    fn mixed_swap_and_obfuscated() {
        let dir = TempDir::new().unwrap();
        let data_a = b"Swap file A data for mixed test!!!!";
        let data_b = b"Swap file B data for mixed test!!!!";
        let data_c = b"Obfuscated file C for mixed test!!!";

        let (par2_set, _ids) = setup_par2_set_multi(
            &[
                (data_a, "vol_a.rar"),
                (data_b, "vol_b.rar"),
                (data_c, "vol_c.rar"),
            ],
            1024,
        );

        // A and B are swapped; C has an obfuscated name.
        fs::write(dir.path().join("vol_a.rar"), data_b).unwrap();
        fs::write(dir.path().join("vol_b.rar"), data_a).unwrap();
        fs::write(dir.path().join("random_xyz.bin"), data_c).unwrap();

        let plan = scan_placement(dir.path(), &par2_set).unwrap();
        assert_eq!(plan.swaps.len(), 1);
        assert_eq!(plan.renames.len(), 1);
        assert_eq!(plan.renames[0].correct_name, "vol_c.rar");
        assert!(plan.exact.is_empty());
    }

    #[test]
    fn full_md5_mismatch_rejected() {
        let dir = TempDir::new().unwrap();
        // Two files with the same first 16KB but different content after that.
        let data_real = vec![0xABu8; 32768];
        let mut data_fake = vec![0xABu8; 32768]; // same first 16k
        data_fake[16384] = 0xFF; // differ after 16k

        let (par2_set, _ids) = setup_par2_set_multi(&[(&data_real, "target.rar")], 1024);

        // Write the fake file at a wrong name: only a full MD5 can claim it.
        fs::write(dir.path().join("obfuscated.bin"), &data_fake).unwrap();

        let plan = scan_placement(dir.path(), &par2_set).unwrap();
        // Should NOT match because full MD5 differs.
        assert!(plan.renames.is_empty());
        assert!(plan.exact.is_empty());
        assert_eq!(plan.unresolved.len(), 1);
    }

    #[test]
    fn in_place_file_is_not_rehashed() {
        let dir = TempDir::new().unwrap();
        let data_real = vec![0xABu8; 32768];
        let mut data_damaged = data_real.clone();
        data_damaged[16384] = 0xFF; // damage past the 16k prefix

        let (par2_set, ids) = setup_par2_set_multi(&[(&data_real, "target.rar")], 1024);

        // Uncontested at its own name: reported in place without a full read,
        // damage and all. It is read at that path either way, and verification
        // is what settles its content.
        fs::write(dir.path().join("target.rar"), &data_damaged).unwrap();
        let plan = scan_placement(dir.path(), &par2_set).unwrap();
        assert_eq!(plan.exact, vec![ids[0]]);
        assert!(plan.unresolved.is_empty());
    }

    #[test]
    fn contested_in_place_file_is_settled_by_full_md5() {
        let dir = TempDir::new().unwrap();
        let data_real = vec![0xABu8; 32768];
        let mut data_damaged = data_real.clone();
        data_damaged[16384] = 0xFF;

        let (par2_set, ids) = setup_par2_set_multi(&[(&data_real, "target.rar")], 1024);

        // A damaged file holds the name while the real bytes sit elsewhere:
        // the name no longer earns the shortcut, and the full hash picks the
        // intact copy.
        fs::write(dir.path().join("target.rar"), &data_damaged).unwrap();
        fs::write(dir.path().join("obfuscated.bin"), &data_real).unwrap();
        let plan = scan_placement(dir.path(), &par2_set).unwrap();
        assert!(plan.exact.is_empty());
        assert!(plan.conflicts.is_empty());
        assert_eq!(plan.renames.len(), 1);
        assert_eq!(plan.renames[0].file_id, ids[0]);
        assert_eq!(plan.renames[0].current_name, "obfuscated.bin");
    }

    #[test]
    fn missing_file_is_unresolved() {
        let dir = TempDir::new().unwrap();
        let data = b"Some content that exists in PAR2 set";

        let (par2_set, _ids) = setup_par2_set_multi(&[(data, "missing.rar")], 1024);

        // Don't write any file.
        let plan = scan_placement(dir.path(), &par2_set).unwrap();
        assert_eq!(plan.unresolved.len(), 1);
        assert!(plan.exact.is_empty());
    }

    #[test]
    fn par2_files_skipped() {
        let dir = TempDir::new().unwrap();
        let data = b"This is actually rar data not par2!";

        let (par2_set, _ids) = setup_par2_set_multi(&[(data, "file.rar")], 1024);

        // Write the data with a .par2 extension — should be skipped.
        fs::write(dir.path().join("file.par2"), data).unwrap();

        let plan = scan_placement(dir.path(), &par2_set).unwrap();
        assert_eq!(plan.unresolved.len(), 1);
        assert!(plan.exact.is_empty());
    }

    #[test]
    fn generated_repair_artifacts_are_skipped() {
        let dir = TempDir::new().unwrap();
        let data = b"RAR data that was repaired from a backup";

        let (par2_set, _ids) = setup_par2_set_multi(&[(data, "archive.rar")], 1024);

        fs::write(dir.path().join("archive.rar"), data).unwrap();
        fs::write(dir.path().join("archive.rar.weaver-par2-backup.123"), data).unwrap();

        let plan = scan_placement(dir.path(), &par2_set).unwrap();
        assert_eq!(plan.exact.len(), 1);
        assert!(plan.conflicts.is_empty());
        assert!(plan.renames.is_empty());
    }
}
