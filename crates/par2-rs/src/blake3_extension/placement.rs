use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use crate::path::is_generated_par2_artifact_name;
use crate::placement::classify_matches;
use crate::repairer::read_exact_file_at;
use crate::{FileId, Par2FileSet, PlacementPlan, Result, VerifyOptions};

use super::verify::{check_cancel, file_digest, open_source};
use super::{Blake3Verifier, Digest, unavailable};

const PREFIX_BYTES: u64 = 16 * 1024;

/// Candidates whose open handle is kept from the prefix check to the
/// full-file confirmation. Later candidates are reopened by path.
const MAX_HELD_CANDIDATES: usize = 64;

/// Descriptions by `(16 KiB prefix digest, length)`: each one's id, name and
/// full-file digest.
type DescriptionLookup<'a> = HashMap<(Digest, u64), Vec<(FileId, &'a str, Digest)>>;

impl Blake3Verifier {
    /// Match files directly beneath `dir` to the set's descriptions by
    /// content, using the extension's BLAKE3 digests where the standard
    /// [`crate::scan_placement`] uses the descriptions' MD5 hashes. The plan
    /// has the same shape and is applied the same way.
    ///
    /// Only regular files are considered; symlinks are not followed. A file
    /// whose length matches no description is not opened. Otherwise it is a
    /// candidate for each description of its length whose 16 KiB prefix
    /// digest equals the BLAKE3 of its first 16 KiB. A candidate already at
    /// the one name it could have, with no other file competing for that
    /// description, is accepted without further reading: verification reads
    /// it in full anyway. Every other candidate is confirmed by its
    /// full-file digest. Two files confirmed for one description are a
    /// conflict. The first 64 candidates stay open from the prefix check to
    /// their confirmation; later ones are reopened by name if they need
    /// confirming, so the number of files held open is bounded.
    pub fn scan_placement(
        &self,
        set: &Par2FileSet,
        dir: &Path,
        options: &VerifyOptions,
    ) -> Result<PlacementPlan> {
        self.scan_placement_holding(set, dir, options, MAX_HELD_CANDIDATES)
    }

    /// [`Self::scan_placement`], keeping at most `max_held` candidates open
    /// between the two passes.
    pub(super) fn scan_placement_holding(
        &self,
        set: &Par2FileSet,
        dir: &Path,
        options: &VerifyOptions,
        max_held: usize,
    ) -> Result<PlacementPlan> {
        self.check_verification_options(set, options)?;
        let mut lookup: DescriptionLookup<'_> = HashMap::new();
        for id in &set.recovery_file_ids {
            let desc = &set.files[id];
            // An empty file matches nothing, as in the standard scan.
            if desc.length == 0 {
                continue;
            }
            let (full, prefix) = self
                .file_hashes(id)
                .ok_or_else(|| unavailable("missing file digest"))?;
            lookup.entry((prefix, desc.length)).or_default().push((
                *id,
                desc.filename.as_str(),
                full,
            ));
        }
        let lengths: HashSet<u64> = lookup.keys().map(|&(_, len)| len).collect();

        // Pass 1: length, then the 16 KiB prefix digest.
        let mut candidates = Vec::new();
        let mut claimants: HashMap<FileId, u32> = HashMap::new();
        for entry in fs::read_dir(dir)? {
            check_cancel(options)?;
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if name.to_ascii_lowercase().ends_with(".par2")
                || is_generated_par2_artifact_name(&name)
            {
                continue;
            }
            let len = entry.metadata()?.len();
            if !lengths.contains(&len) {
                continue;
            }
            let Some(file) = open_source(&entry.path())? else {
                continue;
            };
            let mut prefix = vec![0; len.min(PREFIX_BYTES) as usize];
            if read_exact_file_at(&file, &mut prefix, 0).is_err() {
                // Shortened since it was listed; it matches nothing now.
                continue;
            }
            let Some(targets) = lookup.get(&(*blake3::hash(&prefix).as_bytes(), len)) else {
                continue;
            };
            for (id, _, _) in targets {
                *claimants.entry(*id).or_default() += 1;
            }
            // Past the first few candidates, keep the path and reopen it if
            // it needs confirming, so a directory of look-alike files does
            // not exhaust descriptors.
            let held = (candidates.len() < max_held).then_some(file);
            candidates.push((name, held, len, targets));
        }

        // Pass 2: settle each candidate. Whole-file hashing is itself
        // parallel, so candidates are taken one at a time.
        let mut matches: HashMap<String, (FileId, String)> = HashMap::new();
        let mut match_counts: HashMap<FileId, u32> = HashMap::new();
        for (name, held, len, targets) in candidates {
            let settled = match targets.as_slice() {
                [(id, correct, _)] if *correct == name && claimants.get(id) == Some(&1) => {
                    Some((*id, *correct))
                }
                _ => {
                    let file = match held {
                        Some(file) => Some(file),
                        None => open_source(&dir.join(&name))?,
                    };
                    // A file gone since it was listed matches nothing now.
                    let Some(mut file) = file else {
                        continue;
                    };
                    let full = file_digest(&mut file, len, set.slice_size, options)?;
                    targets
                        .iter()
                        .find(|(_, _, digest)| *digest == full)
                        .map(|(id, correct, _)| (*id, *correct))
                }
            };
            if let Some((id, correct)) = settled {
                matches.insert(name, (id, correct.to_owned()));
                *match_counts.entry(id).or_default() += 1;
            }
        }
        Ok(classify_matches(set, matches, &match_counts))
    }
}
