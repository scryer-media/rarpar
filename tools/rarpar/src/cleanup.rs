use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::discovery::{Par2Set, RarSet, related_par2_sets};
use crate::error::RarparError;
use crate::password::PasswordResolver;
use rarpar::cli::Cli;

#[derive(Debug, Clone, Serialize)]
pub struct CleanupManifest {
    pub candidates: Vec<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CleanupResult {
    pub success: bool,
    pub permanent: bool,
    pub candidates: Vec<PathBuf>,
    pub message: String,
}

pub fn manifest_for_rar_set(rar: &RarSet, par2_sets: &[Par2Set]) -> CleanupManifest {
    let mut candidates = rar.source_paths();
    for par in related_par2_sets(rar, par2_sets) {
        candidates.extend(par.paths.clone());
    }
    candidates.sort();
    candidates.dedup();
    CleanupManifest { candidates }
}

pub fn add_par3_carriers(
    manifest: &mut CleanupManifest,
    rar: &RarSet,
    sets: &[crate::par3::Par3Set],
    working_dir: Option<&Path>,
) {
    let volumes: Vec<_> = rar
        .volumes
        .iter()
        .filter_map(|volume| volume.path.canonicalize().ok())
        .collect();
    let consumed = |set: &crate::par3::Par3Set| {
        set.metadata_complete
            && !set.protected_files.is_empty()
            && set.protected_files.iter().all(|name| {
                crate::par3::is_plain_member_name(name)
                    && working_dir
                        .unwrap_or(&set.base_dir)
                        .join(name)
                        .canonicalize()
                        .is_ok_and(|path| volumes.contains(&path))
            })
    };
    for set in sets.iter().filter(|set| consumed(set)) {
        for path in &set.paths {
            // One carrier can contain multiple sets. Preserve it if any of
            // those sets protects data outside this extracted archive.
            if sets
                .iter()
                .filter(|other| other.paths.contains(path))
                .all(consumed)
            {
                manifest.candidates.push(path.clone());
            }
        }
    }
    manifest.candidates.sort();
    manifest.candidates.dedup();
}

pub fn validate_extracted_outputs(
    rar: &RarSet,
    output_dir: &Path,
    passwords: &mut PasswordResolver,
) -> Result<(), RarparError> {
    crate::rar::with_password_retry(rar, passwords, |archive| {
        let tempdir = tempfile::tempdir()?;
        let members = archive.listed_member_infos();
        for listed in &members {
            let (index, member) = (listed.index, &listed.info);
            let output_path = output_dir.join(&member.name);
            let metadata = std::fs::symlink_metadata(&output_path).map_err(|error| {
                RarparError::Data(format!(
                    "expected extracted output {} is unavailable: {error}",
                    output_path.display()
                ))
            })?;

            if member.is_directory {
                if !metadata.is_dir() {
                    return Err(RarparError::Data(format!(
                        "expected extracted directory is not a directory: {}",
                        output_path.display()
                    )));
                }
                continue;
            }

            if member.is_symlink {
                if !metadata.file_type().is_symlink() {
                    return Err(RarparError::Data(format!(
                        "expected extracted symlink is not a symlink: {}",
                        output_path.display()
                    )));
                }
                if let Some(target) = &member.link_target {
                    let actual = std::fs::read_link(&output_path)?;
                    if actual != Path::new(target) {
                        return Err(RarparError::Data(format!(
                            "extracted symlink target mismatch for {}: expected {}, got {}",
                            output_path.display(),
                            target,
                            actual.display()
                        )));
                    }
                }
                continue;
            }

            if member.is_hardlink || member.is_file_copy {
                if !metadata.is_file() {
                    return Err(RarparError::Data(format!(
                        "expected extracted link/file-copy is not a regular file: {}",
                        output_path.display()
                    )));
                }
                continue;
            }

            if !metadata.is_file() {
                return Err(RarparError::Data(format!(
                    "expected extracted file is not a regular file: {}",
                    output_path.display()
                )));
            }
            if let Some(size) = member.unpacked_size
                && metadata.len() != size
            {
                return Err(RarparError::Data(format!(
                    "extracted file size mismatch for {}: expected {}, got {}",
                    output_path.display(),
                    size,
                    metadata.len()
                )));
            }

            let expected_path = tempdir.path().join(format!("member-{index}"));
            archive.by_index(index)?.unpack_to(&expected_path)?;
            if !files_equal(&expected_path, &output_path)? {
                return Err(RarparError::Data(format!(
                    "extracted file content mismatch for {}",
                    output_path.display()
                )));
            }
        }
        Ok(())
    })
}

pub fn delete_manifest(
    cli: &Cli,
    manifest: &CleanupManifest,
) -> Result<CleanupResult, RarparError> {
    if manifest.candidates.is_empty() {
        return Ok(CleanupResult {
            success: true,
            permanent: cli.permanent_delete,
            candidates: Vec::new(),
            message: "no cleanup candidates".to_string(),
        });
    }

    for path in &manifest.candidates {
        let metadata = std::fs::symlink_metadata(path).map_err(|error| {
            RarparError::Unsafe(format!(
                "cleanup candidate cannot be inspected before deletion: {} ({error})",
                path.display()
            ))
        })?;
        if !metadata.is_file() {
            return Err(RarparError::Unsafe(format!(
                "cleanup candidate is not a file: {}",
                path.display()
            )));
        }
    }

    if cli.dry_run {
        return Ok(CleanupResult {
            success: true,
            permanent: cli.permanent_delete,
            candidates: manifest.candidates.clone(),
            message: "dry-run: no files deleted".to_string(),
        });
    }

    if cli.permanent_delete {
        for path in &manifest.candidates {
            std::fs::remove_file(path)?;
        }
        return Ok(CleanupResult {
            success: true,
            permanent: true,
            candidates: manifest.candidates.clone(),
            message: "deleted source files permanently".to_string(),
        });
    }

    move_to_trash(&manifest.candidates)?;
    Ok(CleanupResult {
        success: true,
        permanent: false,
        candidates: manifest.candidates.clone(),
        message: "moved source files to trash".to_string(),
    })
}

fn files_equal(left: &Path, right: &Path) -> Result<bool, RarparError> {
    let mut left = File::open(left)?;
    let mut right = File::open(right)?;
    let mut left_buf = [0u8; 64 * 1024];
    let mut right_buf = [0u8; 64 * 1024];
    loop {
        // `read` may return short for either file independently; comparing
        // raw counts would call equal files unequal. Fill each side to the
        // same boundary first.
        let left_read = read_filled(&mut left, &mut left_buf)?;
        let right_read = read_filled(&mut right, &mut right_buf)?;
        if left_read != right_read {
            return Ok(false);
        }
        if left_read == 0 {
            return Ok(true);
        }
        if left_buf[..left_read] != right_buf[..right_read] {
            return Ok(false);
        }
    }
}

/// Read until `buf` is full or EOF; a short `read` is not EOF.
fn read_filled(file: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let read = file.read(&mut buf[filled..])?;
        if read == 0 {
            break;
        }
        filled += read;
    }
    Ok(filled)
}

fn move_to_trash(paths: &[PathBuf]) -> Result<(), RarparError> {
    let trash_dir = trash_dir().ok_or_else(|| {
        RarparError::Unsafe(
            "OS trash is unavailable; pass --permanent-delete to delete irreversibly".to_string(),
        )
    })?;
    std::fs::create_dir_all(&trash_dir).map_err(|error| {
        RarparError::Unsafe(format!(
            "OS trash is unavailable at {}: {error}",
            trash_dir.display()
        ))
    })?;

    move_into(&trash_dir, paths)
}

/// Moves `paths` into `trash_dir`, each under a name nothing there holds.
fn move_into(trash_dir: &Path, paths: &[PathBuf]) -> Result<(), RarparError> {
    let mut moves = Vec::with_capacity(paths.len());
    for source in paths {
        let name = source.file_name().ok_or_else(|| {
            RarparError::Unsafe(format!(
                "cleanup candidate has no file name: {}",
                source.display()
            ))
        })?;
        moves.push((source, name.to_string_lossy()));
    }
    for (source, name) in moves {
        let moved = move_to_free_name(trash_dir, source, &name).map_err(|error| {
            RarparError::Unsafe(format!(
                "failed to move {} to trash: {error}; no further files were moved",
                source.display()
            ))
        })?;
        if !moved {
            return Err(RarparError::Unsafe(format!(
                "could not allocate a unique trash path for {}",
                source.display()
            )));
        }
    }
    Ok(())
}

/// Moves `source` to the first free one of `name`, `name.1`, `name.2`, ... in
/// `trash_dir`, never replacing what holds a name; `false` when none is free.
fn move_to_free_name(trash_dir: &Path, source: &Path, name: &str) -> std::io::Result<bool> {
    for index in 0..10_000 {
        let dest = trash_dir.join(if index == 0 {
            name.to_string()
        } else {
            format!("{name}.{index}")
        });
        // A new link fails where a rename would replace.
        match std::fs::hard_link(source, &dest) {
            Ok(()) => {
                return match std::fs::remove_file(source) {
                    Ok(()) => Ok(true),
                    Err(error) => {
                        let _ = std::fs::remove_file(&dest);
                        Err(error)
                    }
                };
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            // The filesystem, or its rules for another user's file, allows no
            // hard link here: rename to a name that is free when looked at.
            Err(_) => match std::fs::symlink_metadata(&dest) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return std::fs::rename(source, &dest).map(|()| true);
                }
                Err(error) => return Err(error),
                Ok(_) => {}
            },
        }
    }
    Ok(false)
}

#[cfg(target_os = "macos")]
fn trash_dir() -> Option<PathBuf> {
    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".Trash"))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn trash_dir() -> Option<PathBuf> {
    std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share")))
        .map(|base| base.join("Trash/files"))
}

#[cfg(not(unix))]
fn trash_dir() -> Option<PathBuf> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_named_files_each_keep_their_own_place_in_the_trash() {
        let dir = tempfile::tempdir().unwrap();
        let trash = dir.path().join("trash");
        std::fs::create_dir(&trash).unwrap();
        std::fs::write(trash.join("set.rar"), b"earlier").unwrap();
        let mut sources = Vec::new();
        for name in ["a", "b", "c"] {
            let folder = dir.path().join(name);
            std::fs::create_dir(&folder).unwrap();
            let source = folder.join("set.rar");
            std::fs::write(&source, name).unwrap();
            sources.push(source);
        }
        move_into(&trash, &sources).unwrap();
        for (name, bytes) in [
            ("set.rar", "earlier"),
            ("set.rar.1", "a"),
            ("set.rar.2", "b"),
            ("set.rar.3", "c"),
        ] {
            assert_eq!(std::fs::read(trash.join(name)).unwrap(), bytes.as_bytes());
        }
        assert!(sources.iter().all(|source| !source.exists()));
    }

    #[cfg(unix)]
    #[test]
    fn a_dangling_link_in_the_trash_is_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let trash = dir.path().join("trash");
        std::fs::create_dir(&trash).unwrap();
        std::os::unix::fs::symlink("nowhere", trash.join("set.rar")).unwrap();
        let source = dir.path().join("set.rar");
        std::fs::write(&source, b"bytes").unwrap();
        move_into(&trash, &[source]).unwrap();
        assert!(trash.join("set.rar").is_symlink());
        assert_eq!(std::fs::read(trash.join("set.rar.1")).unwrap(), b"bytes");
    }
}
