//! What one [`RarArchive`](super::RarArchive) has written to disk, remembered
//! by path so that a later link member can be judged without asking the
//! file system.
//!
//! A path is held as one 64-bit keyed hash, so an entry costs the same
//! whatever the path's length. The keys are random per archive: an archive
//! cannot be built to collide.

use std::borrow::Cow;
use std::collections::HashSet;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::path::{Component, Path};

#[derive(Default)]
pub(super) struct WrittenOutputs {
    keys: RandomState,
    /// Names whose file this archive wrote, by exact path. A hard link to a
    /// file this archive wrote is one too. Only the files at these names take
    /// a hard-link member's mode.
    files: HashSet<u64>,
    /// Both names of every hard link made, by folded path: writing in place
    /// at either would also change the file under the other.
    shared: HashSet<u64>,
    /// Symlinks, by folded path.
    links: HashSet<u64>,
    /// Folded paths that a created symlink's target enters and then leaves
    /// through `..`. A symlink made at one of them later would change where
    /// that target leads.
    climbed: HashSet<u64>,
}

impl WrittenOutputs {
    /// Note a regular file written at `path` that no other name shares.
    pub(super) fn record_file(&mut self, path: &Path) {
        let key = self.keys.hash_one(path);
        self.files.insert(key);
        if !self.shared.is_empty()
            && let Some(key) = self.prefix_keys(path, cfg!(windows)).pop()
        {
            self.shared.remove(&key);
        }
    }

    /// Note, before it is made, a hard link at `out_path` to the file at
    /// `target_path`. A link that then fails leaves names marked as shared
    /// that are not, which costs a replacement where a truncation would do.
    pub(super) fn record_shared(&mut self, out_path: &Path, target_path: &Path) {
        for path in [out_path, target_path] {
            if let Some(key) = self.prefix_keys(path, cfg!(windows)).pop() {
                self.shared.insert(key);
            }
        }
    }

    /// Note a hard link made at `out_path`; `written` says whether this
    /// archive wrote the file it names.
    pub(super) fn record_hard_link(&mut self, out_path: &Path, written: bool) {
        let key = self.keys.hash_one(out_path);
        if written {
            self.files.insert(key);
        } else {
            self.files.remove(&key);
        }
    }

    /// Whether a hard link made here may give the file at `path` another
    /// name, so that it must be replaced rather than written in place.
    pub(super) fn is_shared(&self, path: &Path) -> bool {
        !self.shared.is_empty()
            && self
                .prefix_keys(path, cfg!(windows))
                .pop()
                .is_some_and(|key| self.shared.contains(&key))
    }

    pub(super) fn forget_file(&mut self, path: &Path) {
        let key = self.keys.hash_one(path);
        self.files.remove(&key);
    }

    pub(super) fn wrote_file(&self, path: &Path) -> bool {
        self.files.contains(&self.keys.hash_one(path))
    }

    /// Note that `out_path` and the directories `member_name` puts above it
    /// are not symlinks any more: the writers replace a symlink in their way.
    pub(super) fn record_replaced(&mut self, member_name: &str, out_path: &Path) {
        if self.links.is_empty() {
            return;
        }
        let depth = if !member_name.is_empty() && out_path.ends_with(member_name) {
            Path::new(member_name).components().count()
        } else {
            1
        };
        for key in self
            .prefix_keys(out_path, cfg!(windows))
            .iter()
            .rev()
            .take(depth)
        {
            self.links.remove(key);
        }
    }

    /// The paths a symlink at `out_path` to `target` enters and leaves again
    /// through `..`, or `None` when the link must be refused.
    ///
    /// The check on the target's text counts each `..` as one directory up
    /// from the last name. That does not hold when the name is a symlink, so
    /// a target may not climb out of one this archive created, and no symlink
    /// may be created where an earlier target climbs. A symlink the target
    /// passes without climbing afterwards is allowed: where it leads was
    /// checked when it was created.
    pub(super) fn climbed_by(
        &self,
        out_path: &Path,
        target: &str,
        windows: bool,
    ) -> Option<Vec<u64>> {
        let mut stack = self.prefix_keys(out_path, windows);
        if stack.pop().is_some_and(|key| self.climbed.contains(&key)) {
            return None;
        }
        let is_separator = |c: char| c == '/' || (windows && c == '\\');
        let parts: Vec<&str> = target.split(is_separator).collect();
        let last_climb = parts.iter().rposition(|part| *part == "..").unwrap_or(0);
        let mut climbed = Vec::new();
        for part in &parts[..last_climb] {
            match *part {
                "" | "." => {}
                ".." => {
                    stack.pop();
                }
                name => {
                    // `~` marks a generated short name, which can stand for a
                    // longer one that is a symlink.
                    if windows && name.contains('~') {
                        return None;
                    }
                    let key = self.child_key(stack.last().copied(), name, windows);
                    if self.links.contains(&key) {
                        return None;
                    }
                    stack.push(key);
                    climbed.push(key);
                }
            }
        }
        Some(climbed)
    }

    /// Note a symlink created at `out_path`, with the `climbed` paths
    /// [`climbed_by`](Self::climbed_by) gave for it.
    pub(super) fn record_link(&mut self, out_path: &Path, climbed: Vec<u64>) {
        if let Some(key) = self.prefix_keys(out_path, cfg!(windows)).pop() {
            self.links.insert(key);
        }
        self.climbed.extend(climbed);
    }

    /// The key of every prefix of `path`, shortest first.
    fn prefix_keys(&self, path: &Path, windows: bool) -> Vec<u64> {
        let mut keys: Vec<u64> = Vec::new();
        for component in path.components() {
            if component == Component::CurDir {
                continue;
            }
            let name = component.as_os_str().to_string_lossy();
            keys.push(self.child_key(keys.last().copied(), &name, windows));
        }
        keys
    }

    fn child_key(&self, parent: Option<u64>, name: &str, windows: bool) -> u64 {
        let name = fold_name(name, windows);
        self.keys.hash_one((parent.unwrap_or(0), &*name))
    }
}

/// One spelling for the names a file system may take for the same entry:
/// letter case, Unicode composition, code points some file systems ignore and,
/// on Windows, trailing dots and spaces and a stream suffix. Names that only
/// some file systems equate are equated on all of them, which can refuse a
/// symlink or replace a file instead of truncating it, but never the reverse.
fn fold_name(name: &str, windows: bool) -> Cow<'_, str> {
    use unicode_normalization::UnicodeNormalization;

    let name = if windows {
        name.split(':')
            .next()
            .unwrap_or(name)
            .trim_end_matches(['.', ' '])
    } else {
        name
    };
    if name.is_ascii() {
        return if name.bytes().any(|byte| byte.is_ascii_uppercase()) {
            Cow::Owned(name.to_ascii_lowercase())
        } else {
            Cow::Borrowed(name)
        };
    }
    let ignored = |c: &char| {
        matches!(c, '\u{200c}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
            | '\u{206a}'..='\u{206f}' | '\u{feff}')
    };
    Cow::Owned(
        name.nfd()
            .filter(|c| !ignored(c))
            .flat_map(char::to_uppercase)
            .flat_map(char::to_lowercase)
            .nfd()
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(outputs: &mut WrittenOutputs, path: &str, target: &str) -> bool {
        match outputs.climbed_by(Path::new(path), target, cfg!(windows)) {
            Some(climbed) => {
                outputs.record_link(Path::new(path), climbed);
                true
            }
            None => false,
        }
    }

    #[test]
    fn a_target_may_not_climb_out_of_a_created_symlink() {
        let mut outputs = WrittenOutputs::default();
        assert!(link(&mut outputs, "out/d/up", ".."));
        assert!(!link(&mut outputs, "out/d/x", "up/../secret"));
        assert!(!link(&mut outputs, "out/d/x", "./up//../secret"));
        assert!(!link(&mut outputs, "out/d/x", "UP/../secret"));
        assert!(!link(&mut outputs, "out/d/x", "up/more/../secret"));
        assert!(!link(&mut outputs, "out/e/x", "../d/up/../secret"));
        // No climb after the symlink, or none of its components a symlink.
        assert!(link(&mut outputs, "out/d/y", "up/file"));
        assert!(link(&mut outputs, "out/d/z", "real/../file"));
        assert!(link(&mut outputs, "out/e/w", "../d/file"));
    }

    #[test]
    fn a_symlink_may_not_be_made_where_an_earlier_target_climbs() {
        let mut outputs = WrittenOutputs::default();
        assert!(link(&mut outputs, "out/d/x", "a/b/../../secret"));
        assert!(!link(&mut outputs, "out/d/a", ".."));
        assert!(!link(&mut outputs, "out/d/a/b", "../.."));
        assert!(link(&mut outputs, "out/d/c", ".."));
    }

    #[test]
    fn a_replaced_symlink_no_longer_counts() {
        let mut outputs = WrittenOutputs::default();
        assert!(link(&mut outputs, "out/d", "real"));
        assert!(!link(&mut outputs, "out/x/y", "../d/../f"));
        outputs.record_replaced("d/file", Path::new("out/d/file"));
        assert!(link(&mut outputs, "out/x/y", "../d/../f"));
    }

    #[test]
    fn windows_spellings_of_a_created_symlink_are_recognised() {
        let mut outputs = WrittenOutputs::default();
        let up = Path::new("d/up");
        let climbed = outputs.climbed_by(up, "..", true).unwrap();
        outputs.record_link(up, climbed);
        for target in [
            "up\\..\\x",
            "up.\\..\\x",
            "Up \\../x",
            "up::$INDEX_ALLOCATION\\..\\x",
            "LONGNA~1\\..\\x",
        ] {
            assert!(
                outputs.climbed_by(Path::new("d/x"), target, true).is_none(),
                "{target}"
            );
        }
        // Elsewhere a backslash is part of the name.
        assert!(
            outputs
                .climbed_by(Path::new("d/x"), "up\\..\\x", false)
                .is_some()
        );
    }

    #[test]
    fn unicode_spellings_fold_together() {
        assert_eq!(
            fold_name("caf\u{e9}", false),
            fold_name("CAFE\u{301}", false)
        );
        assert_eq!(fold_name("up\u{200d}", false), fold_name("up", false));
        assert_ne!(fold_name("up", false), fold_name("down", false));
    }

    #[test]
    fn only_recorded_files_were_written() {
        let mut outputs = WrittenOutputs::default();
        outputs.record_file(Path::new("out/file"));
        assert!(outputs.wrote_file(Path::new("out/file")));
        assert!(!outputs.wrote_file(Path::new("out/other")));
        outputs.forget_file(Path::new("out/file"));
        assert!(!outputs.wrote_file(Path::new("out/file")));
    }

    #[test]
    fn both_names_of_a_hard_link_are_shared_until_rewritten() {
        let mut outputs = WrittenOutputs::default();
        let (link, target) = (Path::new("out/link"), Path::new("out/target"));
        assert!(!outputs.is_shared(link));
        outputs.record_shared(link, target);
        assert!(outputs.is_shared(link));
        assert!(outputs.is_shared(target));
        assert!(outputs.is_shared(Path::new("out/LINK")));
        assert!(!outputs.is_shared(Path::new("out/other")));
        outputs.record_file(link);
        assert!(!outputs.is_shared(link));
        assert!(outputs.is_shared(target));
    }

    #[test]
    fn a_hard_link_is_written_only_when_its_target_was() {
        let mut outputs = WrittenOutputs::default();
        let link = Path::new("out/link");
        outputs.record_hard_link(link, true);
        assert!(outputs.wrote_file(link));
        outputs.record_hard_link(link, false);
        assert!(!outputs.wrote_file(link));
    }
}
