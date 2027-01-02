//! Path sanitization for archive member names.
//!
//! Prevents path traversal attacks by stripping dangerous components
//! from file paths extracted from RAR archives. On Windows every component of
//! a member name is also made one plain file name: a character Windows forbids
//! (a colon included) and a trailing dot or space become `_`, and a name the
//! running Windows version would open as a device gets a leading `_`. That is
//! `NUL` on every version, and `aux.txt` only before Windows 11.

use std::borrow::Cow;

use crate::types::{ArchiveFormat, HostOs};
use unicode_normalization::UnicodeNormalization;

/// Sanitize a file path from an archive to prevent path traversal.
///
/// - Strip leading `/` and `\`
/// - Cut to the suffix after the last `../` or `..\` traversal
/// - Strip Windows drive letters (e.g., `C:`)
/// - Strip leading dot/slash prefixes
/// - Truncate at the first null byte
/// - Convert backslashes to forward slashes
pub fn sanitize_path(raw: &str) -> String {
    let cleaned = raw.split_once('\0').map_or(raw, |(prefix, _)| prefix);

    // Convert backslashes to forward slashes.
    let normalized = cleaned.replace('\\', "/");

    let start = convert_path_start(&normalized, true);
    normalized[start..].to_string()
}

/// Sanitize the target a hard link or file copy names: the path of another
/// member. On Windows its components are rewritten as that member's own were,
/// so that the target is found under the name it was extracted to.
pub fn sanitize_file_redirection_path(raw: &str) -> String {
    sanitize_file_redirection_path_with(raw, cfg!(windows), &is_read_as_itself)
}

/// [`sanitize_file_redirection_path`] for Windows or any other host.
/// `read_as_itself` says which components Windows reads as a file of that name.
fn sanitize_file_redirection_path_with(
    raw: &str,
    target_is_windows: bool,
    read_as_itself: &dyn Fn(&str) -> bool,
) -> String {
    let cleaned = raw.split_once('\0').map_or(raw, |(prefix, _)| prefix);
    let normalized = cleaned.replace('\\', "/");

    let start = convert_path_start(&normalized, target_is_windows);
    if target_is_windows {
        make_windows_member_name_compatible(&normalized[start..], read_as_itself)
    } else {
        normalized[start..].to_string()
    }
}

pub(crate) fn sanitize_member_path(format: ArchiveFormat, host_os: HostOs, raw: &str) -> String {
    sanitize_member_path_with(format, host_os, raw, cfg!(windows), &is_read_as_itself)
}

/// [`sanitize_member_path`] for Windows or any other host, with
/// `read_as_itself` as in [`sanitize_file_redirection_path_with`].
fn sanitize_member_path_with(
    format: ArchiveFormat,
    host_os: HostOs,
    raw: &str,
    target_is_windows: bool,
    read_as_itself: &dyn Fn(&str) -> bool,
) -> String {
    let cleaned = raw.split_once('\0').map_or(raw, |(prefix, _)| prefix);
    let converted = match format {
        ArchiveFormat::Rar5 if target_is_windows || matches!(host_os, HostOs::Windows) => {
            Cow::Owned(cleaned.replace('\\', "_"))
        }
        ArchiveFormat::Rar4 | ArchiveFormat::Rar14 if cleaned.contains('\\') => {
            Cow::Owned(cleaned.replace('\\', "/"))
        }
        _ => Cow::Borrowed(cleaned),
    };

    let start = convert_path_start(&converted, target_is_windows);
    let mut sanitized = converted[start..].to_string();
    if target_is_windows {
        sanitized = sanitized.replace(':', "_");
        if matches!(host_os, HostOs::Unix | HostOs::Darwin) {
            sanitized = sanitized.nfc().collect();
        }
        sanitized = make_windows_member_name_compatible(&sanitized, read_as_itself);
    }
    sanitized
}

fn make_windows_member_name_compatible(
    path: &str,
    read_as_itself: &dyn Fn(&str) -> bool,
) -> String {
    let mut converted = String::with_capacity(path.len());
    for (idx, component) in path.split('/').enumerate() {
        if idx != 0 {
            converted.push('/');
        }
        converted.push_str(&make_windows_component_compatible(
            component,
            read_as_itself,
        ));
    }
    converted
}

fn make_windows_component_compatible(
    component: &str,
    read_as_itself: &dyn Fn(&str) -> bool,
) -> String {
    let mut converted: String = component
        .chars()
        .map(|ch| {
            if ch < '\u{20}' || matches!(ch, '?' | '*' | '<' | '>' | '|' | '"' | ':') {
                '_'
            } else {
                ch
            }
        })
        .collect();

    if !matches!(converted.as_str(), "." | "..")
        && converted.ends_with(['.', ' '])
        && let Some((idx, _)) = converted.char_indices().next_back()
    {
        converted.replace_range(idx.., "_");
    }

    if !matches!(converted.as_str(), "" | "." | "..") && !read_as_itself(&converted) {
        converted.insert(0, '_');
    }

    converted
}

#[cfg(any(unix, test))]
pub(crate) fn make_unix_windows_share_member_name_compatible(path: &str) -> String {
    let mut converted = String::with_capacity(path.len());
    let mut parts = path.split('/').peekable();
    while let Some(component) = parts.next() {
        let has_following_separator = parts.peek().is_some();
        converted.push_str(&make_unix_windows_share_component_compatible(
            component,
            has_following_separator,
        ));
        if has_following_separator {
            converted.push('/');
        }
    }
    converted
}

#[cfg(any(unix, test))]
fn make_unix_windows_share_component_compatible(
    component: &str,
    has_following_separator: bool,
) -> String {
    let mut converted: String = component
        .chars()
        .map(|ch| {
            if ch < '\u{20}' || matches!(ch, '?' | '*' | '<' | '>' | '|' | '"' | ':') {
                '_'
            } else {
                ch
            }
        })
        .collect();

    if has_following_separator
        && !matches!(converted.as_str(), "." | "..")
        && converted.ends_with(['.', ' '])
        && let Some((idx, _)) = converted.char_indices().next_back()
    {
        converted.replace_range(idx.., "_");
    }

    converted
}

/// Whether Windows reads `component` as a file of exactly that name, by asking
/// it to resolve two paths. Which names are devices differs between Windows
/// versions, so there is no list here.
///
/// - The component inside a folder has to come back unchanged. A trailing dot
///   or space is dropped, and a device name can come back as `\\.\NAME`.
/// - The component alone must not come back as a `\\.\` device path. A version
///   may keep a device name for the bare name only, and a name that is a device
///   anywhere is not an ordinary file name.
///
/// The paths are only parsed: neither the drive nor the folder has to exist.
#[cfg(windows)]
fn is_read_as_itself(component: &str) -> bool {
    let inside = format!(r"C:\x\{component}");
    std::path::absolute(&inside)
        .is_ok_and(|resolved| resolved.as_os_str() == std::ffi::OsStr::new(&inside))
        && std::path::absolute(component)
            .is_ok_and(|resolved| !resolved.to_string_lossy().starts_with(r"\\.\"))
}

/// Other hosts open every name as written.
#[cfg(not(windows))]
fn is_read_as_itself(_component: &str) -> bool {
    true
}

fn convert_path_start(path: &str, strip_drive_specs: bool) -> usize {
    let bytes = path.as_bytes();
    let mut dest_pos = 0usize;

    // If a path contains /../ or ends with /.., keep only the suffix after the
    // last such traversal sequence.
    for i in 0..bytes.len() {
        if bytes[i] == b'/'
            && i + 2 < bytes.len()
            && bytes[i + 1] == b'.'
            && bytes[i + 2] == b'.'
            && (i + 3 == bytes.len() || bytes[i + 3] == b'/')
        {
            dest_pos = if i + 3 == bytes.len() { i + 3 } else { i + 4 };
        }
    }

    // Then repeatedly strip leading drive specs, UNC roots, and dot/slash
    // prefixes from that suffix.
    while dest_pos < bytes.len() {
        let mut i = dest_pos;

        if strip_drive_specs && i + 1 < bytes.len() && bytes[i + 1] == b':' {
            i += 2;
        }

        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            let mut slash_count = 0u32;
            for (j, byte) in bytes.iter().enumerate().skip(i + 2) {
                if *byte == b'/' {
                    slash_count += 1;
                    if slash_count == 2 {
                        i = j + 1;
                        break;
                    }
                }
            }
        }

        for (j, byte) in bytes.iter().enumerate().skip(i) {
            if *byte == b'/' {
                i = j + 1;
            } else if *byte != b'.' {
                break;
            }
        }

        if i == dest_pos {
            break;
        }
        dest_pos = i;
    }

    dest_pos
}

/// Validate that a symlink or hardlink target is safe.
///
/// Returns `true` if the target path does not escape the extraction root.
/// A target is unsafe if it contains enough `..` components to traverse above
/// the member's directory, contains absolute paths, or has drive letters.
///
/// `member_path` is the sanitized path of the symlink member itself.
/// `target` is the raw link target from the archive.
pub fn is_safe_link_target(member_path: &str, target: &str) -> bool {
    is_safe_link_target_inner(member_path, target, false, true, true, true)
}

pub(crate) fn is_safe_symlink_target_for_member(
    member_path: &str,
    raw_member_path: &str,
    target: &str,
    allow_windows_drive_relative: bool,
) -> bool {
    is_safe_link_target_inner(
        member_path,
        target,
        allow_windows_drive_relative,
        true,
        true,
        true,
    ) && is_safe_link_target_inner(
        raw_member_path,
        target,
        allow_windows_drive_relative,
        true,
        true,
        true,
    )
}

pub(crate) fn is_safe_symlink_target_for_archive_member(
    format: ArchiveFormat,
    member_path: &str,
    raw_member_path: &str,
    target: &str,
) -> bool {
    is_safe_symlink_target_for_archive_member_on_host(
        format,
        member_path,
        raw_member_path,
        target,
        cfg!(windows),
    )
}

/// `windows_host` says whether the link is created on Windows. There a
/// symlink or junction target starting with a drive letter (`C:..\x`,
/// `c:foo`) resolves against that drive's current directory, outside the
/// output, and is refused, as RAR refuses it. On Unix the same string is a
/// relative path (`C:..` is a file name) and is accepted, as RAR accepts it.
/// Hard links and file copies resolve beneath the root and accept it on
/// every host. Windows also takes a backslash in the target for a separator,
/// whichever kind of link the archive recorded; elsewhere it is an ordinary
/// character of a name.
fn is_safe_symlink_target_for_archive_member_on_host(
    format: ArchiveFormat,
    member_path: &str,
    raw_member_path: &str,
    target: &str,
    windows_host: bool,
) -> bool {
    let raw_member_backslash_is_separator = !matches!(format, ArchiveFormat::Rar5);
    let allow_drive_relative = !windows_host;
    is_safe_link_target_inner(
        member_path,
        target,
        allow_drive_relative,
        false,
        windows_host,
        false,
    ) && is_safe_link_target_inner(
        raw_member_path,
        target,
        allow_drive_relative,
        raw_member_backslash_is_separator,
        windows_host,
        false,
    )
}

fn is_safe_link_target_inner(
    member_path: &str,
    target: &str,
    allow_windows_drive_relative: bool,
    member_backslash_is_separator: bool,
    target_backslash_is_separator: bool,
    member_windows_drive_is_root: bool,
) -> bool {
    let member_path =
        normalize_backslash_for_path_check(member_path, member_backslash_is_separator);
    if is_full_root_path(&member_path, member_windows_drive_is_root) {
        return false;
    }

    // Reject absolute paths.
    let target = normalize_backslash_for_path_check(target, target_backslash_is_separator);
    if target.starts_with('/') {
        return false;
    }

    // Reject drive letters.
    let bytes = target.as_bytes();
    if !allow_windows_drive_relative
        && bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
    {
        return false;
    }

    // Reject null bytes.
    if target.contains('\0') {
        return false;
    }

    target_parent_traversal_count(&target) <= allowed_link_source_depth(&member_path)
}

fn normalize_backslash_for_path_check(path: &str, backslash_is_separator: bool) -> String {
    if backslash_is_separator {
        path.replace('\\', "/")
    } else {
        path.to_string()
    }
}

fn is_full_root_path(path: &str, windows_drive_is_root: bool) -> bool {
    path.starts_with('/')
        || (windows_drive_is_root
            && path.len() >= 2
            && path.as_bytes()[0].is_ascii_alphabetic()
            && path.as_bytes()[1] == b':')
}

/// How many `..` a link member at `member_path` may climb: one per
/// directory it sits in. A doubled separator (`a//b/link`) grants none: the
/// OS reads it as one separator, so counting each `/` would allow one `..`
/// more than the real depth. RAR does the same rather than collapse the
/// separators, which the member name keeps as written.
fn allowed_link_source_depth(member_path: &str) -> usize {
    let bytes = member_path.as_bytes();
    let mut depth = 0i32;
    for i in 0..bytes.len() {
        if bytes[i] != b'/' {
            continue;
        }
        if bytes.get(i + 1) == Some(&b'/') {
            return 0;
        }
        let dot = i + 1 < bytes.len()
            && bytes[i + 1] == b'.'
            && (i + 2 == bytes.len() || bytes[i + 2] == b'/');
        let dot2 = i + 2 < bytes.len()
            && bytes[i + 1] == b'.'
            && bytes[i + 2] == b'.'
            && (i + 3 == bytes.len() || bytes[i + 3] == b'/');
        if dot2 {
            depth -= 1;
        } else if !dot {
            depth += 1;
        }
    }
    depth.max(0) as usize
}

fn target_parent_traversal_count(target: &str) -> usize {
    target
        .split('/')
        .filter(|component| *component == "..")
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_path_unchanged() {
        assert_eq!(sanitize_path("foo/bar/baz.txt"), "foo/bar/baz.txt");
    }

    #[test]
    fn already_clean_path_unchanged() {
        assert_eq!(
            sanitize_path("documents/report.pdf"),
            "documents/report.pdf"
        );
    }

    #[test]
    fn leading_slash_stripped() {
        assert_eq!(sanitize_path("/etc/passwd"), "etc/passwd");
    }

    #[test]
    fn leading_backslash_stripped() {
        assert_eq!(
            sanitize_path("\\Windows\\system32\\cmd.exe"),
            "Windows/system32/cmd.exe"
        );
    }

    #[test]
    fn dot_dot_slash_cuts_to_suffix_like_rar_behavior() {
        assert_eq!(sanitize_path("foo/../bar.txt"), "bar.txt");
    }

    #[test]
    fn dot_dot_backslash_cuts_to_suffix_like_rar_behavior() {
        assert_eq!(sanitize_path("foo\\..\\bar.txt"), "bar.txt");
    }

    #[test]
    fn traversal_etc_passwd() {
        assert_eq!(sanitize_path("../../etc/passwd"), "etc/passwd");
    }

    #[test]
    fn windows_drive_letter_stripped() {
        assert_eq!(sanitize_path("C:\\Windows\\file.txt"), "Windows/file.txt");
    }

    #[test]
    fn lowercase_drive_letter_stripped() {
        assert_eq!(sanitize_path("c:/users/file.txt"), "users/file.txt");
    }

    #[cfg(not(windows))]
    #[test]
    fn file_redirection_drive_prefix_is_relative_like_rar_behavior_on_unix() {
        assert_eq!(
            sanitize_file_redirection_path("C:\\dir\\source.txt"),
            "C:/dir/source.txt"
        );
    }

    #[cfg(windows)]
    #[test]
    fn file_redirection_drive_prefix_is_stripped_like_rar_behavior_on_windows() {
        assert_eq!(
            sanitize_file_redirection_path("C:\\dir\\source.txt"),
            "dir/source.txt"
        );
    }

    #[test]
    fn file_redirection_still_strips_roots_and_traversal() {
        assert_eq!(
            sanitize_file_redirection_path("//server/share/dir/source.txt"),
            "dir/source.txt"
        );
        assert_eq!(
            sanitize_file_redirection_path("a/../dir/source.txt"),
            "dir/source.txt"
        );
    }

    #[test]
    fn null_byte_truncates_like_rar_behavior() {
        assert_eq!(sanitize_path("foo\0bar.txt"), "foo");
    }

    #[test]
    fn dot_slash_collapsed() {
        assert_eq!(sanitize_path("./foo"), "foo");
    }

    #[test]
    fn internal_multiple_slashes_preserved_like_rar_behavior() {
        assert_eq!(sanitize_path("foo///bar//baz.txt"), "foo///bar//baz.txt");
    }

    #[test]
    fn mixed_separators_normalized() {
        assert_eq!(
            sanitize_path("foo\\bar/baz\\qux.txt"),
            "foo/bar/baz/qux.txt"
        );
    }

    #[test]
    fn empty_string_stays_empty() {
        assert_eq!(sanitize_path(""), "");
    }

    #[test]
    fn only_traversal_components() {
        assert_eq!(sanitize_path("../../../.."), "");
    }

    #[test]
    fn drive_letter_mid_path_kept() {
        // A drive-letter-like component in the middle is NOT stripped.
        assert_eq!(sanitize_path("foo/C:/bar.txt"), "foo/C:/bar.txt");
    }

    #[test]
    fn multiple_leading_slashes() {
        assert_eq!(sanitize_path("///foo/bar"), "bar");
    }

    #[test]
    fn complex_traversal() {
        assert_eq!(sanitize_path("/../.././foo/../bar/./baz"), "bar/./baz");
    }

    #[test]
    fn repeated_internal_traversal_uses_last_suffix_like_rar_behavior() {
        assert_eq!(sanitize_path("foo/../../bar/baz.txt"), "bar/baz.txt");
        assert_eq!(sanitize_path("a/../b/../c.txt"), "c.txt");
    }

    #[test]
    fn internal_dot_components_preserved_like_rar_behavior() {
        assert_eq!(sanitize_path("foo/./bar.txt"), "foo/./bar.txt");
    }

    #[test]
    fn trailing_internal_traversal_removes_everything_like_rar_behavior() {
        assert_eq!(sanitize_path("foo/bar/.."), "");
    }

    #[test]
    fn unc_prefix_stripped_like_rar_behavior() {
        assert_eq!(sanitize_path("//server/share/dir/file.txt"), "dir/file.txt");
    }

    #[test]
    fn rar5_windows_member_backslash_becomes_underscore_like_rar_behavior_on_unix() {
        assert_eq!(
            sanitize_member_path(ArchiveFormat::Rar5, HostOs::Windows, "dir\\file.txt"),
            "dir_file.txt"
        );
    }

    #[test]
    fn windows_member_names_replace_colon_to_avoid_ntfs_streams_like_rar_behavior() {
        assert_eq!(
            sanitize_member_path_for_target(
                ArchiveFormat::Rar5,
                HostOs::Unix,
                "dir:name/file.txt",
                true
            ),
            "dir_name/file.txt"
        );
        assert_eq!(
            sanitize_member_path_for_target(
                ArchiveFormat::Rar5,
                HostOs::Darwin,
                "dir\\literal.txt",
                true
            ),
            "dir_literal.txt"
        );
    }

    #[test]
    fn windows_member_names_precompose_unix_origin_unicode_like_rar_behavior() {
        assert_eq!(
            sanitize_member_path_for_target(
                ArchiveFormat::Rar5,
                HostOs::Unix,
                "Cafe\u{301}/resume\u{301}.txt",
                true,
            ),
            "Caf\u{e9}/resum\u{e9}.txt"
        );
        assert_eq!(
            sanitize_member_path_for_target(
                ArchiveFormat::Rar5,
                HostOs::Darwin,
                "A\u{30a}.txt",
                true,
            ),
            "\u{c5}.txt"
        );
    }

    #[test]
    fn windows_member_names_do_not_precompose_windows_origin_unicode_like_rar_behavior() {
        assert_eq!(
            sanitize_member_path_for_target(
                ArchiveFormat::Rar5,
                HostOs::Windows,
                "Cafe\u{301}.txt",
                true,
            ),
            "Cafe\u{301}.txt"
        );
    }

    #[test]
    fn windows_member_names_replace_incompatible_chars_like_rar_behavior_fallback() {
        assert_eq!(
            sanitize_member_path_for_target(
                ArchiveFormat::Rar5,
                HostOs::Unix,
                "bad?name*/a<b>|c\"d\u{1f}.txt",
                true,
            ),
            "bad_name_/a_b__c_d_.txt"
        );
    }

    #[test]
    fn windows_member_names_replace_trailing_dot_or_space_like_rar_behavior() {
        assert_eq!(
            sanitize_member_path_for_target(
                ArchiveFormat::Rar5,
                HostOs::Unix,
                "dir./file .txt/trailing./space ",
                true,
            ),
            "dir_/file .txt/trailing_/space_"
        );
        assert_eq!(
            sanitize_member_path_for_target(ArchiveFormat::Rar5, HostOs::Unix, "././file", true,),
            "file"
        );
        assert_eq!(
            make_windows_member_name_compatible("./../still", &before_windows_11),
            "./../still"
        );
    }

    #[test]
    fn unix_windows_share_retry_name_matches_rar_behavior_make_name_usable_subset() {
        assert_eq!(
            make_unix_windows_share_member_name_compatible("bad:name/dir./file?.txt"),
            "bad_name/dir_/file_.txt"
        );
        assert_eq!(
            make_unix_windows_share_member_name_compatible("./../final. "),
            "./../final. "
        );
        assert_eq!(
            make_unix_windows_share_member_name_compatible("double//bad|name"),
            "double//bad_name"
        );
    }

    /// What the system reads as itself before Windows 11: no device name, with
    /// or without an extension, and nothing ending in a dot or a space.
    fn before_windows_11(component: &str) -> bool {
        let stem = component.split('.').next().unwrap_or(component);
        on_windows_11(component) && !is_device(stem.trim_end_matches(' '))
    }

    /// The same on Windows 11, where a device name with an extension is an
    /// ordinary file.
    fn on_windows_11(component: &str) -> bool {
        !component.ends_with(['.', ' ']) && !is_device(component)
    }

    fn is_device(name: &str) -> bool {
        let upper = name.to_uppercase();
        ["CON", "PRN", "AUX", "NUL"].contains(&upper.as_str())
            || ["COM", "LPT"].iter().any(|port| {
                upper.strip_prefix(port).is_some_and(|number| {
                    let mut digits = number.chars();
                    matches!(
                        digits.next(),
                        Some('0'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}')
                    ) && digits.next().is_none()
                })
            })
    }

    fn sanitize_member_path_for_target(
        format: ArchiveFormat,
        host_os: HostOs,
        raw: &str,
        target_is_windows: bool,
    ) -> String {
        sanitize_member_path_with(format, host_os, raw, target_is_windows, &before_windows_11)
    }

    #[test]
    fn windows_member_names_prefix_pure_reserved_devices_like_rar_behavior() {
        for read_as_itself in [before_windows_11, on_windows_11] {
            for (name, expected) in [
                ("aux/COM1/Lpt9", "_aux/_COM1/_Lpt9"),
                ("NUL", "_NUL"),
                ("COM\u{b9}", "_COM\u{b9}"),
            ] {
                assert_eq!(
                    sanitize_member_path_with(
                        ArchiveFormat::Rar5,
                        HostOs::Unix,
                        name,
                        true,
                        &read_as_itself
                    ),
                    expected
                );
            }
        }
    }

    /// RAR prefixes a device name with an extension before Windows 11 and
    /// leaves it alone from there on.
    #[test]
    fn windows_member_names_prefix_devices_with_extensions_only_where_they_are_devices() {
        for (name, before_11) in [
            ("aux.txt", "_aux.txt"),
            ("CON.txt", "_CON.txt"),
            ("nul.tar.gz", "_nul.tar.gz"),
            ("aux .txt", "_aux .txt"),
            ("com\u{b2}.txt", "_com\u{b2}.txt"),
            ("dir/nul.d/lpt1.txt", "dir/_nul.d/_lpt1.txt"),
        ] {
            for format in [ArchiveFormat::Rar4, ArchiveFormat::Rar5] {
                for host in [HostOs::Unix, HostOs::Windows] {
                    let sanitize = |windows, read_as_itself: &dyn Fn(&str) -> bool| {
                        sanitize_member_path_with(format, host, name, windows, read_as_itself)
                    };
                    assert_eq!(sanitize(true, &before_windows_11), before_11);
                    assert_eq!(sanitize(true, &on_windows_11), name);
                    assert_eq!(sanitize(false, &before_windows_11), name);
                }
            }
        }
    }

    #[test]
    fn windows_member_names_read_as_themselves_or_already_rewritten_get_no_prefix() {
        for read_as_itself in [before_windows_11, on_windows_11] {
            for (name, expected) in [
                ("console.txt", "console.txt"),
                ("COM10", "COM10"),
                ("a.con", "a.con"),
                (".nul", ".nul"),
                ("\u{672c}\u{672c}", "\u{672c}\u{672c}"),
                ("a//b/./c", "a//b/./c"),
                // The fixed rewrites come first and leave ordinary names.
                ("notes.", "notes_"),
                ("nul ", "nul_"),
                ("nul:x", "nul_x"),
            ] {
                assert_eq!(
                    sanitize_member_path_with(
                        ArchiveFormat::Rar5,
                        HostOs::Unix,
                        name,
                        true,
                        &read_as_itself
                    ),
                    expected
                );
            }
        }
    }

    /// A hard link or file copy finds its target under the name the target
    /// member was extracted to.
    #[test]
    fn windows_redirection_targets_are_rewritten_as_member_names_are() {
        for name in [
            "dir/aux.txt",
            "nul",
            "a:b/c?.txt",
            "dir./file.txt",
            "plain/x",
        ] {
            for read_as_itself in [before_windows_11, on_windows_11] {
                assert_eq!(
                    sanitize_file_redirection_path_with(name, true, &read_as_itself),
                    sanitize_member_path_with(
                        ArchiveFormat::Rar5,
                        HostOs::Windows,
                        name,
                        true,
                        &read_as_itself
                    )
                );
                assert_eq!(
                    sanitize_file_redirection_path_with(name, false, &read_as_itself),
                    name
                );
            }
        }
    }

    /// Only what holds on every Windows version. `aux.txt` is left out because
    /// it is the device before Windows 11 and an ordinary file from there on.
    #[cfg(windows)]
    #[test]
    fn the_system_says_which_names_it_reads_as_themselves() {
        for name in ["NUL", "COM1", "notes.", "notes "] {
            assert!(!is_read_as_itself(name), "{name:?}");
        }
        for name in ["console.txt", "COM10", "a.b"] {
            assert!(is_read_as_itself(name), "{name:?}");
        }
    }

    #[test]
    fn windows_member_drive_prefix_is_stripped_before_colon_replacement() {
        assert_eq!(
            sanitize_member_path_for_target(
                ArchiveFormat::Rar5,
                HostOs::Windows,
                "C:/dir/file.txt",
                true
            ),
            "dir/file.txt"
        );
        assert_eq!(
            sanitize_member_path_for_target(
                ArchiveFormat::Rar4,
                HostOs::Windows,
                "C:\\dir\\file.txt",
                true
            ),
            "dir/file.txt"
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn member_drive_prefix_is_relative_like_rar_behavior_on_unix() {
        assert_eq!(
            sanitize_member_path(ArchiveFormat::Rar5, HostOs::Windows, "C:/dir/file.txt"),
            "C:/dir/file.txt"
        );
        assert_eq!(
            sanitize_member_path(ArchiveFormat::Rar4, HostOs::Windows, "C:\\dir\\file.txt"),
            "C:/dir/file.txt"
        );
    }

    #[cfg(windows)]
    #[test]
    fn member_drive_prefix_is_stripped_like_rar_behavior_on_windows() {
        assert_eq!(
            sanitize_member_path(ArchiveFormat::Rar5, HostOs::Windows, "C:/dir/file.txt"),
            "dir/file.txt"
        );
        assert_eq!(
            sanitize_member_path(ArchiveFormat::Rar4, HostOs::Windows, "C:\\dir\\file.txt"),
            "dir/file.txt"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rar5_unix_member_backslash_remains_literal_like_rar_behavior_on_unix() {
        assert_eq!(
            sanitize_member_path(ArchiveFormat::Rar5, HostOs::Unix, "dir\\file.txt"),
            "dir\\file.txt"
        );
        assert_eq!(
            sanitize_member_path(ArchiveFormat::Rar5, HostOs::Darwin, "dir\\file.txt"),
            "dir\\file.txt"
        );
    }

    #[test]
    fn rar4_member_backslash_remains_path_separator_like_rar_behavior() {
        assert_eq!(
            sanitize_member_path(ArchiveFormat::Rar4, HostOs::Unix, "dir\\file.txt"),
            "dir/file.txt"
        );
        assert_eq!(
            sanitize_member_path(ArchiveFormat::Rar4, HostOs::Windows, "dir\\file.txt"),
            "dir/file.txt"
        );
    }

    #[test]
    fn rar5_windows_slash_traversal_still_cuts_after_backslash_conversion() {
        assert_eq!(
            sanitize_member_path(ArchiveFormat::Rar5, HostOs::Windows, "a/../b\\c.txt"),
            "b_c.txt"
        );
    }

    // Link target validation tests

    #[test]
    fn safe_relative_link() {
        assert!(is_safe_link_target("dir/link", "target.txt"));
    }

    #[test]
    fn safe_sibling_link() {
        assert!(is_safe_link_target("dir/link", "../other/file.txt"));
    }

    #[test]
    fn unsafe_absolute_link() {
        assert!(!is_safe_link_target("dir/link", "/etc/passwd"));
    }

    #[test]
    fn unsafe_traversal_link() {
        // dir/link -> ../../escape — goes above root
        assert!(!is_safe_link_target("dir/link", "../../escape"));
    }

    #[test]
    fn rar5_unix_backslash_member_does_not_grant_symlink_parent_depth() {
        assert!(!is_safe_symlink_target_for_archive_member(
            ArchiveFormat::Rar5,
            "dir\\link",
            "dir\\link",
            "../escape"
        ));
    }

    #[test]
    fn rar4_backslash_member_still_grants_symlink_parent_depth_like_rar_behavior() {
        assert!(is_safe_symlink_target_for_archive_member(
            ArchiveFormat::Rar4,
            "dir/link",
            "dir\\link",
            "../sibling"
        ));
    }

    #[test]
    fn unix_symlink_target_backslash_dotdot_is_literal_like_rar_behavior() {
        assert!(is_safe_symlink_target_for_archive_member_on_host(
            ArchiveFormat::Rar5,
            "link",
            "link",
            "..\\not-parent",
            false
        ));
    }

    #[test]
    fn symlink_target_backslash_is_a_separator_on_windows() {
        let safe = |target, windows_host| {
            is_safe_symlink_target_for_archive_member_on_host(
                ArchiveFormat::Rar5,
                "dir/link",
                "dir/link",
                target,
                windows_host,
            )
        };
        for target in ["..\\..\\x", "sub\\..\\../..\\x", "\\abs", "\\\\host\\share"] {
            assert!(!safe(target, true), "expected {target:?} to be refused");
        }
        assert!(safe("..\\..\\x", false));
        assert!(safe("..\\sibling", true));
        assert!(safe("sub\\file", true));
    }

    #[cfg(not(windows))]
    #[test]
    fn archive_symlink_target_drive_letter_is_relative_like_rar_behavior_on_unix() {
        assert!(is_safe_symlink_target_for_archive_member(
            ArchiveFormat::Rar5,
            "link",
            "link",
            "C:\\literal"
        ));
    }

    #[test]
    fn archive_symlink_target_drive_letter_is_refused_like_rar_behavior_on_windows() {
        // Runs on every host by asking for the Windows rule directly.
        let on_windows = |format, target| {
            is_safe_symlink_target_for_archive_member_on_host(
                format, "dir/link", "dir/link", target, true,
            )
        };
        for format in [ArchiveFormat::Rar5, ArchiveFormat::Rar4] {
            for target in [
                "C:\\literal",
                "C:..\\..\\x",
                "C:../../x",
                "c:foo",
                "z:",
                "C:/target",
            ] {
                assert!(
                    !on_windows(format, target),
                    "expected {target:?} to be refused"
                );
            }
        }
        // Only a letter and a colon as the first two bytes count.
        for target in ["dir/C:x", "1:x", "::x", "C", "Cx:y"] {
            assert!(
                on_windows(ArchiveFormat::Rar5, target),
                "expected {target:?} to be accepted"
            );
        }
        // The public check follows the host it runs on.
        assert_eq!(
            is_safe_symlink_target_for_archive_member(
                ArchiveFormat::Rar5,
                "dir/link",
                "dir/link",
                "C:..\\..\\x"
            ),
            !cfg!(windows)
        );
    }

    #[test]
    fn file_redirection_drive_relative_target_is_still_accepted() {
        // Hard links and file copies keep the existing behaviour.
        assert!(is_safe_symlink_target_for_member(
            "dir/link", "dir/link", "C:..\\x", true
        ));
    }

    #[test]
    fn archive_symlink_member_drive_letter_is_not_root_like_rar_behavior_on_unix() {
        assert!(is_safe_symlink_target_for_archive_member(
            ArchiveFormat::Rar5,
            "_literal",
            "C:\\literal",
            "target"
        ));
    }

    #[test]
    fn safe_deep_relative() {
        // a/b/c/link -> ../../../still_in_root
        assert!(is_safe_link_target("a/b/c/link", "../../../still_in_root"));
    }

    #[test]
    fn unsafe_deep_traversal() {
        // a/b/c/link -> ../../../../escape
        assert!(!is_safe_link_target("a/b/c/link", "../../../../escape"));
    }

    #[test]
    fn doubled_separator_in_member_grants_no_parent_depth() {
        // `a//b/link` sits two directories deep, not three.
        assert!(!is_safe_symlink_target_for_archive_member(
            ArchiveFormat::Rar5,
            "a//b/link",
            "a//b/link",
            "../../x"
        ));
        assert!(!is_safe_symlink_target_for_archive_member(
            ArchiveFormat::Rar5,
            "a//b/link",
            "a//b/link",
            "../../../x"
        ));
        assert!(!is_safe_link_target("a//b/link", "../x"));
        // A target without `..` still needs no depth.
        assert!(is_safe_symlink_target_for_archive_member(
            ArchiveFormat::Rar5,
            "a//b/link",
            "a//b/link",
            "sibling"
        ));
    }

    #[test]
    fn single_separator_member_keeps_parent_depth() {
        assert!(is_safe_symlink_target_for_archive_member(
            ArchiveFormat::Rar5,
            "a/b/link",
            "a/b/link",
            "../../x"
        ));
        assert!(is_safe_link_target("a/b/link", "../../x"));
    }

    #[test]
    fn rar4_doubled_backslash_member_grants_no_parent_depth() {
        // RAR4 names use `\` as a separator, so `a\\b\link` is doubled too,
        // as is a mixed `a\/b\link`.
        for raw in ["a\\\\b\\link", "a\\/b\\link"] {
            assert!(!is_safe_symlink_target_for_archive_member(
                ArchiveFormat::Rar4,
                "a/b/link",
                raw,
                "../x"
            ));
        }
        assert!(is_safe_symlink_target_for_archive_member(
            ArchiveFormat::Rar4,
            "a/b/link",
            "a\\b\\link",
            "../../x"
        ));
    }

    #[test]
    fn unsafe_drive_letter_link() {
        assert!(!is_safe_link_target("link", "C:\\Windows\\system32"));
    }

    #[test]
    fn safe_windows_drive_relative_symlink_when_explicitly_allowed() {
        assert!(is_safe_symlink_target_for_member(
            "link",
            "link",
            "C:\\Windows\\system32",
            true
        ));
        assert!(is_safe_symlink_target_for_member(
            "link",
            "link",
            "C:/Windows/system32",
            true
        ));
    }

    #[test]
    fn unsafe_null_byte_link() {
        assert!(!is_safe_link_target("link", "foo\0bar"));
    }

    #[test]
    fn safe_same_dir_link() {
        assert!(is_safe_link_target("link", "other_file"));
    }

    #[test]
    fn unsafe_root_level_dotdot() {
        // link at root -> ../escape
        assert!(!is_safe_link_target("link", "../escape"));
    }

    #[test]
    fn unsafe_when_target_has_too_many_total_dotdots_like_rar_behavior() {
        assert!(!is_safe_link_target("dir/link", "sub/../../escape"));
    }

    #[test]
    fn unsafe_when_raw_member_name_has_less_allowed_depth_like_rar_behavior() {
        assert!(!is_safe_symlink_target_for_member(
            "bar/link",
            "foo/../../bar/link",
            "../escape",
            false
        ));
    }

    #[test]
    fn unsafe_when_raw_member_name_is_rooted_like_rar_behavior() {
        assert!(!is_safe_symlink_target_for_member(
            "dir/link",
            "/dir/link",
            "../other",
            false
        ));
        assert!(!is_safe_symlink_target_for_member(
            "dir/link",
            "C:/dir/link",
            "../other",
            false
        ));
    }
}
