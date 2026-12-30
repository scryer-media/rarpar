//! PAR2 filename translation.
//!
//! PAR2 filenames are archive-local relative paths. They are not trusted
//! filesystem paths, so translation preserves useful relative structure while
//! encoding components that could escape the job directory.

use std::path::{Component, Path, PathBuf};

use crate::error::{Par2Error, Result};

fn encode_byte(byte: u8, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push('%');
    out.push(HEX[(byte >> 4) as usize] as char);
    out.push(HEX[(byte & 0x0F) as usize] as char);
}

fn encode_char(ch: char, out: &mut String) {
    let mut bytes = [0u8; 4];
    for byte in ch.encode_utf8(&mut bytes).as_bytes() {
        encode_byte(*byte, out);
    }
}

/// Encode what this host cannot take literally in one component.
///
/// Every host encodes control characters. For Windows, the punctuation it
/// forbids in a name is encoded too. A component Windows then still reads as
/// something other than a file of that name, as `read_as_itself` answers, has
/// its final dot or space encoded, and its first character if that was not the
/// reason: `notes.` becomes `notes%2E` and `NUL` becomes `%4EUL`. The result
/// needs no further encoding, so translating a translated name leaves it alone.
fn encode_component(
    component: &str,
    windows: bool,
    read_as_itself: &dyn Fn(&str) -> bool,
) -> String {
    let mut encoded = String::with_capacity(component.len());
    for ch in component.chars() {
        if is_illegal_local_char(ch, windows) {
            encode_char(ch, &mut encoded);
        } else {
            encoded.push(ch);
        }
    }
    // `.` is the current directory on every host, not a name to protect.
    if !windows || encoded == "." || read_as_itself(&encoded) {
        return encoded;
    }
    if let Some(last @ ('.' | ' ')) = encoded.chars().next_back() {
        encoded.pop();
        encode_char(last, &mut encoded);
        if read_as_itself(&encoded) {
            return encoded;
        }
    }
    let mut chars = encoded.chars();
    let mut renamed = String::with_capacity(encoded.len() + 2);
    if let Some(first) = chars.next() {
        encode_char(first, &mut renamed);
    }
    renamed.push_str(chars.as_str());
    renamed
}

fn is_illegal_local_char(ch: char, windows: bool) -> bool {
    ch.is_control() || (windows && matches!(ch, '"' | '*' | ':' | '<' | '>' | '?' | '|'))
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

/// Translate a PAR2 filename into a safe relative path string.
///
/// This intentionally preserves safe subdirectories instead of flattening to a
/// basename. Absolute roots and parent-directory components are percent-encoded
/// so the final path remains job-local while staying recognizable in logs.
///
/// Control characters are percent-encoded on every host. On Windows, so are
/// the characters it forbids in a name, a component's final dot or space
/// (`notes.` becomes `notes%2E`), and the first character of a name the
/// running version would open as a device (`NUL` becomes `%4EUL`), so each
/// component names an ordinary file. A device name with an extension, such as
/// `aux.txt`, is translated only where Windows reads it as the device: before
/// Windows 11. Two PAR2 names can translate to one path when a name already
/// holds such an escape.
pub fn translate_par2_name_to_relative(par2_name: &str) -> Result<String> {
    translate_for_host(par2_name, cfg!(windows), &is_read_as_itself)
}

/// [`translate_par2_name_to_relative`] for Windows or any other host.
/// `read_as_itself` says which components Windows reads as a file of that name.
fn translate_for_host(
    par2_name: &str,
    windows: bool,
    read_as_itself: &dyn Fn(&str) -> bool,
) -> Result<String> {
    let normalized = par2_name.replace('\\', "/");
    let mut parts = Vec::new();
    let mut saw_name_component = false;

    for (index, part) in normalized.split('/').enumerate() {
        if part.is_empty() {
            if index == 0 && normalized.starts_with('/') {
                parts.push("%2F".to_string());
                saw_name_component = true;
            }
            continue;
        }
        saw_name_component = true;

        let encoded = match part {
            ".." => "%2E%2E".to_string(),
            other => encode_component(other, windows, read_as_itself),
        };
        if !encoded.is_empty() {
            parts.push(encoded);
        }
    }

    if !saw_name_component {
        return Err(Par2Error::InvalidFileDescPacket {
            reason: "filename is empty after translation".to_string(),
        });
    }

    Ok(parts.join("/"))
}

/// Resolve a PAR2 filename under a base directory after safe translation.
pub fn translate_par2_name_to_local_path(par2_name: &str, base_dir: &Path) -> Result<PathBuf> {
    let relative = translate_par2_name_to_relative(par2_name)?;
    let relative_path = Path::new(&relative);

    if relative_path.components().any(|component| {
        matches!(
            component,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        return Err(Par2Error::InvalidFileDescPacket {
            reason: format!("translated filename is not relative: {relative}"),
        });
    }

    Ok(base_dir.join(relative_path))
}

pub(crate) fn is_generated_par2_artifact_name(name: &str) -> bool {
    name.starts_with(".swap.")
        || name.starts_with(".chunk.")
        || name.starts_with(".weaver-par2-repair")
        || name.contains(".weaver-par2-backup.")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_safe_subdirectories() {
        assert_eq!(
            translate_par2_name_to_relative("season/episode.rar").unwrap(),
            "season/episode.rar"
        );
        assert_eq!(
            translate_par2_name_to_relative("season/./episode.rar").unwrap(),
            "season/./episode.rar"
        );
    }

    #[test]
    fn normalizes_windows_separators() {
        assert_eq!(
            translate_par2_name_to_relative("season\\episode.rar").unwrap(),
            "season/episode.rar"
        );
    }

    #[test]
    fn encodes_absolute_and_parent_paths() {
        assert_eq!(
            translate_par2_name_to_relative("/tmp/../episode.rar").unwrap(),
            "%2F/tmp/%2E%2E/episode.rar"
        );
        assert_eq!(translate_par2_name_to_relative("/").unwrap(), "%2F");
    }

    #[test]
    #[cfg(not(windows))]
    fn preserves_unix_legal_punctuation() {
        assert_eq!(
            translate_par2_name_to_relative("bad:name*.rar").unwrap(),
            "bad:name*.rar"
        );
    }

    #[test]
    #[cfg(windows)]
    fn encodes_windows_illegal_punctuation() {
        assert_eq!(
            translate_par2_name_to_relative("bad:name*.rar").unwrap(),
            "bad%3Aname%2A.rar"
        );
    }

    #[test]
    fn encodes_control_and_platform_illegal_chars() {
        assert_eq!(
            translate_par2_name_to_relative("bad:name\u{1}.rar").unwrap(),
            format!("bad{}name%01.rar", if cfg!(windows) { "%3A" } else { ":" })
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

    /// A stand-in for the system's answer on one Windows version.
    type Resolver<'a> = &'a dyn Fn(&str) -> bool;

    #[test]
    fn windows_translation_encodes_devices_and_trailing_dots_and_spaces() {
        for (name, before_11, on_11) in [
            ("NUL", "%4EUL", "%4EUL"),
            ("CON", "%43ON", "%43ON"),
            ("Com0", "%43om0", "%43om0"),
            ("LPT1", "%4CPT1", "%4CPT1"),
            ("COM\u{b9}", "%43OM\u{b9}", "%43OM\u{b9}"),
            ("aux.txt", "%61ux.txt", "aux.txt"),
            ("nul.tar.gz", "%6Eul.tar.gz", "nul.tar.gz"),
            ("aux .txt", "%61ux .txt", "aux .txt"),
            ("lpt\u{b2}.txt", "%6Cpt\u{b2}.txt", "lpt\u{b2}.txt"),
            ("nul.txt.", "%6Eul.txt%2E", "nul.txt%2E"),
            ("notes.", "notes%2E", "notes%2E"),
            ("notes ", "notes%20", "notes%20"),
            ("notes. .", "notes. %2E", "notes. %2E"),
            ("...", "..%2E", "..%2E"),
            (" ", "%20", "%20"),
            ("NUL.", "NUL%2E", "NUL%2E"),
            ("AUX ", "AUX%20", "AUX%20"),
            ("sub./con/a.bin", "sub%2E/%63on/a.bin", "sub%2E/%63on/a.bin"),
            ("dir \\NUL", "dir%20/%4EUL", "dir%20/%4EUL"),
        ] {
            let versions: [(Resolver, &str); 2] =
                [(&before_windows_11, before_11), (&on_windows_11, on_11)];
            for (read_as_itself, expected) in versions {
                let translated = translate_for_host(name, true, read_as_itself).unwrap();
                assert_eq!(translated, expected, "{name:?}");
                assert_eq!(
                    translate_for_host(&translated, true, read_as_itself).unwrap(),
                    translated,
                    "{name:?} translated twice"
                );
                assert_eq!(
                    translate_for_host(name, false, read_as_itself).unwrap(),
                    name.replace('\\', "/"),
                    "{name:?} off Windows"
                );
            }
        }
    }

    #[test]
    fn a_name_refused_for_another_reason_has_its_first_character_encoded() {
        assert_eq!(
            translate_for_host("\u{e9}t\u{e9}", true, &|name| name.starts_with('%')).unwrap(),
            "%C3%A9t\u{e9}"
        );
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
    fn ordinary_names_translate_to_themselves_on_every_host() {
        for name in [
            "console.txt",
            "COM",
            "COM10",
            "COM\u{b9}1",
            "COMx",
            "com\u{e9}",
            "nul_",
            "null",
            " nul",
            "a.nul",
            "a.b",
            "a b",
            ".hidden",
            ".",
            "season/./episode.rar",
            "\u{65e5}\u{672c}.mkv",
            "%4EUL.txt",
            "notes%2E",
        ] {
            for windows in [false, true] {
                assert_eq!(
                    translate_for_host(name, windows, &before_windows_11).unwrap(),
                    name,
                    "windows {windows}"
                );
            }
        }
    }

    #[test]
    fn a_parent_component_and_a_colon_translate_as_before_for_windows() {
        for (name, windows) in [
            ("../a.bin", "%2E%2E/a.bin"),
            ("C:\\NUL:x", "C%3A/NUL%3Ax"),
            ("bad:name*\u{1}.rar", "bad%3Aname%2A%01.rar"),
        ] {
            assert_eq!(
                translate_for_host(name, true, &before_windows_11).unwrap(),
                windows
            );
        }
    }

    #[test]
    fn rejects_empty_names() {
        assert!(translate_par2_name_to_relative("").is_err());
    }

    #[test]
    fn identifies_generated_repair_artifacts() {
        assert!(is_generated_par2_artifact_name(".swap.movie.rar.tmp"));
        assert!(is_generated_par2_artifact_name(".chunk.movie.rar"));
        assert!(is_generated_par2_artifact_name(".weaver-par2-repair-abc"));
        assert!(is_generated_par2_artifact_name(
            "movie.rar.weaver-par2-backup.123"
        ));
        assert!(!is_generated_par2_artifact_name("movie.rar"));
    }
}
