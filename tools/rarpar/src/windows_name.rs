//! Whether Windows opens a file name as the file of that name.
//!
//! Some names lead elsewhere: a device name such as `NUL` opens the device,
//! and a trailing dot or space is dropped. Which names those are differs
//! between Windows versions (Windows 11 takes `aux.txt` as an ordinary file,
//! earlier ones open the device), so the running system is asked rather than
//! a table or a version number.

/// Whether this host reads `component`, one name in a folder, as itself.
///
/// The question is put to the system's own path normalization
/// (`GetFullPathNameW`), which is lexical and touches no disk, in two ways:
///
/// - In a fixed absolute folder, so that neither the current directory nor
///   the drive matters, the path must come back unchanged. A dropped trailing
///   dot or space changes it, and so does a device name where this version
///   looks for one in a folder.
/// - Alone, the name must not resolve into the device namespace (`\\.\`). A
///   version that takes a bare device name for the device only when it stands
///   alone is caught here. An ordinary name resolves under the current
///   directory, so only the prefix is looked at.
///
/// A name the system cannot resolve is not itself.
#[cfg(windows)]
pub(crate) fn reads_as_itself(component: &str) -> bool {
    let path = std::path::PathBuf::from(format!(r"C:\x\{component}"));
    let unchanged =
        std::path::absolute(&path).is_ok_and(|resolved| resolved.as_os_str() == path.as_os_str());
    unchanged
        && std::path::absolute(component)
            .is_ok_and(|resolved| !resolved.to_string_lossy().starts_with(r"\\.\"))
}

/// Every name is itself on this host.
#[cfg(not(windows))]
pub(crate) fn reads_as_itself(_component: &str) -> bool {
    true
}

/// Stand-ins for [`reads_as_itself`], to test the Windows rules on any host.
#[cfg(test)]
pub(crate) mod fakes {
    fn is_device(name: &str) -> bool {
        let name = name.to_ascii_uppercase();
        let port = |rest: &str| {
            let mut chars = rest.chars();
            matches!(chars.next(), Some('0'..='9' | '¹' | '²' | '³')) && chars.next().is_none()
        };
        matches!(name.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || name.strip_prefix("COM").is_some_and(port)
            || name.strip_prefix("LPT").is_some_and(port)
    }

    /// Before Windows 11: a device name opens the device whatever its
    /// extension.
    pub(crate) fn before_windows_11(component: &str) -> bool {
        let stem = component.split('.').next().unwrap_or(component);
        !is_device(stem.trim_end_matches(' ')) && !component.ends_with(['.', ' '])
    }

    /// Windows 11: only a bare device name does.
    pub(crate) fn windows_11(component: &str) -> bool {
        !is_device(component) && !component.ends_with(['.', ' '])
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    /// Only what holds on every Windows version: `aux.txt` is a device before
    /// Windows 11 and a file from it on, so neither answer is asserted.
    #[test]
    fn the_system_says_which_names_are_themselves() {
        for name in ["NUL", "COM1", "notes.", "notes "] {
            assert!(!reads_as_itself(name), "{name:?}");
        }
        for name in ["console.txt", "COM10", "a.b"] {
            assert!(reads_as_itself(name), "{name:?}");
        }
    }
}
