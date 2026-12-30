//! Every library implementor of the PAR2 and PAR3 read traits, and of the
//! PAR2 creation source trait, states each of the trait's defaulted methods
//! itself.
//!
//! The defaults describe the weakest access: no pin, no forward reader, no
//! positioned reads, no read-ahead advice, no clone source. A wrapper that
//! leaves one out silently reads its inner access in that weakest shape, as a
//! wrapper which dropped `positioned_reads` once made every verification
//! through it single-reader. The test walks the workspace's sources, so a
//! method added to either trait fails here until every library implementor
//! forwards it or says why not. Test and example fakes may keep the defaults.

use std::path::{Path, PathBuf};

/// The trait, the file that defines it, one of its defaulted methods, and the
/// library implementors the walk must find, so that a parser slip cannot pass
/// by finding none.
const TRAITS: [(&str, &str, &str, &[&str]); 3] = [
    (
        "SourceAccess",
        "crates/par3-rs/src/source.rs",
        "positioned_reads",
        &[
            "DiskSourceAccess",
            "PinnedDiskSource",
            "MemorySourceAccess",
            "Prefix",
            "HostViews",
            "ArchiveViews",
            "PlacementSources",
        ],
    ),
    (
        "FileAccess",
        "crates/par2-rs/src/verify.rs",
        "positioned_reads",
        &[
            "MemoryFileAccess",
            "DiskFileAccess",
            "PlacementFileAccess",
            "MultiDirectoryFileAccess",
            "CheckingAccess",
            "VerifiedRecoveryAccess",
            "RepairExecutionAccess",
            "RepairVerificationAccess",
        ],
    ),
    (
        "CreationSourceAccess",
        "crates/par2-rs/src/create/access.rs",
        "open_sequential",
        &["DiskCreationAccess", "OpenDiskSource", "InputSources"],
    ),
];

#[test]
fn library_access_implementors_state_every_defaulted_method() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root");
    let mut files = Vec::new();
    for top in ["crates", "tools"] {
        collect(&root.join(top), &mut files);
    }
    let mut missing = Vec::new();
    for (name, definition, known_default, expected) in TRAITS {
        let defaulted = defaulted_methods(
            &std::fs::read_to_string(root.join(definition)).unwrap(),
            name,
        );
        assert!(
            defaulted.contains(&known_default.to_owned()),
            "{name}: no defaulted methods parsed from {definition}"
        );
        let mut found = Vec::new();
        for file in &files {
            let text = std::fs::read_to_string(file).unwrap();
            let relative = file.strip_prefix(root).unwrap().display().to_string();
            let test_code = is_test_file(&relative);
            let tests_from = test_module_start(&text);
            for (at, implementor, body) in implementations(&text, name) {
                if test_code || tests_from.is_some_and(|start| at > start) {
                    continue;
                }
                found.push(implementor.clone());
                for method in &defaulted {
                    if !states(&body, method) {
                        missing.push(format!(
                            "{relative}: {implementor} leaves {name}::{method} to the default"
                        ));
                    }
                }
            }
        }
        for implementor in expected {
            assert!(
                found.iter().any(|name| name == implementor),
                "{name}: library implementor {implementor} was not found; found {found:?}"
            );
        }
    }
    assert!(missing.is_empty(), "\n{}", missing.join("\n"));
}

fn collect(dir: &Path, files: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy();
        if path.is_dir() {
            if !name.starts_with('.') && name != "target" && name != "fuzz" {
                collect(&path, files);
            }
        } else if name.ends_with(".rs") {
            files.push(path);
        }
    }
}

/// Integration tests, examples, benches and in-tree test modules.
fn is_test_file(relative: &str) -> bool {
    let parts: Vec<&str> = relative.split('/').collect();
    parts
        .iter()
        .any(|part| matches!(*part, "tests" | "examples" | "benches" | "benchmarks"))
        || parts.last().is_some_and(|file| file.ends_with("tests.rs"))
}

/// Byte offset of the first inline `#[cfg(test)]` module in `text`.
fn test_module_start(text: &str) -> Option<usize> {
    let mut at = 0;
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    for (index, line) in lines.iter().enumerate() {
        if line.trim() == "#[cfg(test)]"
            && lines[index + 1..]
                .iter()
                .map(|next| next.trim())
                .find(|next| !next.starts_with("#[") && !next.starts_with("//"))
                .is_some_and(|next| {
                    (next.starts_with("mod ") || next.starts_with("pub(crate) mod "))
                        && next.ends_with('{')
                })
        {
            return Some(at);
        }
        at += line.len();
    }
    None
}

/// Text with comments, string literals and brace or quote character literals
/// blanked, so that braces count blocks.
fn code_only(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while at < bytes.len() {
        let rest = &text[at..];
        if rest.starts_with("//") {
            let end = rest.find('\n').unwrap_or(rest.len());
            out.extend(std::iter::repeat_n(' ', end));
            at += end;
        } else if ["'{'", "'}'", "'\"'"]
            .iter()
            .any(|literal| rest.starts_with(literal))
        {
            out.push_str("   ");
            at += 3;
        } else if bytes[at] == b'"' {
            let mut end = at + 1;
            while end < bytes.len() && bytes[end] != b'"' {
                end += if bytes[end] == b'\\' { 2 } else { 1 };
            }
            let end = (end + 1).min(bytes.len());
            for byte in &bytes[at..end] {
                out.push(if *byte == b'\n' { '\n' } else { ' ' });
            }
            at = end;
        } else {
            let ch = rest.chars().next().unwrap();
            out.push(if ch.is_ascii() { ch } else { ' ' });
            at += ch.len_utf8();
        }
    }
    out
}

/// The block that opens at the first `{` at or after `from`.
fn block(code: &str, from: usize) -> Option<(usize, usize)> {
    let open = from + code[from..].find('{')?;
    let mut depth = 0usize;
    for (offset, ch) in code[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some((open, open + offset));
                }
            }
            _ => {}
        }
    }
    None
}

/// Names of the methods of trait `name` that carry a default body.
fn defaulted_methods(text: &str, name: &str) -> Vec<String> {
    let code = code_only(text);
    let head = code
        .find(&format!("pub trait {name}"))
        .unwrap_or_else(|| panic!("trait {name} not found"));
    let (open, close) = block(&code, head).unwrap();
    let body = &code[open + 1..close];
    let mut methods = Vec::new();
    let mut depth = 0usize;
    let mut at = 0;
    while at < body.len() {
        let rest = &body[at..];
        match rest.as_bytes()[0] {
            b'{' => depth += 1,
            b'}' => depth -= 1,
            _ => {}
        }
        if depth == 0 && rest.starts_with("fn ") {
            let name: String = rest[3..]
                .chars()
                .take_while(|ch| ch.is_alphanumeric() || *ch == '_')
                .collect();
            let semicolon = rest.find(';').unwrap_or(usize::MAX);
            let brace = rest.find('{').unwrap_or(usize::MAX);
            if brace < semicolon {
                methods.push(name);
            }
        }
        at += 1;
    }
    methods
}

/// `(offset, implementor, body)` of every `impl ... <name> for <type>` block.
fn implementations(text: &str, name: &str) -> Vec<(usize, String, String)> {
    let code = code_only(text);
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(index) = code[from..].find(&format!("{name} for ")) {
        let at = from + index;
        from = at + 1;
        let line_start = code[..at].rfind('\n').map_or(0, |line| line + 1);
        let line = &code[line_start..at];
        if !line.trim_start().starts_with("impl") {
            continue;
        }
        // A trait whose name only ends in `name` is another trait.
        if line
            .chars()
            .next_back()
            .is_some_and(|ch| ch.is_alphanumeric() || ch == '_')
        {
            continue;
        }
        let implementor: String = code[at + name.len() + 5..]
            .chars()
            .take_while(|ch| ch.is_alphanumeric() || *ch == '_')
            .collect();
        let (open, close) = block(&code, at).unwrap();
        found.push((at, implementor, code[open..=close].to_owned()));
    }
    found
}

fn states(body: &str, method: &str) -> bool {
    body.contains(&format!("fn {method}(")) || body.contains(&format!("fn {method}<"))
}

#[test]
fn a_trait_whose_name_only_ends_alike_is_not_taken_for_it() {
    let text = "impl CreationSourceAccess for Other {}\n\
                impl SourceAccess for Plain {}\n\
                impl crate::source::SourceAccess for Pathed {}\n\
                impl<T: Read> SourceAccess for Generic<T> {}\n";
    let found: Vec<String> = implementations(text, "SourceAccess")
        .into_iter()
        .map(|(_, implementor, _)| implementor)
        .collect();
    assert_eq!(found, ["Plain", "Pathed", "Generic"]);
}
