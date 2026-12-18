//! Editable address bar helpers: path autocompletion and navigation history.

use std::fs;
use std::path::{MAIN_SEPARATOR, Path, PathBuf};

pub const MAX_SUGGESTIONS: usize = 8;
pub const MAX_HISTORY: usize = 20;
/// Upper bound of directory entries scanned per keystroke (keeps typing responsive).
const MAX_SCANNED_ENTRIES: usize = 4_000;

/// Splits the typed text into (directory to scan, partial name prefix).
fn split_input(input: &str) -> Option<(PathBuf, String)> {
    if input.is_empty() {
        return None;
    }
    let ends_with_sep = input.ends_with('/') || input.ends_with(MAIN_SEPARATOR);
    let path = Path::new(input);
    if ends_with_sep {
        return Some((path.to_path_buf(), String::new()));
    }
    let parent = path.parent()?;
    let prefix = path.file_name()?.to_string_lossy().into_owned();
    let parent = if parent.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        parent.to_path_buf()
    };
    Some((parent, prefix))
}

/// Suggests existing directories that complete `input` (case-insensitive prefix match),
/// sorted naturally. Hidden folders appear only if the prefix starts with a dot.
pub fn suggest_directories(input: &str) -> Vec<PathBuf> {
    let Some((dir, prefix)) = split_input(input) else {
        return Vec::new();
    };
    let Ok(rd) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let lower = prefix.to_lowercase();
    let mut out: Vec<PathBuf> = rd
        .take(MAX_SCANNED_ENTRIES)
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter(|e| {
            let name = e.file_name().to_string_lossy().to_lowercase();
            name.starts_with(&lower) && (!name.starts_with('.') || lower.starts_with('.'))
        })
        .map(|e| e.path())
        .collect();
    out.sort_by(|a, b| crate::file_table::natural_cmp(&a.to_string_lossy(), &b.to_string_lossy()));
    out.truncate(MAX_SUGGESTIONS);
    out
}

/// Most-recent-first navigation history without duplicates.
pub fn push_history(history: &mut Vec<PathBuf>, path: PathBuf) {
    history.retain(|p| p != &path);
    history.insert(0, path);
    history.truncate(MAX_HISTORY);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggests_matching_subdirectories_only() {
        let tmp = tempfile::tempdir().expect("tempdir");
        for d in ["Docs", "downloads", "music", ".dotdir"] {
            fs::create_dir(tmp.path().join(d)).expect("mkdir");
        }
        fs::write(tmp.path().join("doc.txt"), b"x").expect("write");
        let base = tmp.path().display().to_string();

        let s = suggest_directories(&format!("{base}{MAIN_SEPARATOR}d"));
        let names: Vec<String> = s
            .iter()
            .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .collect();
        assert_eq!(names, vec!["Docs", "downloads"]);

        let all = suggest_directories(&format!("{base}{MAIN_SEPARATOR}"));
        assert_eq!(all.len(), 3);
        let hidden = suggest_directories(&format!("{base}{MAIN_SEPARATOR}."));
        assert_eq!(hidden.len(), 1);
        assert!(suggest_directories("").is_empty());
        assert!(suggest_directories(&format!("{base}/missing/x")).is_empty());
    }

    #[test]
    fn history_is_deduplicated_and_bounded() {
        let mut h = Vec::new();
        for i in 0..30 {
            push_history(&mut h, PathBuf::from(format!("/d{i}")));
        }
        push_history(&mut h, PathBuf::from("/d25"));
        assert_eq!(h.len(), MAX_HISTORY);
        assert_eq!(h[0], PathBuf::from("/d25"));
        assert_eq!(
            h.iter()
                .filter(|p| p.as_path() == Path::new("/d25"))
                .count(),
            1
        );
    }
}
