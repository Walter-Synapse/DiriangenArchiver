use std::collections::HashMap;
use std::io::Read;
use std::path::Path;

use crate::context::OperationContext;
use crate::error::DiriangenError;
use crate::format::ArchiveEntryInfo;
use crate::path_guard::sanitize_relative_path;

const PREVIEW_CHUNK_SIZE: usize = 8 * 1024;

/// A normalized entry inside a virtual archive directory tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualEntry {
    pub name: String,
    pub full_path: String,
    pub is_dir: bool,
    pub uncompressed_size: u64,
    pub compressed_size: Option<u64>,
    pub crc32: Option<u32>,
    pub modified: Option<String>,
}

/// Bounded preview of an archive entry or local file read in streaming mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryPreview {
    pub entry_path: String,
    pub bytes: Vec<u8>,
    pub total_size: Option<u64>,
    pub truncated: bool,
}

/// Hierarchical in-memory directory index built over `list_archive` results.
#[derive(Debug, Clone, Default)]
pub struct VirtualArchiveTree {
    dirs: HashMap<String, Vec<VirtualEntry>>,
    total_files: usize,
    total_bytes: u64,
}

impl VirtualArchiveTree {
    /// Builds a virtual directory tree from raw archive entries, filtering out
    /// unsafe/malicious paths and synthesizing any missing implicit parent directories.
    pub fn from_entries(entries: Vec<ArchiveEntryInfo>) -> Self {
        let mut by_path: HashMap<String, VirtualEntry> = HashMap::new();

        for entry in entries {
            let Ok(parts) = normalized_components(&entry.path) else {
                continue;
            };
            if parts.is_empty() {
                continue;
            }

            // Ensure every ancestor directory exists even if the archive omitted explicit dir entries.
            for depth in 1..parts.len() {
                let ancestor_path = parts[..depth].join("/");
                let ancestor_name = parts[depth - 1].clone();
                by_path
                    .entry(ancestor_path.clone())
                    .or_insert_with(|| VirtualEntry {
                        name: ancestor_name,
                        full_path: ancestor_path,
                        is_dir: true,
                        uncompressed_size: 0,
                        compressed_size: None,
                        crc32: None,
                        modified: None,
                    });
            }

            let full_path = parts.join("/");
            let Some(name) = parts.last().cloned() else {
                continue;
            };

            let candidate = VirtualEntry {
                name,
                full_path: full_path.clone(),
                is_dir: entry.is_dir,
                uncompressed_size: if entry.is_dir {
                    0
                } else {
                    entry.uncompressed_size
                },
                compressed_size: entry.compressed_size,
                crc32: entry.crc32,
                modified: entry.modified,
            };

            match by_path.get_mut(&full_path) {
                Some(existing) => {
                    if existing.is_dir && candidate.is_dir {
                        if existing.modified.is_none() {
                            existing.modified = candidate.modified;
                        }
                        if existing.crc32.is_none() {
                            existing.crc32 = candidate.crc32;
                        }
                        if existing.compressed_size.is_none() {
                            existing.compressed_size = candidate.compressed_size;
                        }
                    } else if existing.is_dir && !candidate.is_dir {
                        // Prefer explicit regular file over an earlier synthetic placeholder.
                        *existing = candidate;
                    }
                }
                None => {
                    by_path.insert(full_path, candidate);
                }
            }
        }

        let mut dirs: HashMap<String, Vec<VirtualEntry>> = HashMap::new();
        dirs.entry(String::new()).or_default();

        let mut total_files: usize = 0;
        let mut total_bytes: u64 = 0;

        for entry in by_path.into_values() {
            if entry.is_dir {
                dirs.entry(entry.full_path.clone()).or_default();
            } else {
                total_files = total_files.saturating_add(1);
                total_bytes = total_bytes.saturating_add(entry.uncompressed_size);
            }

            let parent = parent_key(&entry.full_path);
            dirs.entry(parent).or_default().push(entry);
        }

        for children in dirs.values_mut() {
            children.sort_by(|a, b| {
                b.is_dir
                    .cmp(&a.is_dir)
                    .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
                    .then_with(|| a.name.cmp(&b.name))
            });
        }

        Self {
            dirs,
            total_files,
            total_bytes,
        }
    }

    /// Lists sorted entries inside `inner_dir` (`""` for the archive root).
    pub fn list_dir(&self, inner_dir: &str) -> &[VirtualEntry] {
        let key = normalize_dir_key(inner_dir);
        self.dirs.get(&key).map(Vec::as_slice).unwrap_or(&[])
    }

    /// Returns the parent directory key inside the archive, or `None` when at the archive root `""`.
    pub fn parent_dir(inner_dir: &str) -> Option<String> {
        let clean = normalize_dir_key(inner_dir);
        if clean.is_empty() {
            return None;
        }
        Some(parent_key(&clean))
    }

    /// Returns `(file_count, total_uncompressed_bytes)` for immediate regular-file children in `inner_dir`.
    pub fn dir_stats(&self, inner_dir: &str) -> (usize, u64) {
        let mut files = 0usize;
        let mut bytes = 0u64;
        for entry in self.list_dir(inner_dir) {
            if !entry.is_dir {
                files = files.saturating_add(1);
                bytes = bytes.saturating_add(entry.uncompressed_size);
            }
        }
        (files, bytes)
    }

    /// Total number of regular files across the entire archive.
    pub fn total_files(&self) -> usize {
        self.total_files
    }

    /// Total uncompressed bytes of regular files across the entire archive.
    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }
}

/// Normalizes a raw archive entry path under `path_guard`, returning `/` separated components.
pub(crate) fn normalize_archive_entry_path(raw: &str) -> Result<String, DiriangenError> {
    let parts = normalized_components(raw)?;
    Ok(parts.join("/"))
}

fn normalized_components(raw: &str) -> Result<Vec<String>, DiriangenError> {
    let clean = sanitize_relative_path(raw)?;
    let parts: Vec<String> = clean
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    if parts.is_empty() {
        return Err(DiriangenError::PathTraversal(raw.to_string()));
    }
    Ok(parts)
}

fn normalize_dir_key(raw: &str) -> String {
    raw.replace('\\', "/")
        .trim_start_matches("./")
        .trim_matches('/')
        .to_string()
}

fn parent_key(full_path: &str) -> String {
    match full_path.rsplit_once('/') {
        Some((parent, _)) => parent.to_string(),
        None => String::new(),
    }
}

/// Streams up to `max_bytes` from `reader` in bounded 8 KiB chunks with cancellation support.
/// Reads up to `max_bytes + 1` bytes so `truncated` accurately reflects whether extra bytes exist.
pub(crate) fn read_bounded_preview<R: Read + ?Sized>(
    reader: &mut R,
    entry_path: &str,
    max_bytes: usize,
    total_size: Option<u64>,
    ctx: &OperationContext,
    source_path: &Path,
) -> Result<EntryPreview, DiriangenError> {
    let mut bytes = Vec::with_capacity(max_bytes.min(PREVIEW_CHUNK_SIZE));
    let mut buf = [0u8; PREVIEW_CHUNK_SIZE];
    let mut truncated = false;

    loop {
        ctx.cancel_token.check()?;

        let remaining = max_bytes.saturating_sub(bytes.len());
        let to_read = if remaining == 0 {
            1
        } else {
            remaining.min(buf.len())
        };

        let n = reader
            .read(&mut buf[..to_read])
            .map_err(|source| DiriangenError::Io {
                path: source_path.to_path_buf(),
                source,
            })?;
        if n == 0 {
            break;
        }

        if remaining == 0 {
            truncated = true;
            break;
        }

        bytes.extend_from_slice(&buf[..n]);
    }

    Ok(EntryPreview {
        entry_path: entry_path.to_string(),
        bytes,
        total_size,
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn file_info(path: &str, size: u64) -> ArchiveEntryInfo {
        ArchiveEntryInfo {
            path: path.to_string(),
            is_dir: false,
            uncompressed_size: size,
            compressed_size: Some(size / 2),
            crc32: Some(0x1234_5678),
            modified: None,
        }
    }

    fn dir_info(path: &str) -> ArchiveEntryInfo {
        ArchiveEntryInfo {
            path: path.to_string(),
            is_dir: true,
            uncompressed_size: 0,
            compressed_size: None,
            crc32: None,
            modified: Some("12/17/2026 10:00".to_string()),
        }
    }

    #[test]
    fn synthesizes_implicit_directories_and_sorts_dirs_first() {
        let entries = vec![
            file_info("z_root.txt", 10),
            file_info("a/b/c.txt", 42),
            file_info("a/file.txt", 8),
            dir_info("a/"),
        ];

        let tree = VirtualArchiveTree::from_entries(entries);
        assert_eq!(tree.total_files(), 3);
        assert_eq!(tree.total_bytes(), 60);

        let root = tree.list_dir("");
        assert_eq!(root.len(), 2);
        assert!(root[0].is_dir);
        assert_eq!(root[0].name, "a");
        assert_eq!(root[0].modified.as_deref(), Some("12/17/2026 10:00"));
        assert!(!root[1].is_dir);
        assert_eq!(root[1].name, "z_root.txt");

        let sub_a = tree.list_dir("a");
        assert_eq!(sub_a.len(), 2);
        assert!(sub_a[0].is_dir);
        assert_eq!(sub_a[0].name, "b");
        assert_eq!(sub_a[0].full_path, "a/b");
        assert!(!sub_a[1].is_dir);
        assert_eq!(sub_a[1].name, "file.txt");

        let sub_ab = tree.list_dir("a/b");
        assert_eq!(sub_ab.len(), 1);
        assert_eq!(sub_ab[0].name, "c.txt");
        assert_eq!(tree.dir_stats("a/b"), (1, 42));
    }

    #[test]
    fn parent_dir_navigates_to_root_then_none() {
        assert_eq!(VirtualArchiveTree::parent_dir(""), None);
        assert_eq!(VirtualArchiveTree::parent_dir("a"), Some(String::new()));
        assert_eq!(
            VirtualArchiveTree::parent_dir("a/b/c"),
            Some("a/b".to_string())
        );
    }

    #[test]
    fn rejects_malicious_paths_in_virtual_tree() {
        let entries = vec![
            file_info("../evil.txt", 100),
            file_info("/etc/passwd", 200),
            file_info("C:\\Windows\\system.ini", 300),
            file_info("safe/ok.txt", 15),
        ];

        let tree = VirtualArchiveTree::from_entries(entries);
        assert_eq!(tree.total_files(), 1);
        assert_eq!(tree.total_bytes(), 15);
        assert_eq!(tree.list_dir("").len(), 1);
        assert_eq!(tree.list_dir("safe")[0].name, "ok.txt");
    }

    #[test]
    fn bounded_preview_handles_exact_and_truncated_reads() {
        let data = b"Hello, Diriangen Archiver!".to_vec();
        let ctx = OperationContext::new();

        let mut full_cursor = Cursor::new(&data);
        let full = read_bounded_preview(
            &mut full_cursor,
            "hello.txt",
            1024,
            Some(data.len() as u64),
            &ctx,
            Path::new("hello.txt"),
        )
        .expect("full preview succeeds");
        assert!(!full.truncated);
        assert_eq!(full.bytes, data);

        let mut exact_cursor = Cursor::new(&data);
        let exact = read_bounded_preview(
            &mut exact_cursor,
            "hello.txt",
            data.len(),
            Some(data.len() as u64),
            &ctx,
            Path::new("hello.txt"),
        )
        .expect("exact preview succeeds");
        assert!(!exact.truncated);
        assert_eq!(exact.bytes, data);

        let mut trunc_cursor = Cursor::new(&data);
        let trunc = read_bounded_preview(
            &mut trunc_cursor,
            "hello.txt",
            5,
            Some(data.len() as u64),
            &ctx,
            Path::new("hello.txt"),
        )
        .expect("truncated preview succeeds");
        assert!(trunc.truncated);
        assert_eq!(trunc.bytes, b"Hello");
    }
}
