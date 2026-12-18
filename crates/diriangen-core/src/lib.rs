#![forbid(unsafe_code)]

pub mod concurrency;
pub mod config;
pub mod context;
pub mod crypto;
pub mod error;
pub mod extract_policy;
pub mod format;
pub mod formats;
pub mod fs_ops;
pub mod inspect;
pub mod path_guard;
pub mod recovery;
pub mod search;
pub mod test_audit;
pub mod virtual_tree;
pub mod volumes;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use chrono::{DateTime, Local};

pub use concurrency::{ConcurrencyConfig, DEFAULT_MAX_THREADS, parallel_hash_files, parallel_map};
pub use config::{
    AppConfig, CONFIG_SCHEMA_VERSION, CompressionProfile, DEFAULT_FOLDER_TREE_WIDTH,
    FavoriteFolder, MAX_FOLDER_TREE_WIDTH, MIN_FOLDER_TREE_WIDTH, clamp_folder_tree_width,
    config_dir, config_file_path,
};
pub use context::{
    CancellationToken, OperationContext, ProgressCallback, ProgressTracker, ProgressUpdate,
    SecurityLimits,
};
pub use crypto::{
    SecretString, decrypt_aes_256_gcm, derive_key_argon2id, derive_key_pbkdf2, encrypt_aes_256_gcm,
    open_aes_256_cbc_hmac, random_bytes, seal_aes_256_cbc_hmac,
};
pub use error::DiriangenError;
pub use extract_policy::{
    ConflictDecision, EntryFilter, ExtractOptions, ExtractReport, OverwritePolicy, PathMode,
    archive_stem_name, sanitize_posix_mode,
};
pub use format::{
    ArchiveBackend, ArchiveEntryInfo, ArchiveOptions, BenchmarkReport, FormatId, SevenZCodec,
    SourceItem, TestReport, UpdateMode, convert_archive, create_archive, delete_archive_entries,
    extract_archive, extract_archive_with_options, generate_report, list_archive,
    list_archive_with_password, open_archive_tree, open_archive_tree_with_password,
    read_entry_preview, read_file_preview, run_benchmark, test_archive, test_archive_detailed,
    test_archives,
};
pub use fs_ops::{
    DeleteFailure, DeleteMode, DeleteReport, DeleteSummary, delete_disk_paths, move_to_trash_in,
    summarize_delete_targets,
};
pub use inspect::{
    ArchiveAnomaly, ArchiveSummary, DiskItemInfo, InspectReport, compute_compression_ratio_pct,
    inspect_path,
};
pub use path_guard::{
    CopyProgressMeta, STREAM_BUF_SIZE, check_compression_ratio, copy_monitored, copy_verified,
    resolve_safe_destination, sanitize_relative_path,
};
pub use recovery::{
    MAX_RECOVERY_PERCENT, MIN_RECOVERY_PERCENT, RecoveryRecordInfo, RepairReport,
    create_recovery_record, is_archive_locked, recovery_path, repair_archive,
    write_recovery_record,
};
pub use search::{
    DEFAULT_CONTENT_MAX_BYTES, NameMatchMode, SearchHit, SearchOrigin, SearchQuery, SearchReport,
    SearchWarning, search_streaming,
};
pub use test_audit::{
    ArchiveDigests, ArchiveTestResult, BatchTestReport, TestIssue, TestIssueKind, TestOptions,
    compute_file_digests,
};
pub use virtual_tree::{EntryPreview, VirtualArchiveTree, VirtualEntry};
pub use volumes::{
    ArchiveVolumeSet, VolumeReader, first_volume_path, open_volume_reader, resolve_rar_volume_set,
    resolve_volume_set,
};

/// Visual and functional classification of a filesystem entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    ParentDir,
    Directory,
    Archive,
    Config,
    File,
}

/// Metadata for a single row in the file explorer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    pub name: String,
    pub path: PathBuf,
    pub kind: EntryKind,
    pub size: Option<u64>,
    pub type_label: String,
    pub modified: String,
}

/// Result of listing a directory for display.
#[derive(Debug, Clone)]
pub struct DirectoryListing {
    pub current_dir: PathBuf,
    pub entries: Vec<FileEntry>,
    pub total_files: usize,
    pub total_bytes: u64,
}

/// Lists entries in `dir`, prepending `..` when a parent directory exists,
/// sorting directories first and then files alphabetically (case-insensitive).
pub fn list_directory(dir: &Path) -> Result<DirectoryListing, DiriangenError> {
    if !dir.exists() {
        return Err(DiriangenError::NotFound(dir.to_path_buf()));
    }
    if !dir.is_dir() {
        return Err(DiriangenError::NotADirectory(dir.to_path_buf()));
    }

    let canonical = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let read_dir = fs::read_dir(&canonical).map_err(|source| DiriangenError::Io {
        path: canonical.clone(),
        source,
    })?;

    let mut dirs = Vec::new();
    let mut files = Vec::new();
    let mut total_files: usize = 0;
    let mut total_bytes: u64 = 0;

    for item in read_dir {
        let Ok(entry) = item else {
            continue;
        };
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let Ok(metadata) = entry.metadata() else {
            continue;
        };

        let modified = metadata
            .modified()
            .ok()
            .map(format_system_time)
            .unwrap_or_default();

        if metadata.is_dir() {
            dirs.push(FileEntry {
                name,
                path,
                kind: EntryKind::Directory,
                size: None,
                type_label: "File Folder".to_string(),
                modified,
            });
        } else {
            let size = metadata.len();
            total_files = total_files.saturating_add(1);
            total_bytes = total_bytes.saturating_add(size);

            let (kind, type_label) = classify_file(&path);
            files.push(FileEntry {
                name,
                path,
                kind,
                size: Some(size),
                type_label,
                modified,
            });
        }
    }

    dirs.sort_by_key(|e| e.name.to_lowercase());
    files.sort_by_key(|e| e.name.to_lowercase());

    let mut entries = Vec::with_capacity(dirs.len().saturating_add(files.len()).saturating_add(1));

    if let Some(parent) = canonical.parent() {
        entries.push(FileEntry {
            name: "..".to_string(),
            path: parent.to_path_buf(),
            kind: EntryKind::ParentDir,
            size: None,
            type_label: "System Folder".to_string(),
            modified: String::new(),
        });
    }

    entries.extend(dirs);
    entries.extend(files);

    Ok(DirectoryListing {
        current_dir: canonical,
        entries,
        total_files,
        total_bytes,
    })
}

/// Formats an integer with thousands commas (e.g. `3493` -> `"3,493"`).
pub fn format_size_with_commas(value: u64) -> String {
    let digits = value.to_string();
    let len = digits.len();
    let mut out = String::with_capacity(len.saturating_add(len / 3));

    for (idx, ch) in digits.chars().enumerate() {
        let remaining = len.saturating_sub(idx);
        if idx > 0 && remaining % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }

    out
}

fn classify_file(path: &Path) -> (EntryKind, String) {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);

    match ext.as_deref() {
        Some("rar") => (EntryKind::Archive, "WinRAR archive".to_string()),
        Some("zip") => (EntryKind::Archive, "ZIP archive".to_string()),
        Some("7z") => (EntryKind::Archive, "7z archive".to_string()),
        Some("tar" | "gz" | "bz2" | "xz" | "zst") => {
            (EntryKind::Archive, "Compressed archive".to_string())
        }
        Some("ini" | "cfg" | "conf" | "toml" | "yaml" | "yml" | "json") => {
            (EntryKind::Config, "Configuration settings".to_string())
        }
        Some(other) if !other.is_empty() => (
            EntryKind::File,
            format!("{} File", other.to_ascii_uppercase()),
        ),
        _ => (EntryKind::File, "File".to_string()),
    }
}

fn format_system_time(time: SystemTime) -> String {
    let dt: DateTime<Local> = time.into();
    dt.format("%-m/%-d/%Y %-I:%M %p").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_sizes_with_commas() {
        assert_eq!(format_size_with_commas(0), "0");
        assert_eq!(format_size_with_commas(282), "282");
        assert_eq!(format_size_with_commas(3211), "3,211");
        assert_eq!(format_size_with_commas(1_234_567), "1,234,567");
    }

    #[test]
    fn classifies_archives_and_configs() {
        assert_eq!(classify_file(Path::new("arkey.rar")).0, EntryKind::Archive);
        assert_eq!(classify_file(Path::new("backup.7z")).0, EntryKind::Archive);
        assert_eq!(classify_file(Path::new("desktop.ini")).0, EntryKind::Config);
        assert_eq!(classify_file(Path::new("readme.txt")).0, EntryKind::File);
    }

    #[test]
    fn lists_current_workspace_directory() {
        let listing = list_directory(Path::new("."));
        assert!(listing.is_ok());
        if let Ok(listing) = listing {
            assert!(!listing.entries.is_empty());
        }
    }
}
