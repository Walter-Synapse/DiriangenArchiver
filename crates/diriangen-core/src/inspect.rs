use std::collections::HashSet;
use std::fs::{self, File};
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use chrono::{DateTime, Local};
use walkdir::WalkDir;
use zip::ZipArchive;

use crate::context::OperationContext;
use crate::error::DiriangenError;
use crate::format::{FormatId, list_archive_with_password};
use crate::path_guard::sanitize_relative_path;

/// Potential structural or portability anomaly detected inside an archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveAnomaly {
    DuplicateEntry(String),
    NonPortableName(String),
    SymlinkEntry(String),
}

/// Aggregated metadata and telemetry for an inspected archive.
#[derive(Debug, Clone, PartialEq)]
pub struct ArchiveSummary {
    pub path: PathBuf,
    pub format: FormatId,
    pub file_count: usize,
    pub dir_count: usize,
    pub uncompressed_bytes: u64,
    pub compressed_bytes: u64,
    pub compression_ratio_pct: f64,
    pub methods: Vec<String>,
    pub comment: Option<String>,
    pub anomalies: Vec<ArchiveAnomaly>,
}

/// Disk-level properties for a file or folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskItemInfo {
    pub path: PathBuf,
    pub name: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub file_count: usize,
    pub dir_count: usize,
    pub permissions: String,
    pub created: Option<String>,
    pub modified: Option<String>,
    pub kind_label: String,
}

/// Combined inspection report returned by `inspect_path`.
#[derive(Debug, Clone, PartialEq)]
pub struct InspectReport {
    pub disk: DiskItemInfo,
    pub archive: Option<ArchiveSummary>,
}

/// Computes compressed-to-uncompressed percentage (`compressed / uncompressed * 100.0`),
/// safely returning `0.0` when `uncompressed == 0` to avoid division by zero.
pub fn compute_compression_ratio_pct(uncompressed: u64, compressed: u64) -> f64 {
    if uncompressed == 0 {
        return 0.0;
    }
    (compressed as f64 / uncompressed as f64) * 100.0
}

/// Inspects a file or directory on disk, collecting recursive folder counts and,
/// when the target is a recognized archive, detailed `ArchiveSummary` telemetry.
pub fn inspect_path(path: &Path, ctx: &OperationContext) -> Result<InspectReport, DiriangenError> {
    ctx.cancel_token.check()?;
    if !path.exists() {
        return Err(DiriangenError::NotFound(path.to_path_buf()));
    }

    let meta = fs::symlink_metadata(path).map_err(|source| DiriangenError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    let is_dir = meta.is_dir();
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| path.display().to_string());

    let mut size_bytes = if is_dir { 0 } else { meta.len() };
    let mut file_count = usize::from(!is_dir);
    let mut dir_count = 0usize;

    if is_dir {
        for entry_res in WalkDir::new(path).min_depth(1).follow_links(false) {
            ctx.cancel_token.check()?;
            let Ok(entry) = entry_res else {
                continue;
            };
            let Ok(m) = entry.metadata() else {
                continue;
            };
            if m.file_type().is_symlink() {
                file_count = file_count.saturating_add(1);
            } else if m.is_dir() {
                dir_count = dir_count.saturating_add(1);
            } else {
                file_count = file_count.saturating_add(1);
                size_bytes = size_bytes.saturating_add(m.len());
            }
        }
    }

    let permissions = format_permissions(&meta);
    let created = meta.created().ok().map(format_system_time);
    let modified = meta.modified().ok().map(format_system_time);

    let archive = if !is_dir && !meta.file_type().is_symlink() {
        if let Some(format) = FormatId::detect(path) {
            Some(inspect_archive_summary(path, format, meta.len(), ctx)?)
        } else {
            None
        }
    } else {
        None
    };

    let kind_label = if is_dir {
        "Folder".to_string()
    } else if let Some(arch) = &archive {
        format!("{} Archive", arch.format.display_name())
    } else {
        path.extension()
            .and_then(|e| e.to_str())
            .map(|e| format!("{} File", e.to_ascii_uppercase()))
            .unwrap_or_else(|| "File".to_string())
    };

    Ok(InspectReport {
        disk: DiskItemInfo {
            path: path.to_path_buf(),
            name,
            is_dir,
            size_bytes,
            file_count,
            dir_count,
            permissions,
            created,
            modified,
            kind_label,
        },
        archive,
    })
}

fn inspect_archive_summary(
    path: &Path,
    format: FormatId,
    compressed_bytes: u64,
    ctx: &OperationContext,
) -> Result<ArchiveSummary, DiriangenError> {
    ctx.cancel_token.check()?;

    if format == FormatId::Zip {
        return inspect_zip_summary(path, compressed_bytes, ctx);
    }

    let entries = list_archive_with_password(path, ctx.password.as_ref())?;
    let mut file_count = 0usize;
    let mut dir_count = 0usize;
    let mut uncompressed_bytes = 0u64;
    let mut seen_paths = HashSet::with_capacity(entries.len());
    let mut anomalies = Vec::new();

    for entry in entries {
        ctx.cancel_token.check()?;
        if entry.is_dir {
            dir_count = dir_count.saturating_add(1);
        } else {
            file_count = file_count.saturating_add(1);
            uncompressed_bytes = uncompressed_bytes.saturating_add(entry.uncompressed_size);
        }
        if !seen_paths.insert(entry.path.clone()) {
            anomalies.push(ArchiveAnomaly::DuplicateEntry(entry.path.clone()));
        }
        if sanitize_relative_path(&entry.path).is_err() {
            anomalies.push(ArchiveAnomaly::NonPortableName(entry.path));
        }
    }

    Ok(ArchiveSummary {
        path: path.to_path_buf(),
        format,
        file_count,
        dir_count,
        uncompressed_bytes,
        compressed_bytes,
        compression_ratio_pct: compute_compression_ratio_pct(uncompressed_bytes, compressed_bytes),
        methods: vec![format.display_name().to_string()],
        comment: None,
        anomalies,
    })
}

fn inspect_zip_summary(
    path: &Path,
    compressed_bytes: u64,
    ctx: &OperationContext,
) -> Result<ArchiveSummary, DiriangenError> {
    let file = File::open(path).map_err(|source| DiriangenError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut archive = ZipArchive::new(BufReader::new(file))
        .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;

    let comment = {
        let raw = archive.comment();
        let text = String::from_utf8_lossy(raw).trim().to_string();
        (!text.is_empty()).then_some(text)
    };

    let mut file_count = 0usize;
    let mut dir_count = 0usize;
    let mut uncompressed_bytes = 0u64;
    let mut methods = Vec::new();
    let mut seen_paths = HashSet::with_capacity(archive.len());
    let mut anomalies = Vec::new();

    for idx in 0..archive.len() {
        ctx.cancel_token.check()?;
        let entry = archive
            .by_index_raw(idx)
            .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;
        let name = entry
            .name()
            .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?
            .into_owned();

        if entry.is_dir() {
            dir_count = dir_count.saturating_add(1);
        } else {
            file_count = file_count.saturating_add(1);
            uncompressed_bytes = uncompressed_bytes.saturating_add(entry.size());
        }

        let method = format!("{:?}", entry.compression());
        if !methods.contains(&method) {
            methods.push(method);
        }

        if entry.is_symlink() {
            anomalies.push(ArchiveAnomaly::SymlinkEntry(name.clone()));
        }
        if !seen_paths.insert(name.clone()) {
            anomalies.push(ArchiveAnomaly::DuplicateEntry(name.clone()));
        }
        if sanitize_relative_path(&name).is_err() {
            anomalies.push(ArchiveAnomaly::NonPortableName(name));
        }
    }

    Ok(ArchiveSummary {
        path: path.to_path_buf(),
        format: FormatId::Zip,
        file_count,
        dir_count,
        uncompressed_bytes,
        compressed_bytes,
        compression_ratio_pct: compute_compression_ratio_pct(uncompressed_bytes, compressed_bytes),
        methods,
        comment,
        anomalies,
    })
}

fn format_permissions(meta: &fs::Metadata) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        format!("{:04o}", meta.permissions().mode() & 0o7777)
    }
    #[cfg(not(unix))]
    {
        if meta.permissions().readonly() {
            "read-only".to_string()
        } else {
            "read-write".to_string()
        }
    }
}

fn format_system_time(time: SystemTime) -> String {
    let dt: DateTime<Local> = time.into();
    dt.format("%-m/%-d/%Y %-I:%M %p").to_string()
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use crate::{ArchiveOptions, compute_file_digests, create_archive};

    use super::*;

    #[test]
    fn compression_ratio_handles_zero_byte_archives_without_div_by_zero() {
        let zero = compute_compression_ratio_pct(0, 22);
        assert!(zero.is_finite());
        assert_eq!(zero, 0.0);

        let ratio = compute_compression_ratio_pct(1000, 250);
        assert!((ratio - 25.0).abs() < 1e-6);
    }

    #[test]
    fn inspects_zip_with_embedded_comment_and_directory_counts() {
        let tmp = TempDir::new().expect("tempdir");
        let folder = tmp.path().join("docs");
        fs::create_dir_all(&folder).expect("mkdir");
        let f1 = folder.join("a.txt");
        let f2 = folder.join("b.txt");
        fs::write(&f1, b"hello ").expect("write f1");
        fs::write(&f2, b"abc").expect("write f2");

        let ctx = OperationContext::new();
        let digests = compute_file_digests(&f2, &ctx).expect("digests");
        assert_eq!(digests.crc32, 0x3524_41c2);
        assert_eq!(
            digests.sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let dir_report = inspect_path(&folder, &ctx).expect("inspect dir");
        assert!(dir_report.disk.is_dir);
        assert_eq!(dir_report.disk.file_count, 2);
        assert_eq!(dir_report.disk.size_bytes, 9);
        assert!(dir_report.archive.is_none());

        let zip_path = tmp.path().join("commented.zip");
        let opts = ArchiveOptions {
            compression_level: 6,
            comment: Some("Diriangen release bundle".to_string()),
            ..ArchiveOptions::default()
        };
        create_archive(&[folder], &zip_path, FormatId::Zip, &opts, &ctx).expect("create zip");

        let zip_report = inspect_path(&zip_path, &ctx).expect("inspect zip");
        let summary = zip_report.archive.expect("archive summary");
        assert_eq!(summary.format, FormatId::Zip);
        assert_eq!(summary.file_count, 2);
        assert_eq!(summary.uncompressed_bytes, 9);
        assert_eq!(summary.comment.as_deref(), Some("Diriangen release bundle"));
        assert!(summary.anomalies.is_empty());
    }
}
