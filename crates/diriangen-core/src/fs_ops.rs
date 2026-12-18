use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use chrono::Local;
use walkdir::WalkDir;

use crate::context::{OperationContext, ProgressTracker};
use crate::error::DiriangenError;

/// Deletion mode for filesystem targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteMode {
    Trash,
    Permanent,
}

/// Pre-flight count of files, folders, and total bytes to delete.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeleteSummary {
    pub files: usize,
    pub dirs: usize,
    pub total_bytes: u64,
}

/// A single item that could not be deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteFailure {
    pub path: PathBuf,
    pub reason: String,
}

/// Structured outcome returned by `delete_disk_paths`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeleteReport {
    pub deleted_files: usize,
    pub deleted_dirs: usize,
    pub deleted_bytes: u64,
    pub failures: Vec<DeleteFailure>,
}

/// Computes files, directories, and byte totals for `paths` without following symlinks.
pub fn summarize_delete_targets(paths: &[PathBuf]) -> DeleteSummary {
    let mut summary = DeleteSummary::default();
    for path in paths {
        let item = summarize_single_target(path);
        summary.files = summary.files.saturating_add(item.files);
        summary.dirs = summary.dirs.saturating_add(item.dirs);
        summary.total_bytes = summary.total_bytes.saturating_add(item.total_bytes);
    }
    summary
}

fn summarize_single_target(path: &Path) -> DeleteSummary {
    let mut summary = DeleteSummary::default();
    let Ok(meta) = fs::symlink_metadata(path) else {
        return summary;
    };

    if meta.file_type().is_symlink() {
        summary.files = 1;
        return summary;
    }

    if !meta.is_dir() {
        summary.files = 1;
        summary.total_bytes = meta.len();
        return summary;
    }

    for entry in WalkDir::new(path).follow_links(false).into_iter().flatten() {
        let Ok(m) = entry.metadata() else {
            continue;
        };
        if m.file_type().is_symlink() {
            summary.files = summary.files.saturating_add(1);
        } else if m.is_dir() {
            summary.dirs = summary.dirs.saturating_add(1);
        } else {
            summary.files = summary.files.saturating_add(1);
            summary.total_bytes = summary.total_bytes.saturating_add(m.len());
        }
    }

    summary
}

/// Safely deletes `paths` either to the Freedesktop Trash or permanently without following symlinks.
pub fn delete_disk_paths(
    paths: &[PathBuf],
    mode: DeleteMode,
    ctx: &OperationContext,
) -> Result<DeleteReport, DiriangenError> {
    ctx.cancel_token.check()?;
    let total_summary = summarize_delete_targets(paths);
    let tracker = ProgressTracker::new(Some(total_summary.total_bytes), Some(paths.len()));
    let mut report = DeleteReport::default();
    let mut processed_bytes: u64 = 0;

    let trash_root = match mode {
        DeleteMode::Trash => Some(resolve_freedesktop_trash_root()?),
        DeleteMode::Permanent => None,
    };

    for (idx, path) in paths.iter().enumerate() {
        ctx.cancel_token.check()?;
        let label = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        let item_summary = summarize_single_target(path);

        match mode {
            DeleteMode::Trash => {
                if let Some(root) = &trash_root {
                    match move_to_trash_in(path, root) {
                        Ok(()) => {
                            report.deleted_files =
                                report.deleted_files.saturating_add(item_summary.files);
                            report.deleted_dirs =
                                report.deleted_dirs.saturating_add(item_summary.dirs);
                            report.deleted_bytes = report
                                .deleted_bytes
                                .saturating_add(item_summary.total_bytes);
                        }
                        Err(err) => {
                            report.failures.push(DeleteFailure {
                                path: path.clone(),
                                reason: err.to_string(),
                            });
                        }
                    }
                }
            }
            DeleteMode::Permanent => {
                delete_permanent_recursive(path, ctx, &mut report)?;
            }
        }

        processed_bytes = processed_bytes.saturating_add(item_summary.total_bytes);
        tracker.emit(ctx, &label, processed_bytes, idx.saturating_add(1));
    }

    Ok(report)
}

fn delete_permanent_recursive(
    path: &Path,
    ctx: &OperationContext,
    report: &mut DeleteReport,
) -> Result<(), DiriangenError> {
    ctx.cancel_token.check()?;

    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) => {
            report.failures.push(DeleteFailure {
                path: path.to_path_buf(),
                reason: err.to_string(),
            });
            return Ok(());
        }
    };

    // Never follow symlinks: unlink the symlink itself and leave its target untouched.
    if meta.file_type().is_symlink() || !meta.is_dir() {
        let byte_len = if meta.file_type().is_symlink() {
            0
        } else {
            meta.len()
        };
        match fs::remove_file(path) {
            Ok(()) => {
                report.deleted_files = report.deleted_files.saturating_add(1);
                report.deleted_bytes = report.deleted_bytes.saturating_add(byte_len);
            }
            Err(err) => {
                report.failures.push(DeleteFailure {
                    path: path.to_path_buf(),
                    reason: err.to_string(),
                });
            }
        }
        return Ok(());
    }

    let entries = match fs::read_dir(path) {
        Ok(rd) => rd,
        Err(err) => {
            report.failures.push(DeleteFailure {
                path: path.to_path_buf(),
                reason: err.to_string(),
            });
            return Ok(());
        }
    };

    let failures_before = report.failures.len();
    for entry_res in entries {
        ctx.cancel_token.check()?;
        match entry_res {
            Ok(entry) => {
                delete_permanent_recursive(&entry.path(), ctx, report)?;
            }
            Err(err) => {
                report.failures.push(DeleteFailure {
                    path: path.to_path_buf(),
                    reason: err.to_string(),
                });
            }
        }
    }

    if report.failures.len() == failures_before {
        match fs::remove_dir(path) {
            Ok(()) => {
                report.deleted_dirs = report.deleted_dirs.saturating_add(1);
            }
            Err(err) => {
                report.failures.push(DeleteFailure {
                    path: path.to_path_buf(),
                    reason: err.to_string(),
                });
            }
        }
    }

    Ok(())
}

fn resolve_freedesktop_trash_root() -> Result<PathBuf, DiriangenError> {
    if let Ok(xdg_data) = std::env::var("XDG_DATA_HOME")
        && !xdg_data.trim().is_empty()
    {
        return Ok(PathBuf::from(xdg_data).join("Trash"));
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return Ok(PathBuf::from(home).join(".local/share/Trash"));
    }
    Err(DiriangenError::Io {
        path: PathBuf::from("Trash"),
        source: io::Error::new(
            io::ErrorKind::NotFound,
            "neither XDG_DATA_HOME nor HOME is set",
        ),
    })
}

/// Moves `path` into `trash_root` following the Freedesktop Trash specification.
pub fn move_to_trash_in(path: &Path, trash_root: &Path) -> Result<(), DiriangenError> {
    let meta = fs::symlink_metadata(path).map_err(|source| DiriangenError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    let abs_path = resolve_absolute_no_follow(path)?;
    let files_dir = trash_root.join("files");
    let info_dir = trash_root.join("info");

    fs::create_dir_all(&files_dir).map_err(|source| DiriangenError::Io {
        path: files_dir.clone(),
        source,
    })?;
    fs::create_dir_all(&info_dir).map_err(|source| DiriangenError::Io {
        path: info_dir.clone(),
        source,
    })?;

    let base_name = abs_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "trashed".to_string());

    let (dest_file_path, info_file_path, mut info_file) =
        reserve_trash_slot(&files_dir, &info_dir, &base_name)?;

    let encoded_path = percent_encode_trash_path(&abs_path);
    let deletion_date = Local::now().format("%Y-%m-%dT%H:%M:%S").to_string();
    let info_body = format!("[Trash Info]\nPath={encoded_path}\nDeletionDate={deletion_date}\n");

    if let Err(source) = info_file.write_all(info_body.as_bytes()) {
        let _ = fs::remove_file(&info_file_path);
        return Err(DiriangenError::Io {
            path: info_file_path,
            source,
        });
    }
    drop(info_file);

    if let Err(err) = fs::rename(&abs_path, &dest_file_path) {
        if is_cross_device_error(&err) {
            if let Err(copy_err) =
                copy_without_following_symlinks(&abs_path, &dest_file_path, &meta)
            {
                let _ = fs::remove_file(&info_file_path);
                let _ = cleanup_partial_trash_dest(&dest_file_path);
                return Err(copy_err);
            }
            let ctx = OperationContext::new();
            let mut cleanup_report = DeleteReport::default();
            delete_permanent_recursive(&abs_path, &ctx, &mut cleanup_report)?;
            if let Some(fail) = cleanup_report.failures.first() {
                return Err(DiriangenError::Io {
                    path: fail.path.clone(),
                    source: io::Error::other(fail.reason.clone()),
                });
            }
        } else {
            let _ = fs::remove_file(&info_file_path);
            return Err(DiriangenError::Io {
                path: abs_path,
                source: err,
            });
        }
    }

    Ok(())
}

fn resolve_absolute_no_follow(path: &Path) -> Result<PathBuf, DiriangenError> {
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    let cwd = std::env::current_dir().map_err(|source| DiriangenError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(cwd.join(path))
}

fn reserve_trash_slot(
    files_dir: &Path,
    info_dir: &Path,
    base_name: &str,
) -> Result<(PathBuf, PathBuf, File), DiriangenError> {
    for attempt in 0u32..10_000 {
        let candidate = if attempt == 0 {
            base_name.to_string()
        } else {
            format!("{base_name}.{attempt}")
        };
        let dest_path = files_dir.join(&candidate);
        if fs::symlink_metadata(&dest_path).is_ok() {
            continue;
        }
        let info_path = info_dir.join(format!("{candidate}.trashinfo"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&info_path)
        {
            Ok(file) => return Ok((dest_path, info_path, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(source) => {
                return Err(DiriangenError::Io {
                    path: info_path,
                    source,
                });
            }
        }
    }

    Err(DiriangenError::Io {
        path: info_dir.to_path_buf(),
        source: io::Error::new(
            io::ErrorKind::AlreadyExists,
            "unable to allocate unique trash entry name",
        ),
    })
}

fn percent_encode_trash_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut out = String::with_capacity(raw.len());
    for byte in raw.as_bytes() {
        let keep = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/');
        if keep {
            out.push(char::from(*byte));
        } else {
            out.push('%');
            out.push_str(&format!("{byte:02X}"));
        }
    }
    out
}

fn is_cross_device_error(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::CrossesDevices || err.raw_os_error() == Some(18)
}

fn copy_without_following_symlinks(
    src: &Path,
    dest: &Path,
    meta: &fs::Metadata,
) -> Result<(), DiriangenError> {
    if meta.file_type().is_symlink() {
        #[cfg(unix)]
        {
            let target = fs::read_link(src).map_err(|source| DiriangenError::Io {
                path: src.to_path_buf(),
                source,
            })?;
            std::os::unix::fs::symlink(target, dest).map_err(|source| DiriangenError::Io {
                path: dest.to_path_buf(),
                source,
            })?;
            return Ok(());
        }
        #[cfg(not(unix))]
        {
            return Err(DiriangenError::SymlinkEscape(src.display().to_string()));
        }
    }

    if meta.is_dir() {
        fs::create_dir_all(dest).map_err(|source| DiriangenError::Io {
            path: dest.to_path_buf(),
            source,
        })?;
        let entries = fs::read_dir(src).map_err(|source| DiriangenError::Io {
            path: src.to_path_buf(),
            source,
        })?;
        for item in entries {
            let entry = item.map_err(|source| DiriangenError::Io {
                path: src.to_path_buf(),
                source,
            })?;
            let child_src = entry.path();
            let child_dest = dest.join(entry.file_name());
            let child_meta =
                fs::symlink_metadata(&child_src).map_err(|source| DiriangenError::Io {
                    path: child_src.clone(),
                    source,
                })?;
            copy_without_following_symlinks(&child_src, &child_dest, &child_meta)?;
        }
        return Ok(());
    }

    fs::copy(src, dest).map_err(|source| DiriangenError::Io {
        path: dest.to_path_buf(),
        source,
    })?;
    Ok(())
}

fn cleanup_partial_trash_dest(dest: &Path) -> Result<(), DiriangenError> {
    let ctx = OperationContext::new();
    let mut rep = DeleteReport::default();
    delete_permanent_recursive(dest, &ctx, &mut rep)
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn permanent_delete_does_not_follow_symlinks_into_external_dir() {
        let tmp = TempDir::new().expect("tempdir");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).expect("mkdir outside");
        let outside_secret = outside.join("keep.txt");
        fs::write(&outside_secret, b"do not delete").expect("write keep");

        let doomed = tmp.path().join("doomed");
        fs::create_dir_all(&doomed).expect("mkdir doomed");
        fs::write(doomed.join("inner.txt"), b"bye").expect("write inner");

        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, doomed.join("link_out")).expect("symlink");

        let summary = summarize_delete_targets(std::slice::from_ref(&doomed));
        assert_eq!(summary.dirs, 1);
        #[cfg(unix)]
        assert_eq!(summary.files, 2); // inner.txt + symlink (not outside/keep.txt)
        assert_eq!(summary.total_bytes, 3);

        let ctx = OperationContext::new();
        let report = delete_disk_paths(std::slice::from_ref(&doomed), DeleteMode::Permanent, &ctx)
            .expect("delete permanent");
        assert!(report.failures.is_empty());
        assert!(!doomed.exists());
        assert!(
            outside_secret.exists(),
            "symlink target outside deleted tree must remain intact"
        );
    }

    #[test]
    fn freedesktop_trash_creates_files_and_trashinfo_with_collisions() {
        let tmp = TempDir::new().expect("tempdir");
        let trash_root = tmp.path().join("Trash");
        let f1 = tmp.path().join("sample data.txt");
        let sub = tmp.path().join("sub");
        fs::create_dir_all(&sub).expect("mkdir sub");
        let f2 = sub.join("sample data.txt");

        fs::write(&f1, b"first").expect("write f1");
        fs::write(&f2, b"second").expect("write f2");

        move_to_trash_in(&f1, &trash_root).expect("trash f1");
        move_to_trash_in(&f2, &trash_root).expect("trash f2");

        assert!(!f1.exists());
        assert!(!f2.exists());
        assert!(trash_root.join("files/sample data.txt").exists());
        assert!(trash_root.join("files/sample data.txt.1").exists());

        let info1 =
            fs::read_to_string(trash_root.join("info/sample data.txt.trashinfo")).expect("info1");
        assert!(info1.starts_with("[Trash Info]\nPath="));
        assert!(info1.contains("sample%20data.txt\nDeletionDate="));
        assert!(trash_root.join("info/sample data.txt.1.trashinfo").exists());
    }
}
