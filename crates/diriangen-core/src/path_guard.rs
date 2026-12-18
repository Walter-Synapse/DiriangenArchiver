use std::fs;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use crate::context::{OperationContext, ProgressTracker, SecurityLimits};
use crate::error::DiriangenError;

pub const STREAM_BUF_SIZE: usize = 64 * 1024;
const RATIO_CHECK_MIN_BYTES: u64 = 65_536;

/// Sanitizes an archive entry path, rejecting absolute paths, drive prefixes,
/// null bytes, parent-directory (`..`) traversals, and reserved Windows device names.
pub fn sanitize_relative_path(raw_name: &str) -> Result<PathBuf, DiriangenError> {
    if raw_name.is_empty() || raw_name.contains('\0') {
        return Err(DiriangenError::PathTraversal(raw_name.to_string()));
    }

    // Normalize backslashes so Windows-style traversal payloads (e.g. `..\evil`) are rejected on Linux too.
    let normalized = raw_name.replace('\\', "/");

    // Reject Windows drive-letter prefixes (e.g. `C:...`) even when running on POSIX hosts.
    let bytes = normalized.as_bytes();
    if bytes.len() >= 2
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
    {
        return Err(DiriangenError::PathTraversal(raw_name.to_string()));
    }

    let mut clean = PathBuf::new();

    for component in Path::new(&normalized).components() {
        match component {
            Component::Normal(part) => {
                let part_str = part.to_string_lossy();
                if part_str.is_empty() || part_str == ".." || is_reserved_windows_name(&part_str) {
                    return Err(DiriangenError::PathTraversal(raw_name.to_string()));
                }
                clean.push(part);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(DiriangenError::PathTraversal(raw_name.to_string()));
            }
        }
    }

    if clean.as_os_str().is_empty() {
        return Err(DiriangenError::PathTraversal(raw_name.to_string()));
    }

    Ok(clean)
}

fn is_reserved_windows_name(component: &str) -> bool {
    if component.ends_with('.') || component.ends_with(' ') {
        return true;
    }
    let stem = component.split('.').next().unwrap_or("");
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Resolves a sanitized archive path beneath `dest_root` and verifies that no
/// existing directory component along the path is a symlink escaping `dest_root`.
pub fn resolve_safe_destination(
    dest_root: &Path,
    raw_name: &str,
) -> Result<PathBuf, DiriangenError> {
    let rel = sanitize_relative_path(raw_name)?;
    let mut cursor = dest_root.to_path_buf();

    for component in rel.components() {
        cursor.push(component);
        if let Ok(meta) = fs::symlink_metadata(&cursor)
            && meta.file_type().is_symlink()
        {
            return Err(DiriangenError::SymlinkEscape(raw_name.to_string()));
        }
    }

    Ok(cursor)
}

/// Checks whether the uncompressed-to-compressed ratio exceeds `limits.max_compression_ratio`.
pub fn check_compression_ratio(
    compressed: Option<u64>,
    uncompressed: u64,
    limits: &SecurityLimits,
) -> Result<(), DiriangenError> {
    if uncompressed < RATIO_CHECK_MIN_BYTES {
        return Ok(());
    }
    if let (Some(comp), Some(max_ratio)) = (compressed, limits.max_compression_ratio) {
        let effective = comp.max(1);
        let ratio = uncompressed / effective;
        if ratio > max_ratio {
            return Err(DiriangenError::CompressionRatioExceeded {
                max_ratio,
                actual_ratio: ratio,
            });
        }
    }
    Ok(())
}

/// Metadata passed into streaming copy helpers for progress reporting.
pub struct CopyProgressMeta<'a> {
    pub entry_name: &'a str,
    pub entries_processed: usize,
    pub tracker: &'a ProgressTracker,
}

/// Streams bytes from an untrusted archive entry (`extract` / `test`) using a bounded
/// 64 KiB buffer while enforcing cancellation, `max_entry_bytes`, `max_total_bytes`,
/// `max_compression_ratio`, and progress reporting with speed & ETA.
pub fn copy_verified<R: Read + ?Sized, W: Write + ?Sized>(
    reader: &mut R,
    writer: &mut W,
    ctx: &OperationContext,
    total_written: &mut u64,
    compressed_hint: Option<u64>,
    meta: CopyProgressMeta<'_>,
    source_path: &Path,
) -> Result<u64, DiriangenError> {
    let mut buf = [0u8; STREAM_BUF_SIZE];
    let mut entry_written: u64 = 0;

    loop {
        ctx.cancel_token.check()?;

        let read_bytes = reader.read(&mut buf).map_err(|source| DiriangenError::Io {
            path: source_path.to_path_buf(),
            source,
        })?;
        if read_bytes == 0 {
            break;
        }

        let chunk_len = read_bytes as u64;
        entry_written =
            entry_written
                .checked_add(chunk_len)
                .ok_or(DiriangenError::ZipBombLimitExceeded {
                    limit: ctx.limits.max_entry_bytes,
                    actual: u64::MAX,
                })?;
        if entry_written > ctx.limits.max_entry_bytes {
            return Err(DiriangenError::ZipBombLimitExceeded {
                limit: ctx.limits.max_entry_bytes,
                actual: entry_written,
            });
        }

        *total_written =
            total_written
                .checked_add(chunk_len)
                .ok_or(DiriangenError::ZipBombLimitExceeded {
                    limit: ctx.limits.max_total_bytes,
                    actual: u64::MAX,
                })?;
        if *total_written > ctx.limits.max_total_bytes {
            return Err(DiriangenError::ZipBombLimitExceeded {
                limit: ctx.limits.max_total_bytes,
                actual: *total_written,
            });
        }

        check_compression_ratio(compressed_hint, entry_written, &ctx.limits)?;

        if let Some(chunk) = buf.get(..read_bytes) {
            writer
                .write_all(chunk)
                .map_err(|source| DiriangenError::Io {
                    path: source_path.to_path_buf(),
                    source,
                })?;
        }

        meta.tracker
            .emit(ctx, meta.entry_name, *total_written, meta.entries_processed);
    }

    Ok(entry_written)
}

/// Streams bytes from a trusted local file during archive creation (`create`) without
/// Zip-Bomb caps (supporting multi-GB backups), while enforcing cooperative cancellation
/// every 64 KiB and emitting live progress with speed & ETA.
pub fn copy_monitored<R: Read + ?Sized, W: Write + ?Sized>(
    reader: &mut R,
    writer: &mut W,
    ctx: &OperationContext,
    total_written: &mut u64,
    meta: CopyProgressMeta<'_>,
    source_path: &Path,
) -> Result<u64, DiriangenError> {
    let mut buf = [0u8; STREAM_BUF_SIZE];
    let mut entry_written: u64 = 0;

    loop {
        ctx.cancel_token.check()?;

        let read_bytes = reader.read(&mut buf).map_err(|source| DiriangenError::Io {
            path: source_path.to_path_buf(),
            source,
        })?;
        if read_bytes == 0 {
            break;
        }

        let chunk_len = read_bytes as u64;
        entry_written = entry_written.saturating_add(chunk_len);
        *total_written = total_written.saturating_add(chunk_len);

        if let Some(chunk) = buf.get(..read_bytes) {
            writer
                .write_all(chunk)
                .map_err(|source| DiriangenError::Io {
                    path: source_path.to_path_buf(),
                    source,
                })?;
        }

        meta.tracker
            .emit(ctx, meta.entry_name, *total_written, meta.entries_processed);
    }

    Ok(entry_written)
}

/// `Read` adapter that enforces cancellation and emits progress updates on every chunk.
/// Enables streaming APIs like `tar::Builder::append_data` to cancel mid-file on multi-GB inputs.
pub struct MonitoredReader<'a, R: Read> {
    inner: R,
    ctx: &'a OperationContext,
    tracker: &'a ProgressTracker,
    total_processed: &'a mut u64,
    entry_name: &'a str,
    entries_processed: usize,
}

impl<'a, R: Read> MonitoredReader<'a, R> {
    pub fn new(
        inner: R,
        ctx: &'a OperationContext,
        tracker: &'a ProgressTracker,
        total_processed: &'a mut u64,
        entry_name: &'a str,
        entries_processed: usize,
    ) -> Self {
        Self {
            inner,
            ctx,
            tracker,
            total_processed,
            entry_name,
            entries_processed,
        }
    }
}

impl<R: Read> Read for MonitoredReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.ctx.cancel_token.is_cancelled() {
            return Err(io::Error::other("operation cancelled"));
        }

        let cap = buf.len().min(STREAM_BUF_SIZE);
        let slice = match buf.get_mut(..cap) {
            Some(s) => s,
            None => return Ok(0),
        };

        let n = self.inner.read(slice)?;
        if n > 0 {
            *self.total_processed = self.total_processed.saturating_add(n as u64);
            self.tracker.emit(
                self.ctx,
                self.entry_name,
                *self.total_processed,
                self.entries_processed,
            );
        }
        Ok(n)
    }
}
