use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::context::OperationContext;
use crate::crypto::SecretString;
use crate::error::DiriangenError;
use crate::format::FormatId;
use crate::path_guard::{
    CopyProgressMeta, copy_verified, resolve_safe_destination, sanitize_relative_path,
};

/// Policy governing how extraction handles an existing destination file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OverwritePolicy {
    #[default]
    OverwriteAll,
    SkipExisting,
    RenameAuto,
    UpdateNewer,
    FailOnConflict,
}

/// Controls how archived directory hierarchies are mapped onto the destination directory.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PathMode {
    #[default]
    PreservePaths,
    SubdirFromArchive,
    Flatten,
}

/// Selective extraction filter matching exact entry paths or directory prefixes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EntryFilter {
    pub include_paths: Vec<String>,
}

impl EntryFilter {
    /// Creates a filter matching only the provided relative paths or folder prefixes.
    pub fn new(include_paths: Vec<String>) -> Self {
        Self { include_paths }
    }

    /// Returns `true` when `raw_entry_path` satisfies the filter (or when the filter is empty).
    pub fn matches(&self, raw_entry_path: &str) -> bool {
        if self.include_paths.is_empty() {
            return true;
        }
        let entry = normalize_filter_path(raw_entry_path);
        if entry.is_empty() {
            return false;
        }

        self.include_paths.iter().any(|raw_pattern| {
            let pat = normalize_filter_path(raw_pattern);
            if pat.is_empty() {
                return true;
            }
            entry == pat || entry.starts_with(&format!("{pat}/"))
        })
    }
}

fn normalize_filter_path(raw: &str) -> String {
    raw.replace('\\', "/")
        .trim_start_matches("./")
        .trim_matches('/')
        .to_string()
}

/// Configuration controlling selective extraction, conflict resolution, and metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractOptions {
    pub overwrite: OverwritePolicy,
    pub path_mode: PathMode,
    pub filter: Option<EntryFilter>,
    pub preserve_mtime: bool,
    pub preserve_permissions: bool,
    pub keep_broken_files: bool,
    /// Optional password used to decrypt encrypted entries (e.g. 7z AES-256).
    pub password: Option<SecretString>,
}

impl Default for ExtractOptions {
    fn default() -> Self {
        Self {
            overwrite: OverwritePolicy::OverwriteAll,
            path_mode: PathMode::PreservePaths,
            filter: None,
            preserve_mtime: true,
            preserve_permissions: true,
            keep_broken_files: false,
            password: None,
        }
    }
}

/// Detailed summary returned by `extract_archive_with_options`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractReport {
    pub format: FormatId,
    pub extracted_files: usize,
    pub extracted_dirs: usize,
    pub skipped_conflicts: usize,
    pub renamed_conflicts: usize,
    pub total_bytes_extracted: u64,
}

/// Result of resolving a destination file conflict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConflictDecision {
    Write(PathBuf),
    WriteRenamed(PathBuf),
    Skip,
}

/// Parameters for `extract_stream_to_file`.
pub struct ExtractFileRequest<'a> {
    pub target_path: &'a Path,
    pub archive_path: &'a Path,
    pub compressed_hint: Option<u64>,
    pub incoming_mtime: Option<SystemTime>,
    pub unix_mode: Option<u32>,
    pub opts: &'a ExtractOptions,
    pub meta: CopyProgressMeta<'a>,
}

/// Outcome of extracting a single file entry via `extract_stream_to_file`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtractFileOutcome {
    Skipped,
    Extracted { bytes: u64, renamed: bool },
}

/// Strips special POSIX bits (`setuid`, `setgid`, `sticky` = `0o7000`) and guarantees
/// minimum owner read/write (`0o0600`) so files from Windows/read-only archives remain usable.
pub fn sanitize_posix_mode(raw_mode: u32) -> u32 {
    (raw_mode & 0o0777) | 0o0600
}

/// Derives a safe subfolder name from an archive filename (handling `.tar.*` compound
/// extensions and multi-volume suffixes such as `.part1.rar` / `.r00`).
pub fn archive_stem_name(archive_path: &Path) -> String {
    let file_name = archive_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("archive");

    // `sample.part1.rar` / `sample.part02.zip` collapse to the base archive name.
    if let Some((base, _digits, _ext)) = crate::volumes::split_part_name(file_name) {
        return base.to_string();
    }

    // Legacy `sample.r00` / `sample.R01` volumes share the base name of `sample.rar`.
    if let Some((base, ext)) = file_name.rsplit_once('.')
        && crate::volumes::is_old_rar_volume_ext(ext)
        && !base.is_empty()
    {
        return base.to_string();
    }

    // Generic split-volume suffix `archive.001`: strip both the numeric suffix and
    // the archive extension so `<stem>/` matches user expectations (`sample.zip.001` -> `sample`).
    if let Some((base, suffix)) = file_name.rsplit_once('.')
        && suffix.len() >= 3
        && suffix.bytes().all(|b| b.is_ascii_digit())
        && !base.is_empty()
    {
        if let Some(fmt) = FormatId::from_path(archive_path) {
            let ext_suffix = format!(".{}", fmt.extension());
            let lower_base = base.to_ascii_lowercase();
            if lower_base.ends_with(&ext_suffix)
                && base.len() > ext_suffix.len()
                && let Some(stripped) = base.get(..base.len().saturating_sub(ext_suffix.len()))
            {
                return stripped.to_string();
            }
        }
        return base.to_string();
    }

    if let Some(fmt) = FormatId::from_path(archive_path) {
        let suffix = format!(".{}", fmt.extension());
        let lower = file_name.to_ascii_lowercase();
        if lower.ends_with(&suffix) && file_name.len() > suffix.len() {
            return file_name
                .get(..file_name.len().saturating_sub(suffix.len()))
                .unwrap_or("archive")
                .to_string();
        }
    }

    archive_path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("archive")
        .to_string()
}

/// Resolves the effective extraction root directory, guarding `SubdirFromArchive` against escapes.
pub fn resolve_effective_root(
    dest_dir: &Path,
    archive_path: &Path,
    path_mode: PathMode,
) -> Result<PathBuf, DiriangenError> {
    match path_mode {
        PathMode::PreservePaths | PathMode::Flatten => Ok(dest_dir.to_path_buf()),
        PathMode::SubdirFromArchive => {
            let stem = archive_stem_name(archive_path);
            resolve_safe_destination(dest_dir, &stem)
        }
    }
}

/// Returns `true` when every archive entry lives under one top-level directory named `stem`
/// (case-insensitive). Used by `SubdirFromArchive` to avoid double-nesting archives that
/// already package their contents inside a folder with the archive's name.
pub fn archive_has_single_root_named(entries: &[(String, bool)], stem: &str) -> bool {
    if entries.is_empty() || stem.is_empty() {
        return false;
    }
    let mut saw_entry = false;
    for (raw, is_dir) in entries {
        let clean = raw
            .replace('\\', "/")
            .trim_start_matches("./")
            .trim_matches('/')
            .to_string();
        if clean.is_empty() {
            continue;
        }
        saw_entry = true;
        let mut parts = clean.split('/');
        let Some(first) = parts.next() else {
            return false;
        };
        if !first.eq_ignore_ascii_case(stem) {
            return false;
        }
        if parts.next().is_none() && !is_dir {
            return false;
        }
    }
    saw_entry
}

/// Like [`resolve_effective_root`] but avoids creating a redundant `<stem>/` folder when
/// the archive itself already contains exactly one top-level folder with that name.
pub fn resolve_effective_root_for_entries(
    dest_dir: &Path,
    archive_path: &Path,
    path_mode: PathMode,
    entries: &[(String, bool)],
) -> Result<PathBuf, DiriangenError> {
    if path_mode == PathMode::SubdirFromArchive {
        let stem = archive_stem_name(archive_path);
        if archive_has_single_root_named(entries, &stem) {
            return Ok(dest_dir.to_path_buf());
        }
    }
    resolve_effective_root(dest_dir, archive_path, path_mode)
}

/// Resolves an archive entry's target path inside `effective_root` under `path_guard`.
pub fn resolve_entry_target(
    effective_root: &Path,
    raw_name: &str,
    path_mode: PathMode,
) -> Result<PathBuf, DiriangenError> {
    let clean_rel = sanitize_relative_path(raw_name)?;
    match path_mode {
        PathMode::PreservePaths | PathMode::SubdirFromArchive => {
            resolve_safe_destination(effective_root, raw_name)
        }
        PathMode::Flatten => {
            let file_name = clean_rel
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .ok_or_else(|| DiriangenError::PathTraversal(raw_name.to_string()))?;
            resolve_safe_destination(effective_root, &file_name)
        }
    }
}

/// Resolves whether an existing destination file should be overwritten, skipped, renamed, or fail.
pub fn decide_conflict(
    target_path: &Path,
    policy: OverwritePolicy,
    incoming_mtime: Option<SystemTime>,
) -> Result<ConflictDecision, DiriangenError> {
    let meta = match fs::symlink_metadata(target_path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(ConflictDecision::Write(target_path.to_path_buf()));
        }
        Err(source) => {
            return Err(DiriangenError::Io {
                path: target_path.to_path_buf(),
                source,
            });
        }
    };

    if meta.file_type().is_symlink() {
        return Err(DiriangenError::SymlinkEscape(
            target_path.display().to_string(),
        ));
    }

    match policy {
        OverwritePolicy::OverwriteAll => Ok(ConflictDecision::Write(target_path.to_path_buf())),
        OverwritePolicy::SkipExisting => Ok(ConflictDecision::Skip),
        OverwritePolicy::FailOnConflict => {
            Err(DiriangenError::ConflictExists(target_path.to_path_buf()))
        }
        OverwritePolicy::UpdateNewer => {
            let is_newer = match (incoming_mtime, meta.modified().ok()) {
                (Some(inc), Some(existing)) => inc > existing,
                (Some(_), None) => true,
                (None, _) => false,
            };
            if is_newer {
                Ok(ConflictDecision::Write(target_path.to_path_buf()))
            } else {
                Ok(ConflictDecision::Skip)
            }
        }
        OverwritePolicy::RenameAuto => {
            let renamed = next_available_filename(target_path)?;
            Ok(ConflictDecision::WriteRenamed(renamed))
        }
    }
}

fn next_available_filename(target_path: &Path) -> Result<PathBuf, DiriangenError> {
    let parent = target_path.parent().unwrap_or_else(|| Path::new("."));
    let stem = target_path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("file");
    let ext = target_path.extension().and_then(|e| e.to_str());

    for n in 1u32..=1_000_000 {
        let candidate_name = match ext {
            Some(e) if !e.is_empty() => format!("{stem} ({n}).{e}"),
            _ => format!("{stem} ({n})"),
        };
        let candidate = parent.join(candidate_name);
        if fs::symlink_metadata(&candidate).is_err() {
            return Ok(candidate);
        }
    }

    Err(DiriangenError::ConflictExists(target_path.to_path_buf()))
}

/// Shared DRY helper extracting an untrusted stream to disk with TOCTOU-free conflict
/// creation, `copy_verified`, automatic partial-file cleanup (`!keep_broken_files`),
/// and safe metadata restoration.
pub fn extract_stream_to_file<R: Read + ?Sized>(
    reader: &mut R,
    req: ExtractFileRequest<'_>,
    ctx: &OperationContext,
    total_written: &mut u64,
) -> Result<ExtractFileOutcome, DiriangenError> {
    let decision = decide_conflict(req.target_path, req.opts.overwrite, req.incoming_mtime)?;
    let (out_file, final_path, renamed) = match decision {
        ConflictDecision::Skip => return Ok(ExtractFileOutcome::Skipped),
        ConflictDecision::Write(path) => {
            ensure_parent_dir(&path)?;
            let file = if req.opts.overwrite == OverwritePolicy::FailOnConflict {
                open_exclusive_new(&path)?
            } else {
                File::create(&path).map_err(|source| DiriangenError::Io {
                    path: path.clone(),
                    source,
                })?
            };
            (file, path, false)
        }
        ConflictDecision::WriteRenamed(initial_path) => {
            ensure_parent_dir(&initial_path)?;
            let (file, path) = open_unique_renamed(req.target_path, initial_path)?;
            (file, path, true)
        }
    };

    let copy_res = {
        let mut writer = BufWriter::new(&out_file);
        let res = copy_verified(
            reader,
            &mut writer,
            ctx,
            total_written,
            req.compressed_hint,
            req.meta,
            req.archive_path,
        );
        match res {
            Ok(bytes) => writer
                .flush()
                .map(|()| bytes)
                .map_err(|source| DiriangenError::Io {
                    path: final_path.clone(),
                    source,
                }),
            Err(err) => Err(err),
        }
    };

    let bytes = match copy_res {
        Ok(bytes) => bytes,
        Err(err) => {
            drop(out_file);
            if !req.opts.keep_broken_files {
                let _ = fs::remove_file(&final_path);
            }
            return Err(map_stream_corrupt_error(err));
        }
    };

    apply_extracted_metadata(
        &out_file,
        &final_path,
        req.incoming_mtime,
        req.unix_mode,
        req.opts,
    )?;

    Ok(ExtractFileOutcome::Extracted { bytes, renamed })
}

/// Parameters for writer-driven extraction (used by decoders that push bytes to a `Write` sink).
pub struct ExtractWriterRequest<'a> {
    pub target_path: &'a Path,
    pub archive_path: &'a Path,
    pub compressed_hint: Option<u64>,
    pub incoming_mtime: Option<SystemTime>,
    pub unix_mode: Option<u32>,
    pub opts: &'a ExtractOptions,
    pub meta: CopyProgressMeta<'a>,
}

struct CheckedWriter<'a> {
    inner: BufWriter<&'a File>,
    ctx: &'a OperationContext,
    total_written: &'a mut u64,
    entry_written: u64,
    compressed_hint: Option<u64>,
    meta: CopyProgressMeta<'a>,
    stored_error: Option<DiriangenError>,
}

impl CheckedWriter<'_> {
    fn take_error(&mut self) -> Option<DiriangenError> {
        self.stored_error.take()
    }

    fn flush_inner(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl io::Write for CheckedWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Err(err) = self.ctx.cancel_token.check() {
            self.stored_error = Some(err);
            return Err(io::Error::other("cancelled"));
        }
        let chunk_len = buf.len() as u64;
        let next_entry = match self.entry_written.checked_add(chunk_len) {
            Some(v) => v,
            None => {
                self.stored_error = Some(DiriangenError::ZipBombLimitExceeded {
                    limit: self.ctx.limits.max_entry_bytes,
                    actual: u64::MAX,
                });
                return Err(io::Error::other("entry size overflow"));
            }
        };
        if next_entry > self.ctx.limits.max_entry_bytes {
            self.stored_error = Some(DiriangenError::ZipBombLimitExceeded {
                limit: self.ctx.limits.max_entry_bytes,
                actual: next_entry,
            });
            return Err(io::Error::other("entry size limit"));
        }
        let next_total = match self.total_written.checked_add(chunk_len) {
            Some(v) => v,
            None => {
                self.stored_error = Some(DiriangenError::ZipBombLimitExceeded {
                    limit: self.ctx.limits.max_total_bytes,
                    actual: u64::MAX,
                });
                return Err(io::Error::other("total size overflow"));
            }
        };
        if next_total > self.ctx.limits.max_total_bytes {
            self.stored_error = Some(DiriangenError::ZipBombLimitExceeded {
                limit: self.ctx.limits.max_total_bytes,
                actual: next_total,
            });
            return Err(io::Error::other("total size limit"));
        }
        if let Err(err) = crate::path_guard::check_compression_ratio(
            self.compressed_hint,
            next_entry,
            &self.ctx.limits,
        ) {
            self.stored_error = Some(err);
            return Err(io::Error::other("compression ratio limit"));
        }
        if let Err(err) = self.inner.write_all(buf) {
            self.stored_error = Some(DiriangenError::Io {
                path: self.meta.entry_name.into(),
                source: io::Error::new(err.kind(), err.to_string()),
            });
            return Err(err);
        }
        self.entry_written = next_entry;
        *self.total_written = next_total;
        self.meta.tracker.emit(
            self.ctx,
            self.meta.entry_name,
            *self.total_written,
            self.meta.entries_processed,
        );
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Shared writer-driven extraction path mirroring [`extract_stream_to_file`]: resolves
/// conflicts, enforces cancellation/size limits per chunk, cleans up partial files on
/// failure and restores safe metadata on success.
pub fn extract_with_writer<F>(
    req: ExtractWriterRequest<'_>,
    ctx: &OperationContext,
    total_written: &mut u64,
    write_fn: F,
) -> Result<ExtractFileOutcome, DiriangenError>
where
    F: FnOnce(&mut dyn io::Write) -> Result<(), DiriangenError>,
{
    let decision = decide_conflict(req.target_path, req.opts.overwrite, req.incoming_mtime)?;
    let (out_file, final_path, renamed) = match decision {
        ConflictDecision::Skip => return Ok(ExtractFileOutcome::Skipped),
        ConflictDecision::Write(path) => {
            ensure_parent_dir(&path)?;
            let file = if req.opts.overwrite == OverwritePolicy::FailOnConflict {
                open_exclusive_new(&path)?
            } else {
                File::create(&path).map_err(|source| DiriangenError::Io {
                    path: path.clone(),
                    source,
                })?
            };
            (file, path, false)
        }
        ConflictDecision::WriteRenamed(initial_path) => {
            ensure_parent_dir(&initial_path)?;
            let (file, path) = open_unique_renamed(req.target_path, initial_path)?;
            (file, path, true)
        }
    };

    let mut checked = CheckedWriter {
        inner: BufWriter::new(&out_file),
        ctx,
        total_written,
        entry_written: 0,
        compressed_hint: req.compressed_hint,
        meta: req.meta,
        stored_error: None,
    };
    let write_res = write_fn(&mut checked);
    let stored = checked.take_error();
    let flush_res = if stored.is_none() && write_res.is_ok() {
        checked.flush_inner()
    } else {
        Ok(())
    };
    let bytes = checked.entry_written;
    drop(checked);

    if let Some(err) = stored {
        drop(out_file);
        if !req.opts.keep_broken_files {
            let _ = fs::remove_file(&final_path);
        }
        return Err(err);
    }
    if let Err(err) = write_res {
        drop(out_file);
        if !req.opts.keep_broken_files {
            let _ = fs::remove_file(&final_path);
        }
        return Err(err);
    }
    if let Err(source) = flush_res {
        drop(out_file);
        if !req.opts.keep_broken_files {
            let _ = fs::remove_file(&final_path);
        }
        return Err(DiriangenError::Io {
            path: final_path,
            source,
        });
    }

    apply_extracted_metadata(
        &out_file,
        &final_path,
        req.incoming_mtime,
        req.unix_mode,
        req.opts,
    )?;

    Ok(ExtractFileOutcome::Extracted { bytes, renamed })
}

fn ensure_parent_dir(path: &Path) -> Result<(), DiriangenError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|source| DiriangenError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    Ok(())
}

fn open_exclusive_new(path: &Path) -> Result<File, DiriangenError> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|source| {
            if source.kind() == io::ErrorKind::AlreadyExists {
                DiriangenError::ConflictExists(path.to_path_buf())
            } else {
                DiriangenError::Io {
                    path: path.to_path_buf(),
                    source,
                }
            }
        })
}

fn open_unique_renamed(
    original_target: &Path,
    initial_candidate: PathBuf,
) -> Result<(File, PathBuf), DiriangenError> {
    let mut candidate = initial_candidate;
    for _ in 0..64 {
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => return Ok((file, candidate)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                candidate = next_available_filename(original_target)?;
            }
            Err(source) => {
                return Err(DiriangenError::Io {
                    path: candidate,
                    source,
                });
            }
        }
    }
    Err(DiriangenError::ConflictExists(
        original_target.to_path_buf(),
    ))
}

/// Maps streaming `InvalidData` / `UnexpectedEof` I/O errors to `CorruptArchive`.
pub fn map_stream_corrupt_error(err: DiriangenError) -> DiriangenError {
    match err {
        DiriangenError::Io { ref source, .. }
            if matches!(
                source.kind(),
                io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
            ) =>
        {
            DiriangenError::CorruptArchive(source.to_string())
        }
        other => other,
    }
}

/// Applies optional modification time and sanitized POSIX permissions to an extracted file.
pub fn apply_extracted_metadata(
    file: &File,
    path: &Path,
    mtime: Option<SystemTime>,
    unix_mode: Option<u32>,
    opts: &ExtractOptions,
) -> Result<(), DiriangenError> {
    if opts.preserve_mtime
        && let Some(modified) = mtime
    {
        let times = fs::FileTimes::new().set_modified(modified);
        file.set_times(times).map_err(|source| DiriangenError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    }

    if opts.preserve_permissions
        && let Some(raw_mode) = unix_mode
    {
        set_sanitized_permissions(path, raw_mode)?;
    }

    Ok(())
}

#[cfg(unix)]
fn set_sanitized_permissions(path: &Path, raw_mode: u32) -> Result<(), DiriangenError> {
    use std::os::unix::fs::PermissionsExt;

    let safe_mode = sanitize_posix_mode(raw_mode);
    let perms = Permissions::from_mode(safe_mode);
    fs::set_permissions(path, perms).map_err(|source| DiriangenError::Io {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(not(unix))]
fn set_sanitized_permissions(_path: &Path, _raw_mode: u32) -> Result<(), DiriangenError> {
    let _ = Permissions::readonly;
    Ok(())
}
