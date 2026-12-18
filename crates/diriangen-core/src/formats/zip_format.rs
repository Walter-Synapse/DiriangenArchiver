use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use chrono::{Datelike, Local, NaiveDate, TimeZone, Timelike};
use zip::result::ZipError;
use zip::write::SimpleFileOptions;
use zip::{AesMode, CompressionMethod, ZipArchive, ZipWriter};

use crate::context::{OperationContext, ProgressTracker};
use crate::error::DiriangenError;
use crate::extract_policy::{
    EntryFilter, ExtractFileOutcome, ExtractFileRequest, ExtractOptions, ExtractReport, PathMode,
    extract_stream_to_file, map_stream_corrupt_error, resolve_effective_root, resolve_entry_target,
};
use crate::format::{
    ArchiveBackend, ArchiveEntryInfo, ArchiveOptions, FormatId, TestReport, collect_source_items,
};
use crate::path_guard::{CopyProgressMeta, copy_monitored, copy_verified, sanitize_relative_path};
use crate::test_audit::{BackendTestOutcome, TestIssue, TestOptions};
use crate::virtual_tree::{EntryPreview, normalize_archive_entry_path, read_bounded_preview};
use crate::volumes::open_volume_reader;

pub struct ZipBackend;

impl ArchiveBackend for ZipBackend {
    fn list(&self, archive_path: &Path) -> Result<Vec<ArchiveEntryInfo>, DiriangenError> {
        let (_vol_set, volume_reader) = open_volume_reader(archive_path)?;
        let mut archive = ZipArchive::new(BufReader::new(volume_reader))
            .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;

        let mut entries = Vec::with_capacity(archive.len().min(4096));
        for i in 0..archive.len() {
            let entry = archive
                .by_index_raw(i)
                .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;
            let modified = entry.last_modified().map(|dt| {
                format!(
                    "{}/{}/{} {:02}:{:02}",
                    dt.month(),
                    dt.day(),
                    dt.year(),
                    dt.hour(),
                    dt.minute()
                )
            });

            let entry_path = entry
                .name()
                .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?
                .into_owned();
            entries.push(ArchiveEntryInfo {
                path: entry_path,
                is_dir: entry.is_dir(),
                uncompressed_size: entry.size(),
                compressed_size: Some(entry.compressed_size()),
                crc32: Some(entry.crc32()),
                modified,
            });
        }

        Ok(entries)
    }

    fn extract_with_options(
        &self,
        archive_path: &Path,
        dest_dir: &Path,
        opts: &ExtractOptions,
        ctx: &OperationContext,
    ) -> Result<ExtractReport, DiriangenError> {
        let effective_root = resolve_effective_root(dest_dir, archive_path, opts.path_mode)?;
        fs::create_dir_all(&effective_root).map_err(|source| DiriangenError::Io {
            path: effective_root.clone(),
            source,
        })?;
        let (_, report, _) =
            process_zip_entries(archive_path, Some(&effective_root), opts, false, ctx)?;
        Ok(report)
    }

    fn test_detailed(
        &self,
        archive_path: &Path,
        opts: &TestOptions,
        ctx: &OperationContext,
    ) -> Result<BackendTestOutcome, DiriangenError> {
        let default_opts = ExtractOptions {
            password: opts.password.clone(),
            ..ExtractOptions::default()
        };
        let (report, _, issues) = process_zip_entries(
            archive_path,
            None,
            &default_opts,
            opts.continue_on_error,
            ctx,
        )?;
        Ok(BackendTestOutcome { report, issues })
    }

    fn create(
        &self,
        sources: &[PathBuf],
        output_path: &Path,
        exclude_paths: &[PathBuf],
        opts: &ArchiveOptions,
        ctx: &OperationContext,
    ) -> Result<(), DiriangenError> {
        let items = collect_source_items(sources, exclude_paths, ctx)?;
        let total_entries = Some(items.len());
        let total_archive_bytes: Option<u64> = items
            .iter()
            .try_fold(0u64, |acc, item| acc.checked_add(item.size));
        let tracker = ProgressTracker::new(total_archive_bytes, total_entries);

        if let Some(parent) = output_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|source| DiriangenError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }

        let out_file = File::create(output_path).map_err(|source| DiriangenError::Io {
            path: output_path.to_path_buf(),
            source,
        })?;
        let mut writer = ZipWriter::new(BufWriter::new(out_file));

        let file_opts = if opts.compression_level == 0 {
            SimpleFileOptions::default().compression_method(CompressionMethod::Stored)
        } else {
            let level = i64::from(opts.compression_level.clamp(1, 9));
            SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated)
                .compression_level(Some(level))
        };

        let mut total_written: u64 = 0;

        for (idx, item) in items.iter().enumerate() {
            ctx.cancel_token.check()?;
            let entries_done = idx.saturating_add(1);

            let mut item_opts = file_opts;
            if let Ok(meta) = fs::metadata(&item.disk_path) {
                if let Ok(mtime) = meta.modified()
                    && let Some(zip_dt) = system_time_to_zip_datetime(mtime)
                {
                    item_opts = item_opts.last_modified_time(zip_dt);
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    item_opts = item_opts.unix_permissions(meta.permissions().mode());
                }
            }

            if item.is_dir {
                let dir_name = if item.archive_path.ends_with('/') {
                    item.archive_path.clone()
                } else {
                    format!("{}/", item.archive_path)
                };
                writer
                    .add_directory(&dir_name, item_opts)
                    .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;
                tracker.emit(ctx, &item.archive_path, total_written, entries_done);
            } else {
                let mut entry_opts = item_opts;
                if let Some(password) = opts.password.as_ref() {
                    entry_opts =
                        entry_opts.with_aes_encryption(AesMode::Aes256, password.expose_secret());
                }
                writer
                    .start_file(&item.archive_path, entry_opts)
                    .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;
                let src_file =
                    File::open(&item.disk_path).map_err(|source| DiriangenError::Io {
                        path: item.disk_path.clone(),
                        source,
                    })?;
                let mut reader = BufReader::new(src_file);
                copy_monitored(
                    &mut reader,
                    &mut writer,
                    ctx,
                    &mut total_written,
                    CopyProgressMeta {
                        entry_name: &item.archive_path,
                        entries_processed: entries_done,
                        tracker: &tracker,
                    },
                    &item.disk_path,
                )?;
            }
        }

        if let Some(comment) = opts
            .comment
            .as_deref()
            .map(str::trim)
            .filter(|c| !c.is_empty())
        {
            writer
                .set_comment(comment)
                .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;
        }

        writer
            .finish()
            .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;
        Ok(())
    }

    fn read_entry_preview(
        &self,
        archive_path: &Path,
        entry_path: &str,
        max_bytes: usize,
        ctx: &OperationContext,
    ) -> Result<EntryPreview, DiriangenError> {
        let target = normalize_archive_entry_path(entry_path)?;
        let (_vol_set, volume_reader) = open_volume_reader(archive_path)?;
        let mut archive = ZipArchive::new(BufReader::new(volume_reader))
            .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;

        for idx in 0..archive.len() {
            ctx.cancel_token.check()?;
            let (raw_name, is_dir, is_symlink, is_encrypted, total_size) = {
                let raw = archive
                    .by_index_raw(idx)
                    .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;
                let raw_name = raw
                    .name()
                    .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?
                    .into_owned();
                (
                    raw_name,
                    raw.is_dir(),
                    raw.is_symlink(),
                    raw.encrypted(),
                    raw.size(),
                )
            };

            let Ok(norm) = normalize_archive_entry_path(&raw_name) else {
                continue;
            };
            if norm != target || is_dir {
                continue;
            }
            if is_symlink && !ctx.limits.allow_symlinks {
                return Err(DiriangenError::SymlinkEscape(raw_name));
            }
            let mut entry = open_zip_entry(
                &mut archive,
                idx,
                is_encrypted,
                ctx.password.as_ref().map(|p| p.expose_secret()),
                archive_path,
            )?;
            return read_bounded_preview(
                &mut entry,
                &target,
                max_bytes,
                Some(total_size),
                ctx,
                archive_path,
            )
            .map_err(map_stream_corrupt_error);
        }

        Err(DiriangenError::NotFound(PathBuf::from(target)))
    }

    fn delete_entries(
        &self,
        archive_path: &Path,
        output_path: &Path,
        targets: &[String],
        ctx: &OperationContext,
    ) -> Result<usize, DiriangenError> {
        let filter = EntryFilter::new(targets.to_vec());
        let (_vol_set, volume_reader) = open_volume_reader(archive_path)?;
        let mut archive = ZipArchive::new(BufReader::new(volume_reader))
            .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;

        let out_file = File::create(output_path).map_err(|source| DiriangenError::Io {
            path: output_path.to_path_buf(),
            source,
        })?;
        let mut writer = ZipWriter::new(BufWriter::new(out_file));

        let total_entries = archive.len();
        let tracker = ProgressTracker::new(None, Some(total_entries));
        let mut deleted = 0usize;

        for idx in 0..total_entries {
            ctx.cancel_token.check()?;
            let raw = archive
                .by_index_raw(idx)
                .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;
            let raw_name = raw
                .name()
                .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?
                .into_owned();

            if filter.matches(&raw_name) {
                deleted = deleted.saturating_add(1);
            } else {
                writer
                    .raw_copy_file(raw)
                    .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;
            }

            tracker.emit(ctx, &raw_name, 0, idx.saturating_add(1));
        }

        if !archive.comment().is_empty() {
            writer
                .set_comment(String::from_utf8_lossy(archive.comment()).into_owned())
                .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;
        }

        writer
            .finish()
            .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;
        Ok(deleted)
    }
}

fn process_zip_entries(
    archive_path: &Path,
    dest_dir: Option<&Path>,
    opts: &ExtractOptions,
    continue_on_error: bool,
    ctx: &OperationContext,
) -> Result<(TestReport, ExtractReport, Vec<TestIssue>), DiriangenError> {
    let (_vol_set, volume_reader) = open_volume_reader(archive_path)?;
    let mut archive = ZipArchive::new(BufReader::new(volume_reader))
        .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;

    let total_entries = archive.len();
    let total_uncompressed = compute_zip_total_uncompressed(&mut archive);
    let tracker = ProgressTracker::new(total_uncompressed, Some(total_entries));
    let mut total_written: u64 = 0;

    let mut extracted_files = 0usize;
    let mut extracted_dirs = 0usize;
    let mut skipped_conflicts = 0usize;
    let mut renamed_conflicts = 0usize;
    let mut issues = Vec::new();

    for idx in 0..total_entries {
        ctx.cancel_token.check()?;

        // Inspect header via `by_index_raw` so filtered-out ZIP entries are skipped without decompressing.
        let raw_meta = match archive.by_index_raw(idx) {
            Ok(raw) => match raw.name() {
                Ok(name) => (
                    name.into_owned(),
                    raw.is_dir(),
                    raw.is_symlink(),
                    raw.encrypted(),
                    Some(raw.compressed_size()),
                ),
                Err(err) => {
                    let core_err = DiriangenError::CorruptArchive(err.to_string());
                    if continue_on_error && dest_dir.is_none() {
                        issues.push(TestIssue::from_error(format!("entry #{idx}"), &core_err));
                        continue;
                    }
                    return Err(core_err);
                }
            },
            Err(err) => {
                let core_err = DiriangenError::CorruptArchive(err.to_string());
                if continue_on_error && dest_dir.is_none() {
                    issues.push(TestIssue::from_error(format!("entry #{idx}"), &core_err));
                    continue;
                }
                return Err(core_err);
            }
        };
        let (raw_name, is_dir, is_symlink, is_encrypted, compressed_size) = raw_meta;

        if is_symlink && !ctx.limits.allow_symlinks {
            let err = DiriangenError::SymlinkEscape(raw_name.clone());
            if continue_on_error && dest_dir.is_none() {
                issues.push(TestIssue::from_error(raw_name, &err));
                continue;
            }
            return Err(err);
        }

        let clean_rel = match sanitize_relative_path(&raw_name) {
            Ok(rel) => rel,
            Err(err) => {
                if continue_on_error && dest_dir.is_none() {
                    issues.push(TestIssue::from_error(raw_name, &err));
                    continue;
                }
                return Err(err);
            }
        };

        if dest_dir.is_some()
            && let Some(filter) = &opts.filter
            && !filter.matches(&raw_name)
        {
            continue;
        }

        if is_dir {
            if let Some(root) = dest_dir
                && opts.path_mode != PathMode::Flatten
            {
                let target_dir = resolve_entry_target(root, &raw_name, opts.path_mode)?;
                fs::create_dir_all(&target_dir).map_err(|source| DiriangenError::Io {
                    path: target_dir,
                    source,
                })?;
                extracted_dirs = extracted_dirs.saturating_add(1);
            }
            continue;
        }

        let effective_password = opts
            .password
            .as_ref()
            .or(ctx.password.as_ref())
            .map(|p| p.expose_secret());
        let mut entry = match open_zip_entry(
            &mut archive,
            idx,
            is_encrypted,
            effective_password,
            archive_path,
        ) {
            Ok(entry) => entry,
            Err(
                err @ (DiriangenError::PasswordRequired(_) | DiriangenError::InvalidPassword(_)),
            ) => {
                return Err(err);
            }
            Err(err) => {
                if continue_on_error && dest_dir.is_none() {
                    issues.push(TestIssue::from_error(raw_name, &err));
                    continue;
                }
                return Err(err);
            }
        };

        let entry_label = clean_rel.to_string_lossy().into_owned();
        let meta = CopyProgressMeta {
            entry_name: &entry_label,
            entries_processed: idx.saturating_add(1),
            tracker: &tracker,
        };

        if let Some(root) = dest_dir {
            let target_path = resolve_entry_target(root, &raw_name, opts.path_mode)?;
            let incoming_mtime = zip_entry_mtime(entry.last_modified());
            let unix_mode = entry.unix_mode();

            match extract_stream_to_file(
                &mut entry,
                ExtractFileRequest {
                    target_path: &target_path,
                    archive_path,
                    compressed_hint: compressed_size,
                    incoming_mtime,
                    unix_mode,
                    opts,
                    meta,
                },
                ctx,
                &mut total_written,
            )? {
                ExtractFileOutcome::Skipped => {
                    skipped_conflicts = skipped_conflicts.saturating_add(1);
                }
                ExtractFileOutcome::Extracted { renamed, .. } => {
                    extracted_files = extracted_files.saturating_add(1);
                    if renamed {
                        renamed_conflicts = renamed_conflicts.saturating_add(1);
                    }
                }
            }
        } else {
            let mut sink = io::sink();
            let res = copy_verified(
                &mut entry,
                &mut sink,
                ctx,
                &mut total_written,
                compressed_size,
                meta,
                archive_path,
            )
            .map_err(map_stream_corrupt_error);
            if let Err(err) = res {
                if matches!(err, DiriangenError::Cancelled) {
                    return Err(err);
                }
                if continue_on_error {
                    issues.push(TestIssue::from_error(entry_label, &err));
                    continue;
                }
                return Err(err);
            }
        }
    }

    let test_report = TestReport {
        format: FormatId::Zip,
        entries_tested: total_entries,
        total_bytes_verified: total_written,
    };
    let extract_report = ExtractReport {
        format: FormatId::Zip,
        extracted_files,
        extracted_dirs,
        skipped_conflicts,
        renamed_conflicts,
        total_bytes_extracted: total_written,
    };
    Ok((test_report, extract_report, issues))
}

fn zip_entry_mtime(dt: Option<zip::DateTime>) -> Option<SystemTime> {
    let dt = dt?;
    let date = NaiveDate::from_ymd_opt(
        i32::from(dt.year()),
        u32::from(dt.month()),
        u32::from(dt.day()),
    )?;
    let naive = date.and_hms_opt(
        u32::from(dt.hour()),
        u32::from(dt.minute()),
        u32::from(dt.second()),
    )?;
    let local = Local.from_local_datetime(&naive).earliest()?;
    Some(SystemTime::from(local))
}

fn system_time_to_zip_datetime(time: SystemTime) -> Option<zip::DateTime> {
    let dt: chrono::DateTime<Local> = time.into();
    let year = u16::try_from(dt.year()).ok()?;
    let month = u8::try_from(dt.month()).ok()?;
    let day = u8::try_from(dt.day()).ok()?;
    let hour = u8::try_from(dt.hour()).ok()?;
    let minute = u8::try_from(dt.minute()).ok()?;
    let second = u8::try_from(dt.second()).ok()?;
    zip::DateTime::from_date_and_time(year, month, day, hour, minute, second).ok()
}

fn open_zip_entry<'a, R: io::Read + io::Seek>(
    archive: &'a mut ZipArchive<R>,
    idx: usize,
    is_encrypted: bool,
    password: Option<&str>,
    archive_path: &Path,
) -> Result<zip::read::ZipFile<'a, R>, DiriangenError> {
    if !is_encrypted {
        return archive
            .by_index(idx)
            .map_err(|err| DiriangenError::CorruptArchive(err.to_string()));
    }
    let Some(pw) = password.filter(|p| !p.is_empty()) else {
        return Err(DiriangenError::PasswordRequired(archive_path.to_path_buf()));
    };
    archive
        .by_index_decrypt(idx, pw.as_bytes())
        .map_err(|err| match err {
            ZipError::InvalidPassword => {
                DiriangenError::InvalidPassword(archive_path.to_path_buf())
            }
            other => DiriangenError::CorruptArchive(other.to_string()),
        })
}

fn compute_zip_total_uncompressed<R: io::Read + io::Seek>(
    archive: &mut ZipArchive<R>,
) -> Option<u64> {
    let mut sum: u64 = 0;
    for i in 0..archive.len() {
        let entry = archive.by_index_raw(i).ok()?;
        sum = sum.checked_add(entry.size())?;
    }
    Some(sum)
}
