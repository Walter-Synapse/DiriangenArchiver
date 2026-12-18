use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tar::{Archive, Builder, EntryType, Header};

use crate::context::{OperationContext, ProgressTracker};
use crate::error::DiriangenError;
use crate::extract_policy::{
    EntryFilter, ExtractFileOutcome, ExtractFileRequest, ExtractOptions, ExtractReport, PathMode,
    extract_stream_to_file, map_stream_corrupt_error, resolve_effective_root, resolve_entry_target,
};
use crate::format::{
    ArchiveBackend, ArchiveEntryInfo, ArchiveOptions, FormatId, SourceItem, TestReport,
    collect_source_items,
};
use crate::formats::codecs::{CompressionCodec, with_decoded_reader, with_encoded_writer};
use crate::path_guard::{CopyProgressMeta, MonitoredReader, copy_verified, sanitize_relative_path};
use crate::test_audit::{BackendTestOutcome, TestIssue, TestOptions};
use crate::virtual_tree::{EntryPreview, normalize_archive_entry_path, read_bounded_preview};
use crate::volumes::open_volume_reader;

pub struct TarBackend {
    format: FormatId,
}

impl TarBackend {
    pub fn new(format: FormatId) -> Self {
        Self { format }
    }

    fn codec(&self) -> Option<CompressionCodec> {
        match self.format {
            FormatId::TarGz => Some(CompressionCodec::Gzip),
            FormatId::TarXz => Some(CompressionCodec::Xz),
            FormatId::TarZst => Some(CompressionCodec::Zstd),
            FormatId::TarBz2 => Some(CompressionCodec::Bzip2),
            _ => None,
        }
    }

    fn with_tar_stream<T, F>(&self, archive_path: &Path, f: F) -> Result<T, DiriangenError>
    where
        F: FnOnce(&mut dyn Read) -> Result<T, DiriangenError>,
    {
        if let Some(codec) = self.codec() {
            with_decoded_reader(codec, archive_path, f)
        } else if self.format == FormatId::Tar {
            let (_set, volume_reader) = open_volume_reader(archive_path)?;
            let mut reader = BufReader::new(volume_reader);
            f(&mut reader)
        } else {
            Err(DiriangenError::UnsupportedFormat(
                archive_path.to_path_buf(),
            ))
        }
    }
}

impl ArchiveBackend for TarBackend {
    fn list(&self, archive_path: &Path) -> Result<Vec<ArchiveEntryInfo>, DiriangenError> {
        self.with_tar_stream(archive_path, |stream| {
            let mut archive = Archive::new(stream);
            let mut entries = Vec::new();

            let iter = archive
                .entries()
                .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;

            for item in iter {
                let entry = item.map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;
                // `entry.path_bytes()` resolves PAX, GNU LongLink, and USTAR prefix >100 chars.
                let path_bytes = entry.path_bytes();
                let raw_name = std::str::from_utf8(&path_bytes)
                    .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?
                    .to_string();
                let size = entry
                    .header()
                    .size()
                    .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;
                let is_dir = entry.header().entry_type().is_dir();

                entries.push(ArchiveEntryInfo {
                    path: raw_name,
                    is_dir,
                    uncompressed_size: size,
                    compressed_size: None,
                    crc32: None,
                    modified: None,
                });
            }

            Ok(entries)
        })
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
        self.with_tar_stream(archive_path, |stream| {
            let (_, report, _) = process_tar_stream(
                stream,
                self.format,
                archive_path,
                Some(&effective_root),
                opts,
                false,
                ctx,
            )?;
            Ok(report)
        })
    }

    fn test_detailed(
        &self,
        archive_path: &Path,
        opts: &TestOptions,
        ctx: &OperationContext,
    ) -> Result<BackendTestOutcome, DiriangenError> {
        let default_opts = ExtractOptions::default();
        self.with_tar_stream(archive_path, |stream| {
            let (report, _, issues) = process_tar_stream(
                stream,
                self.format,
                archive_path,
                None,
                &default_opts,
                opts.continue_on_error,
                ctx,
            )?;
            Ok(BackendTestOutcome { report, issues })
        })
    }

    fn create(
        &self,
        sources: &[PathBuf],
        output_path: &Path,
        exclude_paths: &[PathBuf],
        opts: &ArchiveOptions,
        ctx: &OperationContext,
    ) -> Result<(), DiriangenError> {
        if !self.format.can_write() {
            return Err(DiriangenError::WriteUnsupportedFormat(
                self.format.display_name().to_string(),
            ));
        }

        let items = collect_source_items(sources, exclude_paths, ctx)?;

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
        let buffered = BufWriter::new(out_file);

        if let Some(codec) = self.codec() {
            with_encoded_writer(codec, buffered, opts.compression_level, |enc| {
                write_tar_items(enc, &items, ctx)
            })
        } else if self.format == FormatId::Tar {
            let mut buffered = buffered;
            write_tar_items(&mut buffered, &items, ctx)?;
            buffered
                .flush()
                .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;
            Ok(())
        } else {
            Err(DiriangenError::WriteUnsupportedFormat(
                self.format.display_name().to_string(),
            ))
        }
    }

    fn read_entry_preview(
        &self,
        archive_path: &Path,
        entry_path: &str,
        max_bytes: usize,
        ctx: &OperationContext,
    ) -> Result<EntryPreview, DiriangenError> {
        let target = normalize_archive_entry_path(entry_path)?;
        self.with_tar_stream(archive_path, |stream| {
            let mut archive = Archive::new(stream);
            let iter = archive
                .entries()
                .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;

            for item in iter {
                ctx.cancel_token.check()?;
                let mut entry =
                    item.map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;
                let entry_type = entry.header().entry_type();
                let path_bytes = entry.path_bytes();
                let raw_name = std::str::from_utf8(&path_bytes)
                    .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?
                    .to_string();

                let Ok(norm) = normalize_archive_entry_path(&raw_name) else {
                    continue;
                };
                if norm != target || entry_type.is_dir() {
                    continue;
                }
                if matches!(entry_type, EntryType::Symlink | EntryType::Link)
                    && !ctx.limits.allow_symlinks
                {
                    return Err(DiriangenError::SymlinkEscape(raw_name));
                }

                let total_size = entry.header().size().ok();
                return read_bounded_preview(
                    &mut entry,
                    &target,
                    max_bytes,
                    total_size,
                    ctx,
                    archive_path,
                )
                .map_err(map_stream_corrupt_error);
            }

            Err(DiriangenError::NotFound(PathBuf::from(target)))
        })
    }

    fn delete_entries(
        &self,
        archive_path: &Path,
        output_path: &Path,
        targets: &[String],
        ctx: &OperationContext,
    ) -> Result<usize, DiriangenError> {
        if !self.format.can_edit() {
            return Err(DiriangenError::WriteUnsupportedFormat(
                self.format.display_name().to_string(),
            ));
        }

        let filter = EntryFilter::new(targets.to_vec());
        let out_file = File::create(output_path).map_err(|source| DiriangenError::Io {
            path: output_path.to_path_buf(),
            source,
        })?;
        let buffered = BufWriter::new(out_file);

        if let Some(codec) = self.codec() {
            let deleted = std::sync::atomic::AtomicUsize::new(0);
            with_encoded_writer(codec, buffered, 6, |enc| {
                self.with_tar_stream(archive_path, |stream| {
                    let count = copy_tar_entries_filtered(stream, enc, &filter, ctx)?;
                    deleted.store(count, std::sync::atomic::Ordering::Relaxed);
                    Ok(())
                })
            })?;
            Ok(deleted.load(std::sync::atomic::Ordering::Relaxed))
        } else if self.format == FormatId::Tar {
            self.with_tar_stream(archive_path, |stream| {
                let mut buffered = buffered;
                let deleted = copy_tar_entries_filtered(stream, &mut buffered, &filter, ctx)?;
                buffered
                    .flush()
                    .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;
                Ok(deleted)
            })
        } else {
            Err(DiriangenError::WriteUnsupportedFormat(
                self.format.display_name().to_string(),
            ))
        }
    }
}

fn copy_tar_entries_filtered<R: Read + ?Sized, W: Write>(
    stream: &mut R,
    writer: W,
    filter: &EntryFilter,
    ctx: &OperationContext,
) -> Result<usize, DiriangenError> {
    let mut archive = Archive::new(stream);
    let iter = archive
        .entries()
        .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;
    let mut builder = Builder::new(writer);
    let tracker = ProgressTracker::new(None, None);
    let mut deleted = 0usize;
    let mut processed = 0usize;

    for item in iter {
        ctx.cancel_token.check()?;
        let mut entry = item.map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;
        let entry_type = entry.header().entry_type();
        let path_bytes = entry.path_bytes();
        let raw_name = std::str::from_utf8(&path_bytes)
            .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?
            .to_string();

        processed = processed.saturating_add(1);
        if filter.matches(&raw_name) {
            deleted = deleted.saturating_add(1);
            tracker.emit(ctx, &raw_name, 0, processed);
            continue;
        }

        if matches!(entry_type, EntryType::Symlink | EntryType::Link) && !ctx.limits.allow_symlinks
        {
            return Err(DiriangenError::SymlinkEscape(raw_name));
        }
        sanitize_relative_path(&raw_name)?;

        let mut header = entry.header().clone();
        if entry_type.is_dir() {
            header.set_size(0);
            builder
                .append_data(&mut header, &raw_name, io::empty())
                .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;
        } else {
            builder
                .append_data(&mut header, &raw_name, &mut entry)
                .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;
        }

        tracker.emit(ctx, &raw_name, 0, processed);
    }

    let mut inner = builder
        .into_inner()
        .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;
    inner
        .flush()
        .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;
    Ok(deleted)
}

fn write_tar_items<W: Write>(
    writer: W,
    items: &[SourceItem],
    ctx: &OperationContext,
) -> Result<(), DiriangenError> {
    let mut builder = Builder::new(writer);
    let total_entries = Some(items.len());
    let total_archive_bytes: Option<u64> = items
        .iter()
        .try_fold(0u64, |acc, item| acc.checked_add(item.size));
    let tracker = ProgressTracker::new(total_archive_bytes, total_entries);
    let mut bytes_processed: u64 = 0;

    for (idx, item) in items.iter().enumerate() {
        ctx.cancel_token.check()?;
        let entries_done = idx.saturating_add(1);

        if item.is_dir {
            builder
                .append_dir(&item.archive_path, &item.disk_path)
                .map_err(|source| DiriangenError::Io {
                    path: item.disk_path.clone(),
                    source,
                })?;
            tracker.emit(ctx, &item.archive_path, bytes_processed, entries_done);
        } else {
            let file = File::open(&item.disk_path).map_err(|source| DiriangenError::Io {
                path: item.disk_path.clone(),
                source,
            })?;
            let meta = file.metadata().map_err(|source| DiriangenError::Io {
                path: item.disk_path.clone(),
                source,
            })?;

            let mut header = Header::new_gnu();
            header.set_metadata(&meta);
            header.set_entry_type(EntryType::Regular);

            let monitored = MonitoredReader::new(
                BufReader::new(file),
                ctx,
                &tracker,
                &mut bytes_processed,
                &item.archive_path,
                entries_done,
            );

            if let Err(source) = builder.append_data(&mut header, &item.archive_path, monitored) {
                ctx.cancel_token.check()?;
                return Err(DiriangenError::Io {
                    path: item.disk_path.clone(),
                    source,
                });
            }
        }
    }

    let mut inner = builder
        .into_inner()
        .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;
    inner
        .flush()
        .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;
    Ok(())
}

fn process_tar_stream<R: Read + ?Sized>(
    stream: &mut R,
    format: FormatId,
    archive_path: &Path,
    dest_dir: Option<&Path>,
    opts: &ExtractOptions,
    continue_on_error: bool,
    ctx: &OperationContext,
) -> Result<(TestReport, ExtractReport, Vec<TestIssue>), DiriangenError> {
    let mut archive = Archive::new(stream);
    let iter = archive
        .entries()
        .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;

    let tracker = ProgressTracker::new(None, None);
    let mut entries_tested: usize = 0;
    let mut total_written: u64 = 0;

    let mut extracted_files = 0usize;
    let mut extracted_dirs = 0usize;
    let mut skipped_conflicts = 0usize;
    let mut renamed_conflicts = 0usize;
    let mut issues = Vec::new();

    for item in iter {
        ctx.cancel_token.check()?;

        let mut entry = match item {
            Ok(entry) => entry,
            Err(err) => {
                let core_err = DiriangenError::CorruptArchive(err.to_string());
                if continue_on_error && dest_dir.is_none() {
                    issues.push(TestIssue::from_error("<tar stream>", &core_err));
                    break;
                }
                return Err(core_err);
            }
        };
        let entry_type = entry.header().entry_type();
        // `entry.path_bytes()` resolves PAX, GNU LongLink, and USTAR prefix >100 chars.
        let path_bytes = entry.path_bytes();
        let raw_name = match std::str::from_utf8(&path_bytes) {
            Ok(name) => name.to_string(),
            Err(err) => {
                let core_err = DiriangenError::CorruptArchive(err.to_string());
                if continue_on_error && dest_dir.is_none() {
                    issues.push(TestIssue::from_error("<invalid utf-8 entry>", &core_err));
                    continue;
                }
                return Err(core_err);
            }
        };

        if matches!(entry_type, EntryType::Symlink | EntryType::Link) && !ctx.limits.allow_symlinks
        {
            let err = DiriangenError::SymlinkEscape(raw_name.clone());
            if continue_on_error && dest_dir.is_none() {
                entries_tested = entries_tested.saturating_add(1);
                issues.push(TestIssue::from_error(raw_name, &err));
                continue;
            }
            return Err(err);
        }

        let clean_rel = match sanitize_relative_path(&raw_name) {
            Ok(rel) => rel,
            Err(err) => {
                if continue_on_error && dest_dir.is_none() {
                    entries_tested = entries_tested.saturating_add(1);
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

        entries_tested = entries_tested.saturating_add(1);

        if entry_type.is_dir() {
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

        let entry_label = clean_rel.to_string_lossy().into_owned();
        let meta = CopyProgressMeta {
            entry_name: &entry_label,
            entries_processed: entries_tested,
            tracker: &tracker,
        };

        if let Some(root) = dest_dir {
            let target_path = resolve_entry_target(root, &raw_name, opts.path_mode)?;
            let incoming_mtime = tar_entry_mtime(&entry);
            let unix_mode = entry.header().mode().ok();

            match extract_stream_to_file(
                &mut entry,
                ExtractFileRequest {
                    target_path: &target_path,
                    archive_path,
                    compressed_hint: None,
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
                None,
                meta,
                archive_path,
            )
            .map_err(map_stream_corrupt_error);
            if let Err(err) = res {
                if matches!(err, DiriangenError::Cancelled) {
                    return Err(err);
                }
                if continue_on_error {
                    let is_stream_desync = matches!(
                        err,
                        DiriangenError::CorruptArchive(_) | DiriangenError::Io { .. }
                    );
                    issues.push(TestIssue::from_error(entry_label, &err));
                    if is_stream_desync {
                        break;
                    }
                    continue;
                }
                return Err(err);
            }
        }
    }

    let test_report = TestReport {
        format,
        entries_tested,
        total_bytes_verified: total_written,
    };
    let extract_report = ExtractReport {
        format,
        extracted_files,
        extracted_dirs,
        skipped_conflicts,
        renamed_conflicts,
        total_bytes_extracted: total_written,
    };
    Ok((test_report, extract_report, issues))
}

fn tar_entry_mtime<R: Read>(entry: &tar::Entry<'_, R>) -> Option<SystemTime> {
    let secs = entry.header().mtime().ok()?;
    UNIX_EPOCH.checked_add(Duration::from_secs(secs))
}
