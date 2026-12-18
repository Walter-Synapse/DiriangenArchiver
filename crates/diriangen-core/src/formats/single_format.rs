use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

use flate2::{Compression, GzBuilder};

use crate::context::{OperationContext, ProgressTracker};
use crate::error::DiriangenError;
use crate::extract_policy::{
    ExtractFileOutcome, ExtractFileRequest, ExtractOptions, ExtractReport, extract_stream_to_file,
    map_stream_corrupt_error, resolve_effective_root, resolve_entry_target,
};
use crate::format::{ArchiveBackend, ArchiveEntryInfo, ArchiveOptions, FormatId, TestReport};
use crate::formats::codecs::{
    CompressionCodec, gzip_header_filename, with_decoded_reader, with_encoded_writer,
};
use crate::path_guard::{CopyProgressMeta, copy_monitored, copy_verified, sanitize_relative_path};
use crate::test_audit::{BackendTestOutcome, TestIssue, TestOptions};
use crate::virtual_tree::{EntryPreview, normalize_archive_entry_path, read_bounded_preview};
use crate::volumes::{resolve_volume_set, volume_set_total_size};

pub struct SingleFileBackend {
    format: FormatId,
    codec: CompressionCodec,
}

impl SingleFileBackend {
    pub fn new(format: FormatId, codec: CompressionCodec) -> Self {
        Self { format, codec }
    }
}

impl ArchiveBackend for SingleFileBackend {
    fn list(&self, archive_path: &Path) -> Result<Vec<ArchiveEntryInfo>, DiriangenError> {
        let inner_name = derive_inner_name(archive_path, self.format, self.codec)?;
        let compressed_size = volume_set_total_size(&resolve_volume_set(archive_path)).ok();

        Ok(vec![ArchiveEntryInfo {
            path: inner_name,
            is_dir: false,
            uncompressed_size: 0,
            compressed_size,
            crc32: None,
            modified: None,
        }])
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
            self.process_single_stream(archive_path, Some(&effective_root), opts, false, ctx)?;
        Ok(report)
    }

    fn test_detailed(
        &self,
        archive_path: &Path,
        opts: &TestOptions,
        ctx: &OperationContext,
    ) -> Result<BackendTestOutcome, DiriangenError> {
        let default_opts = ExtractOptions::default();
        let (report, _, issues) = self.process_single_stream(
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
        _exclude_paths: &[PathBuf],
        opts: &ArchiveOptions,
        ctx: &OperationContext,
    ) -> Result<(), DiriangenError> {
        if !self.format.can_write() {
            return Err(DiriangenError::WriteUnsupportedFormat(
                self.format.display_name().to_string(),
            ));
        }

        if sources.len() != 1 {
            return Err(DiriangenError::SingleFileFormatRequiresOneFile(
                self.format.display_name().to_string(),
            ));
        }

        let Some(src) = sources.first() else {
            return Err(DiriangenError::SingleFileFormatRequiresOneFile(
                self.format.display_name().to_string(),
            ));
        };
        if !src.exists() {
            return Err(DiriangenError::NotFound(src.clone()));
        }

        let meta = fs::symlink_metadata(src).map_err(|source| DiriangenError::Io {
            path: src.clone(),
            source,
        })?;
        if meta.file_type().is_symlink() && !ctx.limits.allow_symlinks {
            return Err(DiriangenError::SymlinkEscape(src.display().to_string()));
        }
        if !meta.is_file() {
            return Err(DiriangenError::SingleFileFormatRequiresOneFile(
                self.format.display_name().to_string(),
            ));
        }

        let src_name = src
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "data".to_string());
        let tracker = ProgressTracker::new(Some(meta.len()), Some(1));

        let out_file = File::create(output_path).map_err(|source| DiriangenError::Io {
            path: output_path.to_path_buf(),
            source,
        })?;
        let buffered = BufWriter::new(out_file);

        let src_file = File::open(src).map_err(|source| DiriangenError::Io {
            path: src.clone(),
            source,
        })?;
        let mut reader = BufReader::new(src_file);
        let mut total_written: u64 = 0;
        let progress_meta = CopyProgressMeta {
            entry_name: &src_name,
            entries_processed: 1,
            tracker: &tracker,
        };

        if self.codec == CompressionCodec::Gzip {
            let level = Compression::new(opts.compression_level.clamp(0, 9));
            let mut encoder = GzBuilder::new()
                .filename(src_name.as_bytes())
                .write(buffered, level);
            copy_monitored(
                &mut reader,
                &mut encoder,
                ctx,
                &mut total_written,
                progress_meta,
                src,
            )?;
            let mut inner = encoder
                .finish()
                .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;
            inner
                .flush()
                .map_err(|err| DiriangenError::CorruptArchive(err.to_string()))?;
            Ok(())
        } else {
            with_encoded_writer(self.codec, buffered, opts.compression_level, |enc| {
                copy_monitored(
                    &mut reader,
                    enc,
                    ctx,
                    &mut total_written,
                    progress_meta,
                    src,
                )?;
                Ok(())
            })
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
        let inner_name = derive_inner_name(archive_path, self.format, self.codec)?;
        let norm_inner = normalize_archive_entry_path(&inner_name)?;
        if norm_inner != target {
            return Err(DiriangenError::NotFound(PathBuf::from(target)));
        }

        with_decoded_reader(self.codec, archive_path, |stream| {
            read_bounded_preview(stream, &target, max_bytes, None, ctx, archive_path)
                .map_err(map_stream_corrupt_error)
        })
    }

    fn delete_entries(
        &self,
        _archive_path: &Path,
        _output_path: &Path,
        _targets: &[String],
        _ctx: &OperationContext,
    ) -> Result<usize, DiriangenError> {
        Err(DiriangenError::WriteUnsupportedFormat(
            self.format.display_name().to_string(),
        ))
    }
}

impl SingleFileBackend {
    fn process_single_stream(
        &self,
        archive_path: &Path,
        dest_dir: Option<&Path>,
        opts: &ExtractOptions,
        continue_on_error: bool,
        ctx: &OperationContext,
    ) -> Result<(TestReport, ExtractReport, Vec<TestIssue>), DiriangenError> {
        let inner_name = derive_inner_name(archive_path, self.format, self.codec)?;
        let clean_rel = sanitize_relative_path(&inner_name)?;

        if dest_dir.is_some()
            && let Some(filter) = &opts.filter
            && !filter.matches(&inner_name)
        {
            return Ok((
                TestReport {
                    format: self.format,
                    entries_tested: 0,
                    total_bytes_verified: 0,
                },
                ExtractReport {
                    format: self.format,
                    extracted_files: 0,
                    extracted_dirs: 0,
                    skipped_conflicts: 0,
                    renamed_conflicts: 0,
                    total_bytes_extracted: 0,
                },
                Vec::new(),
            ));
        }

        let archive_meta = fs::metadata(archive_path).ok();
        let compressed_size = volume_set_total_size(&resolve_volume_set(archive_path)).ok();
        let incoming_mtime = archive_meta.and_then(|m| m.modified().ok());
        let tracker = ProgressTracker::new(None, Some(1));
        let entry_label = clean_rel.to_string_lossy().into_owned();

        let mut extracted_files = 0usize;
        let mut skipped_conflicts = 0usize;
        let mut renamed_conflicts = 0usize;
        let mut total_written: u64 = 0;
        let mut issues = Vec::new();

        if let Some(root) = dest_dir {
            let target_path = resolve_entry_target(root, &inner_name, opts.path_mode)?;
            with_decoded_reader(self.codec, archive_path, |stream| {
                let meta = CopyProgressMeta {
                    entry_name: &entry_label,
                    entries_processed: 1,
                    tracker: &tracker,
                };
                match extract_stream_to_file(
                    stream,
                    ExtractFileRequest {
                        target_path: &target_path,
                        archive_path,
                        compressed_hint: compressed_size,
                        incoming_mtime,
                        unix_mode: None,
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
                Ok(())
            })?;
        } else {
            let res = with_decoded_reader(self.codec, archive_path, |stream| {
                let meta = CopyProgressMeta {
                    entry_name: &entry_label,
                    entries_processed: 1,
                    tracker: &tracker,
                };
                let mut sink = io::sink();
                copy_verified(
                    stream,
                    &mut sink,
                    ctx,
                    &mut total_written,
                    compressed_size,
                    meta,
                    archive_path,
                )
                .map_err(map_stream_corrupt_error)?;
                Ok(())
            });
            if let Err(err) = res {
                if matches!(err, DiriangenError::Cancelled) {
                    return Err(err);
                }
                if continue_on_error {
                    issues.push(TestIssue::from_error(entry_label, &err));
                } else {
                    return Err(err);
                }
            }
        }

        if total_written == 0 && skipped_conflicts == 0 && compressed_size == Some(0) {
            let err = DiriangenError::CorruptArchive("empty compressed stream".to_string());
            if continue_on_error && dest_dir.is_none() {
                issues.push(TestIssue::from_error(inner_name, &err));
            } else {
                return Err(err);
            }
        }

        Ok((
            TestReport {
                format: self.format,
                entries_tested: 1,
                total_bytes_verified: total_written,
            },
            ExtractReport {
                format: self.format,
                extracted_files,
                extracted_dirs: 0,
                skipped_conflicts,
                renamed_conflicts,
                total_bytes_extracted: total_written,
            },
            issues,
        ))
    }
}

fn derive_inner_name(
    archive_path: &Path,
    format: FormatId,
    codec: CompressionCodec,
) -> Result<String, DiriangenError> {
    if codec == CompressionCodec::Gzip
        && let Some(hdr_name) = gzip_header_filename(archive_path)
    {
        // Reject malicious GZIP FNAME headers directly rather than silently falling back.
        let clean = sanitize_relative_path(&hdr_name)?;
        return Ok(clean.to_string_lossy().into_owned());
    }

    let raw_file_name = archive_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    let stripped_volume_name = raw_file_name
        .rsplit_once('.')
        .filter(|(base, suffix)| {
            !base.is_empty() && suffix.len() >= 3 && suffix.bytes().all(|b| b.is_ascii_digit())
        })
        .map(|(base, _)| base)
        .unwrap_or(raw_file_name);
    let file_name = stripped_volume_name;
    let suffix = format!(".{}", format.extension());
    let lower = file_name.to_ascii_lowercase();

    let candidate = if lower.ends_with(&suffix) && file_name.len() > suffix.len() {
        file_name
            .get(..file_name.len().saturating_sub(suffix.len()))
            .unwrap_or("output")
            .to_string()
    } else {
        let stem = archive_path
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("output");
        format!("{stem}.extracted")
    };

    let clean = sanitize_relative_path(&candidate)?;
    Ok(clean.to_string_lossy().into_owned())
}
