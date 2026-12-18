//! Pure-Rust RAR4 / RAR5 / RAR7 archive backend for `diriangen-core`.
//!
//! Replaces `rar-reader` with an in-house `#![forbid(unsafe_code)]` implementation supporting:
//! - RAR4 & RAR5/RAR7 header parsing, CRC validation, SFX scanning, and multi-volume sets
//! - AES-256-CBC (RAR5) and AES-128-CBC (RAR4) data & header decryption
//! - Solid archive state tracking with cooperative cancellation
//! - Selective extraction, `TestOptions` continue-on-error, and bounded entry previews

pub mod crypto;
pub mod headers4;
pub mod headers5;
pub mod rar4;
pub mod rar5;
pub mod signature;
pub mod volumes;

use std::fs::{self, File};
use std::io::{self, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::{DateTime, NaiveDate, Utc};

use crate::context::{OperationContext, ProgressTracker};
use crate::crypto::SecretString;
use crate::error::DiriangenError;
use crate::extract_policy::{
    ExtractFileOutcome, ExtractOptions, ExtractReport, ExtractWriterRequest, PathMode,
    extract_with_writer, resolve_effective_root_for_entries, resolve_entry_target,
};
use crate::format::{ArchiveBackend, ArchiveEntryInfo, ArchiveOptions, FormatId, TestReport};
use crate::formats::rar::crypto::{
    RarDecryptReader, derive_rar4_keys, derive_rar5_keys, tweak_rar5_crc32, verify_rar5_psw_check,
};
use crate::formats::rar::headers4::{Rar4Archive, Rar4Entry, parse_rar4_archive};
use crate::formats::rar::headers5::{Rar5Archive, Rar5Entry, parse_rar5_archive};
use crate::formats::rar::rar4::Rar4SolidState;
use crate::formats::rar::rar5::Rar5SolidState;
use crate::formats::rar::signature::{DEFAULT_SFX_MAX_SEARCH, RarVersion, find_signature};
use crate::formats::rar::volumes::{SpanReader, resolve_rar_volumes};
use crate::path_guard::{CopyProgressMeta, check_compression_ratio, sanitize_relative_path};
use crate::test_audit::{BackendTestOutcome, TestIssue, TestOptions};
use crate::virtual_tree::{EntryPreview, normalize_archive_entry_path};

/// Unified parsed RAR archive (either RAR4 or RAR5/RAR7).
pub enum ParsedRarArchive {
    Rar4(Rar4Archive),
    Rar5(Rar5Archive),
}

impl ParsedRarArchive {
    /// Opens and parses a RAR4 or RAR5/RAR7 archive (single or multi-volume).
    pub fn open(
        archive_path: &Path,
        password: Option<&SecretString>,
        max_entries: usize,
    ) -> Result<Self, DiriangenError> {
        let volumes = resolve_rar_volumes(archive_path);
        let first = volumes
            .first()
            .ok_or_else(|| DiriangenError::NotFound(archive_path.to_path_buf()))?;
        let file = File::open(first).map_err(|source| DiriangenError::Io {
            path: first.clone(),
            source,
        })?;
        let mut reader = BufReader::new(file);
        let sig = find_signature(&mut reader, DEFAULT_SFX_MAX_SEARCH)?;
        match sig.version {
            RarVersion::Rar4 => Ok(Self::Rar4(parse_rar4_archive(
                &volumes,
                archive_path,
                password,
                max_entries,
            )?)),
            RarVersion::Rar5 => Ok(Self::Rar5(parse_rar5_archive(
                &volumes,
                archive_path,
                password,
                max_entries,
            )?)),
        }
    }

    pub fn entry_infos(&self) -> Vec<ArchiveEntryInfo> {
        match self {
            Self::Rar4(a) => a
                .entries
                .iter()
                .map(|e| ArchiveEntryInfo {
                    path: e.name.clone(),
                    is_dir: e.is_dir,
                    uncompressed_size: e.uncompressed_size,
                    compressed_size: Some(e.packed_size),
                    crc32: Some(e.crc32),
                    modified: format_dos_time(e.dos_time),
                })
                .collect(),
            Self::Rar5(a) => a
                .entries
                .iter()
                .map(|e| ArchiveEntryInfo {
                    path: e.name.clone(),
                    is_dir: e.is_dir,
                    uncompressed_size: e.uncompressed_size,
                    compressed_size: Some(e.packed_size),
                    crc32: e.crc32,
                    modified: e.unix_mtime.and_then(format_unix_mtime),
                })
                .collect(),
        }
    }
}

pub struct RarBackend;

impl ArchiveBackend for RarBackend {
    fn list(&self, archive_path: &Path) -> Result<Vec<ArchiveEntryInfo>, DiriangenError> {
        self.list_with_password(archive_path, None)
    }

    fn list_with_password(
        &self,
        archive_path: &Path,
        password: Option<&SecretString>,
    ) -> Result<Vec<ArchiveEntryInfo>, DiriangenError> {
        let archive = ParsedRarArchive::open(archive_path, password, 100_000)?;
        Ok(archive.entry_infos())
    }

    fn extract_with_options(
        &self,
        archive_path: &Path,
        dest_dir: &Path,
        opts: &ExtractOptions,
        ctx: &OperationContext,
    ) -> Result<ExtractReport, DiriangenError> {
        let archive = ParsedRarArchive::open(archive_path, opts.password.as_ref(), 100_000)?;
        match archive {
            ParsedRarArchive::Rar4(a) => extract_rar4(&a, archive_path, dest_dir, opts, ctx),
            ParsedRarArchive::Rar5(a) => extract_rar5(&a, archive_path, dest_dir, opts, ctx),
        }
    }

    fn test_detailed(
        &self,
        archive_path: &Path,
        opts: &TestOptions,
        ctx: &OperationContext,
    ) -> Result<BackendTestOutcome, DiriangenError> {
        let archive = ParsedRarArchive::open(archive_path, opts.password.as_ref(), 100_000)?;
        match archive {
            ParsedRarArchive::Rar4(a) => test_rar4(&a, archive_path, opts, ctx),
            ParsedRarArchive::Rar5(a) => test_rar5(&a, archive_path, opts, ctx),
        }
    }

    fn create(
        &self,
        _sources: &[PathBuf],
        _output_path: &Path,
        _exclude_paths: &[PathBuf],
        _opts: &ArchiveOptions,
        _ctx: &OperationContext,
    ) -> Result<(), DiriangenError> {
        Err(DiriangenError::WriteUnsupportedFormat("RAR".to_string()))
    }

    fn read_entry_preview(
        &self,
        archive_path: &Path,
        entry_path: &str,
        max_bytes: usize,
        ctx: &OperationContext,
    ) -> Result<EntryPreview, DiriangenError> {
        let archive = ParsedRarArchive::open(archive_path, ctx.password.as_ref(), 100_000)?;
        let wanted = normalize_archive_entry_path(entry_path)?;

        match archive {
            ParsedRarArchive::Rar4(a) => {
                let mut state =
                    Rar4SolidState::new(a.entries.first().map(|e| e.dict_bits).unwrap_or(20));
                for entry in &a.entries {
                    ctx.cancel_token.check()?;
                    if entry.is_dir || entry.is_symlink {
                        continue;
                    }
                    let is_target =
                        normalize_archive_entry_path(&entry.name).is_ok_and(|p| p == wanted);
                    if !is_target && !a.is_solid {
                        continue;
                    }
                    if is_target {
                        let mut sink = BoundedPreviewWriter::new(max_bytes);
                        let res = decode_rar4_entry(
                            &a.volumes,
                            entry,
                            &mut state,
                            &mut sink,
                            ctx.password.as_ref(),
                            archive_path,
                            ctx,
                        );
                        if sink.bytes.len() == max_bytes && sink.truncated {
                            return Ok(EntryPreview {
                                entry_path: wanted,
                                bytes: sink.bytes,
                                total_size: Some(entry.uncompressed_size),
                                truncated: true,
                            });
                        }
                        res?;
                        return Ok(EntryPreview {
                            entry_path: wanted,
                            bytes: sink.bytes,
                            total_size: Some(entry.uncompressed_size),
                            truncated: sink.truncated,
                        });
                    } else {
                        let mut discard = io::sink();
                        decode_rar4_entry(
                            &a.volumes,
                            entry,
                            &mut state,
                            &mut discard,
                            ctx.password.as_ref(),
                            archive_path,
                            ctx,
                        )?;
                    }
                }
            }
            ParsedRarArchive::Rar5(a) => {
                let dict = a.entries.first().map(|e| e.dict_size).unwrap_or(128 * 1024);
                let mut state = Rar5SolidState::new(dict)?;
                for entry in &a.entries {
                    ctx.cancel_token.check()?;
                    if entry.is_dir || entry.is_symlink {
                        continue;
                    }
                    let is_target =
                        normalize_archive_entry_path(&entry.name).is_ok_and(|p| p == wanted);
                    if !is_target && !a.is_solid {
                        continue;
                    }
                    if is_target {
                        let mut sink = BoundedPreviewWriter::new(max_bytes);
                        let res = decode_rar5_entry(
                            &a.volumes,
                            entry,
                            &mut state,
                            &mut sink,
                            ctx.password.as_ref(),
                            archive_path,
                            ctx,
                        );
                        if sink.bytes.len() == max_bytes && sink.truncated {
                            return Ok(EntryPreview {
                                entry_path: wanted,
                                bytes: sink.bytes,
                                total_size: Some(entry.uncompressed_size),
                                truncated: true,
                            });
                        }
                        res?;
                        return Ok(EntryPreview {
                            entry_path: wanted,
                            bytes: sink.bytes,
                            total_size: Some(entry.uncompressed_size),
                            truncated: sink.truncated,
                        });
                    } else {
                        let mut discard = io::sink();
                        decode_rar5_entry(
                            &a.volumes,
                            entry,
                            &mut state,
                            &mut discard,
                            ctx.password.as_ref(),
                            archive_path,
                            ctx,
                        )?;
                    }
                }
            }
        }

        Err(DiriangenError::NotFound(PathBuf::from(entry_path)))
    }

    fn delete_entries(
        &self,
        _archive_path: &Path,
        _output_path: &Path,
        _targets: &[String],
        _ctx: &OperationContext,
    ) -> Result<usize, DiriangenError> {
        Err(DiriangenError::WriteUnsupportedFormat("RAR".to_string()))
    }
}

fn extract_rar4(
    archive: &Rar4Archive,
    archive_path: &Path,
    dest_dir: &Path,
    opts: &ExtractOptions,
    ctx: &OperationContext,
) -> Result<ExtractReport, DiriangenError> {
    let entry_meta: Vec<(String, bool)> = archive
        .entries
        .iter()
        .map(|e| (e.name.clone(), e.is_dir))
        .collect();
    let effective_root =
        resolve_effective_root_for_entries(dest_dir, archive_path, opts.path_mode, &entry_meta)?;
    fs::create_dir_all(&effective_root).map_err(|source| DiriangenError::Io {
        path: effective_root.clone(),
        source,
    })?;

    let total_uncompressed: Option<u64> = archive
        .entries
        .iter()
        .filter(|e| !e.is_dir && !e.is_symlink)
        .try_fold(0u64, |acc, e| acc.checked_add(e.uncompressed_size));
    let tracker = ProgressTracker::new(total_uncompressed, Some(archive.entries.len()));

    let mut state = Rar4SolidState::new(archive.entries.first().map(|e| e.dict_bits).unwrap_or(20));
    let mut total_written = 0u64;
    let mut extracted_files = 0usize;
    let mut extracted_dirs = 0usize;
    let mut skipped_conflicts = 0usize;
    let mut renamed_conflicts = 0usize;

    for (idx, entry) in archive.entries.iter().enumerate() {
        ctx.cancel_token.check()?;
        if entry.is_symlink {
            if !ctx.limits.allow_symlinks {
                return Err(DiriangenError::SymlinkEscape(entry.name.clone()));
            }
            continue;
        }
        let matches = opts.filter.as_ref().is_none_or(|f| f.matches(&entry.name));
        if !matches {
            if !entry.is_dir && archive.is_solid {
                let mut discard = io::sink();
                decode_rar4_entry(
                    &archive.volumes,
                    entry,
                    &mut state,
                    &mut discard,
                    opts.password.as_ref(),
                    archive_path,
                    ctx,
                )?;
            }
            continue;
        }
        if entry.is_dir {
            if opts.path_mode != PathMode::Flatten {
                let target_dir =
                    resolve_entry_target(&effective_root, &entry.name, opts.path_mode)?;
                fs::create_dir_all(&target_dir).map_err(|source| DiriangenError::Io {
                    path: target_dir,
                    source,
                })?;
                extracted_dirs = extracted_dirs.saturating_add(1);
            }
            continue;
        }

        let target_path = resolve_entry_target(&effective_root, &entry.name, opts.path_mode)?;
        let clean_rel = sanitize_relative_path(&entry.name)?;
        let entry_label = clean_rel.to_string_lossy().into_owned();
        let incoming_mtime = dos_time_to_system_time(entry.dos_time);
        let unix_mode = if entry.host_os == 3 {
            Some(entry.file_attr)
        } else {
            None
        };

        let outcome = extract_with_writer(
            ExtractWriterRequest {
                target_path: &target_path,
                archive_path,
                compressed_hint: Some(entry.packed_size),
                incoming_mtime,
                unix_mode,
                opts,
                meta: CopyProgressMeta {
                    entry_name: &entry_label,
                    entries_processed: idx.saturating_add(1),
                    tracker: &tracker,
                },
            },
            ctx,
            &mut total_written,
            |writer| {
                decode_rar4_entry(
                    &archive.volumes,
                    entry,
                    &mut state,
                    writer,
                    opts.password.as_ref(),
                    archive_path,
                    ctx,
                )
            },
        )?;

        match outcome {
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
    }

    Ok(ExtractReport {
        format: FormatId::Rar,
        extracted_files,
        extracted_dirs,
        skipped_conflicts,
        renamed_conflicts,
        total_bytes_extracted: total_written,
    })
}

fn extract_rar5(
    archive: &Rar5Archive,
    archive_path: &Path,
    dest_dir: &Path,
    opts: &ExtractOptions,
    ctx: &OperationContext,
) -> Result<ExtractReport, DiriangenError> {
    let entry_meta: Vec<(String, bool)> = archive
        .entries
        .iter()
        .map(|e| (e.name.clone(), e.is_dir))
        .collect();
    let effective_root =
        resolve_effective_root_for_entries(dest_dir, archive_path, opts.path_mode, &entry_meta)?;
    fs::create_dir_all(&effective_root).map_err(|source| DiriangenError::Io {
        path: effective_root.clone(),
        source,
    })?;

    let total_uncompressed: Option<u64> = archive
        .entries
        .iter()
        .filter(|e| !e.is_dir && !e.is_symlink)
        .try_fold(0u64, |acc, e| acc.checked_add(e.uncompressed_size));
    let tracker = ProgressTracker::new(total_uncompressed, Some(archive.entries.len()));

    let dict = archive
        .entries
        .first()
        .map(|e| e.dict_size)
        .unwrap_or(128 * 1024);
    let mut state = Rar5SolidState::new(dict)?;
    let mut total_written = 0u64;
    let mut extracted_files = 0usize;
    let mut extracted_dirs = 0usize;
    let mut skipped_conflicts = 0usize;
    let mut renamed_conflicts = 0usize;

    for (idx, entry) in archive.entries.iter().enumerate() {
        ctx.cancel_token.check()?;
        if entry.is_symlink {
            if !ctx.limits.allow_symlinks {
                return Err(DiriangenError::SymlinkEscape(entry.name.clone()));
            }
            continue;
        }
        let matches = opts.filter.as_ref().is_none_or(|f| f.matches(&entry.name));
        if !matches {
            if !entry.is_dir && archive.is_solid {
                let mut discard = io::sink();
                decode_rar5_entry(
                    &archive.volumes,
                    entry,
                    &mut state,
                    &mut discard,
                    opts.password.as_ref(),
                    archive_path,
                    ctx,
                )?;
            }
            continue;
        }
        if entry.is_dir {
            if opts.path_mode != PathMode::Flatten {
                let target_dir =
                    resolve_entry_target(&effective_root, &entry.name, opts.path_mode)?;
                fs::create_dir_all(&target_dir).map_err(|source| DiriangenError::Io {
                    path: target_dir,
                    source,
                })?;
                extracted_dirs = extracted_dirs.saturating_add(1);
            }
            continue;
        }

        let target_path = resolve_entry_target(&effective_root, &entry.name, opts.path_mode)?;
        let clean_rel = sanitize_relative_path(&entry.name)?;
        let entry_label = clean_rel.to_string_lossy().into_owned();
        let incoming_mtime = entry.unix_mtime.and_then(unix_to_system_time);
        let unix_mode = if entry.host_os == 1 {
            u32::try_from(entry.file_attr).ok()
        } else {
            None
        };

        let outcome = extract_with_writer(
            ExtractWriterRequest {
                target_path: &target_path,
                archive_path,
                compressed_hint: Some(entry.packed_size),
                incoming_mtime,
                unix_mode,
                opts,
                meta: CopyProgressMeta {
                    entry_name: &entry_label,
                    entries_processed: idx.saturating_add(1),
                    tracker: &tracker,
                },
            },
            ctx,
            &mut total_written,
            |writer| {
                decode_rar5_entry(
                    &archive.volumes,
                    entry,
                    &mut state,
                    writer,
                    opts.password.as_ref(),
                    archive_path,
                    ctx,
                )
            },
        )?;

        match outcome {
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
    }

    Ok(ExtractReport {
        format: FormatId::Rar,
        extracted_files,
        extracted_dirs,
        skipped_conflicts,
        renamed_conflicts,
        total_bytes_extracted: total_written,
    })
}

fn test_rar4(
    archive: &Rar4Archive,
    archive_path: &Path,
    opts: &TestOptions,
    ctx: &OperationContext,
) -> Result<BackendTestOutcome, DiriangenError> {
    let total_entries = archive.entries.len();
    let total_uncompressed: Option<u64> = archive
        .entries
        .iter()
        .filter(|e| !e.is_dir && !e.is_symlink)
        .try_fold(0u64, |acc, e| acc.checked_add(e.uncompressed_size));
    let tracker = ProgressTracker::new(total_uncompressed, Some(total_entries));

    let mut state = Rar4SolidState::new(archive.entries.first().map(|e| e.dict_bits).unwrap_or(20));
    let mut total_verified = 0u64;
    let mut issues = Vec::new();

    for (idx, entry) in archive.entries.iter().enumerate() {
        ctx.cancel_token.check()?;
        if entry.is_symlink {
            let err = DiriangenError::SymlinkEscape(entry.name.clone());
            if opts.continue_on_error {
                issues.push(TestIssue::from_error(entry.name.clone(), &err));
                continue;
            }
            return Err(err);
        }
        let clean_rel = match sanitize_relative_path(&entry.name) {
            Ok(rel) => rel,
            Err(err) => {
                if opts.continue_on_error {
                    issues.push(TestIssue::from_error(entry.name.clone(), &err));
                    continue;
                }
                return Err(err);
            }
        };
        if entry.is_dir {
            continue;
        }

        let entry_label = clean_rel.to_string_lossy().into_owned();
        let mut sink = CountingVerifyWriter {
            entry_bytes: 0,
            total_verified: &mut total_verified,
            entry_label: &entry_label,
            entries_processed: idx.saturating_add(1),
            tracker: &tracker,
            ctx,
            compressed_hint: entry.packed_size,
        };

        if let Err(err) = decode_rar4_entry(
            &archive.volumes,
            entry,
            &mut state,
            &mut sink,
            opts.password.as_ref(),
            archive_path,
            ctx,
        ) {
            if matches!(
                err,
                DiriangenError::Cancelled
                    | DiriangenError::PasswordRequired(_)
                    | DiriangenError::InvalidPassword(_)
            ) {
                return Err(err);
            }
            if opts.continue_on_error {
                issues.push(TestIssue::from_error(entry.name.clone(), &err));
                continue;
            }
            return Err(err);
        }
    }

    Ok(BackendTestOutcome {
        report: TestReport {
            format: FormatId::Rar,
            entries_tested: total_entries,
            total_bytes_verified: total_verified,
        },
        issues,
    })
}

fn test_rar5(
    archive: &Rar5Archive,
    archive_path: &Path,
    opts: &TestOptions,
    ctx: &OperationContext,
) -> Result<BackendTestOutcome, DiriangenError> {
    let total_entries = archive.entries.len();
    let total_uncompressed: Option<u64> = archive
        .entries
        .iter()
        .filter(|e| !e.is_dir && !e.is_symlink)
        .try_fold(0u64, |acc, e| acc.checked_add(e.uncompressed_size));
    let tracker = ProgressTracker::new(total_uncompressed, Some(total_entries));

    let dict = archive
        .entries
        .first()
        .map(|e| e.dict_size)
        .unwrap_or(128 * 1024);
    let mut state = Rar5SolidState::new(dict)?;
    let mut total_verified = 0u64;
    let mut issues = Vec::new();

    for (idx, entry) in archive.entries.iter().enumerate() {
        ctx.cancel_token.check()?;
        if entry.is_symlink {
            let err = DiriangenError::SymlinkEscape(entry.name.clone());
            if opts.continue_on_error {
                issues.push(TestIssue::from_error(entry.name.clone(), &err));
                continue;
            }
            return Err(err);
        }
        let clean_rel = match sanitize_relative_path(&entry.name) {
            Ok(rel) => rel,
            Err(err) => {
                if opts.continue_on_error {
                    issues.push(TestIssue::from_error(entry.name.clone(), &err));
                    continue;
                }
                return Err(err);
            }
        };
        if entry.is_dir {
            continue;
        }

        let entry_label = clean_rel.to_string_lossy().into_owned();
        let mut sink = CountingVerifyWriter {
            entry_bytes: 0,
            total_verified: &mut total_verified,
            entry_label: &entry_label,
            entries_processed: idx.saturating_add(1),
            tracker: &tracker,
            ctx,
            compressed_hint: entry.packed_size,
        };

        if let Err(err) = decode_rar5_entry(
            &archive.volumes,
            entry,
            &mut state,
            &mut sink,
            opts.password.as_ref(),
            archive_path,
            ctx,
        ) {
            if matches!(
                err,
                DiriangenError::Cancelled
                    | DiriangenError::PasswordRequired(_)
                    | DiriangenError::InvalidPassword(_)
            ) {
                return Err(err);
            }
            if opts.continue_on_error {
                issues.push(TestIssue::from_error(entry.name.clone(), &err));
                continue;
            }
            return Err(err);
        }
    }

    Ok(BackendTestOutcome {
        report: TestReport {
            format: FormatId::Rar,
            entries_tested: total_entries,
            total_bytes_verified: total_verified,
        },
        issues,
    })
}

fn decode_rar4_entry<W: Write + ?Sized>(
    volumes: &[PathBuf],
    entry: &Rar4Entry,
    state: &mut Rar4SolidState,
    writer: &mut W,
    password: Option<&SecretString>,
    archive_path: &Path,
    ctx: &OperationContext,
) -> Result<(), DiriangenError> {
    let span_reader = SpanReader::new(volumes.to_vec(), entry.spans.clone())?;
    let mut crc_writer = CrcWriter::new(writer);

    if entry.is_encrypted {
        let pw =
            password.ok_or_else(|| DiriangenError::PasswordRequired(archive_path.to_path_buf()))?;
        let keys = derive_rar4_keys(pw.expose_secret(), entry.salt.as_ref());
        let mut dec = RarDecryptReader::new_rar4(span_reader, &keys.aes_key, &keys.iv);
        state.decompress(
            &mut dec,
            &mut crc_writer,
            entry.uncompressed_size,
            entry.method,
            entry.is_solid,
            &ctx.cancel_token,
        )?;
    } else {
        let mut reader = span_reader;
        state.decompress(
            &mut reader,
            &mut crc_writer,
            entry.uncompressed_size,
            entry.method,
            entry.is_solid,
            &ctx.cancel_token,
        )?;
    }

    let actual_crc = crc_writer.finalize();
    if actual_crc != entry.crc32 {
        if entry.is_encrypted {
            return Err(DiriangenError::InvalidPassword(archive_path.to_path_buf()));
        }
        return Err(DiriangenError::CorruptArchive(format!(
            "RAR4 CRC32 mismatch for '{}' (expected {:#010x}, got {:#010x})",
            entry.name, entry.crc32, actual_crc
        )));
    }
    Ok(())
}

fn decode_rar5_entry<W: Write + ?Sized>(
    volumes: &[PathBuf],
    entry: &Rar5Entry,
    state: &mut Rar5SolidState,
    writer: &mut W,
    password: Option<&SecretString>,
    archive_path: &Path,
    ctx: &OperationContext,
) -> Result<(), DiriangenError> {
    let span_reader = SpanReader::new(volumes.to_vec(), entry.spans.clone())?;
    let mut crc_writer = CrcWriter::new(writer);

    let mut hash_key_for_crc: Option<zeroize::Zeroizing<[u8; 32]>> = None;

    if let Some(crypt) = &entry.crypt {
        let pw =
            password.ok_or_else(|| DiriangenError::PasswordRequired(archive_path.to_path_buf()))?;
        let keys = derive_rar5_keys(pw.expose_secret(), &crypt.salt, crypt.lg2_count)?;
        if let Some((expected_check, expected_csum)) = &crypt.psw_check
            && !verify_rar5_psw_check(&keys, expected_check, expected_csum)
        {
            return Err(DiriangenError::InvalidPassword(archive_path.to_path_buf()));
        }
        if crypt.use_hash_mac {
            hash_key_for_crc = Some(keys.hash_key.clone());
        }
        let mut dec = RarDecryptReader::new_rar5(span_reader, &keys.aes_key, &crypt.iv);
        state.decompress(
            &mut dec,
            &mut crc_writer,
            entry.uncompressed_size,
            entry.method,
            entry.comp_version,
            entry.is_solid,
            &ctx.cancel_token,
        )?;
    } else {
        let mut reader = span_reader;
        state.decompress(
            &mut reader,
            &mut crc_writer,
            entry.uncompressed_size,
            entry.method,
            entry.comp_version,
            entry.is_solid,
            &ctx.cancel_token,
        )?;
    }

    if let Some(expected_crc) = entry.crc32 {
        let raw_crc = crc_writer.finalize();
        let actual_crc = if let Some(hk) = &hash_key_for_crc {
            tweak_rar5_crc32(hk, raw_crc)
        } else {
            raw_crc
        };
        if actual_crc != expected_crc {
            if entry.crypt.is_some() {
                return Err(DiriangenError::InvalidPassword(archive_path.to_path_buf()));
            }
            return Err(DiriangenError::CorruptArchive(format!(
                "RAR5 CRC32 mismatch for '{}' (expected {expected_crc:#010x}, got {actual_crc:#010x})",
                entry.name
            )));
        }
    }
    Ok(())
}

struct CrcWriter<'a, W: ?Sized> {
    inner: &'a mut W,
    hasher: crc32fast::Hasher,
}

impl<'a, W: Write + ?Sized> CrcWriter<'a, W> {
    fn new(inner: &'a mut W) -> Self {
        Self {
            inner,
            hasher: crc32fast::Hasher::new(),
        }
    }

    fn finalize(self) -> u32 {
        self.hasher.finalize()
    }
}

impl<W: Write + ?Sized> Write for CrcWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct CountingVerifyWriter<'a> {
    entry_bytes: u64,
    total_verified: &'a mut u64,
    entry_label: &'a str,
    entries_processed: usize,
    tracker: &'a ProgressTracker,
    ctx: &'a OperationContext,
    compressed_hint: u64,
}

impl Write for CountingVerifyWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.ctx.cancel_token.is_cancelled() {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
        }
        let n = buf.len() as u64;
        self.entry_bytes = self.entry_bytes.saturating_add(n);
        if self.entry_bytes > self.ctx.limits.max_entry_bytes {
            return Err(io::Error::other("zip bomb entry limit exceeded"));
        }
        *self.total_verified = self.total_verified.saturating_add(n);
        if *self.total_verified > self.ctx.limits.max_total_bytes {
            return Err(io::Error::other("zip bomb total limit exceeded"));
        }
        check_compression_ratio(
            Some(self.compressed_hint),
            self.entry_bytes,
            &self.ctx.limits,
        )
        .map_err(|e| io::Error::other(e.to_string()))?;

        self.tracker.emit(
            self.ctx,
            self.entry_label,
            *self.total_verified,
            self.entries_processed,
        );
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct BoundedPreviewWriter {
    bytes: Vec<u8>,
    max_bytes: usize,
    truncated: bool,
}

impl BoundedPreviewWriter {
    fn new(max_bytes: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(max_bytes.min(64 * 1024)),
            max_bytes,
            truncated: false,
        }
    }
}

impl Write for BoundedPreviewWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let remaining = self.max_bytes.saturating_sub(self.bytes.len());
        if remaining == 0 {
            self.truncated = true;
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "preview limit reached",
            ));
        }
        let take = remaining.min(buf.len());
        self.bytes.extend_from_slice(&buf[..take]);
        if take < buf.len() {
            self.truncated = true;
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "preview limit reached",
            ));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn format_dos_time(dos: u32) -> Option<String> {
    let year = ((dos >> 25) & 0x7F) as i32 + 1980;
    let month = (dos >> 21) & 0x0F;
    let day = (dos >> 16) & 0x1F;
    let hour = (dos >> 11) & 0x1F;
    let minute = (dos >> 5) & 0x3F;
    let second = (dos & 0x1F) * 2;
    let date = NaiveDate::from_ymd_opt(year, month, day)?;
    let dt = date.and_hms_opt(hour, minute, second)?;
    Some(dt.format("%Y-%m-%d %H:%M").to_string())
}

fn dos_time_to_system_time(dos: u32) -> Option<SystemTime> {
    let year = ((dos >> 25) & 0x7F) as i32 + 1980;
    let month = (dos >> 21) & 0x0F;
    let day = (dos >> 16) & 0x1F;
    let hour = (dos >> 11) & 0x1F;
    let minute = (dos >> 5) & 0x3F;
    let second = (dos & 0x1F) * 2;
    let dt = NaiveDate::from_ymd_opt(year, month, day)?.and_hms_opt(hour, minute, second)?;
    let secs = dt.and_utc().timestamp();
    unix_to_system_time(secs)
}

fn format_unix_mtime(secs: i64) -> Option<String> {
    DateTime::<Utc>::from_timestamp(secs, 0).map(|dt| dt.format("%Y-%m-%d %H:%M").to_string())
}

fn unix_to_system_time(secs: i64) -> Option<SystemTime> {
    if secs >= 0 {
        UNIX_EPOCH.checked_add(Duration::from_secs(secs as u64))
    } else {
        UNIX_EPOCH.checked_sub(Duration::from_secs(secs.unsigned_abs()))
    }
}
