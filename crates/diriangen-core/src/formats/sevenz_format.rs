//! 7z backend implemented in 100% pure Rust over `sevenz-rust2`.
//!
//! Supports listing, selective extraction with `path_guard`, granular integrity
//! testing, previews and creation with LZMA / LZMA2 / BCJ / Delta / Deflate /
//! Store codecs, solid blocks, dictionary size selection, and AES-256-CBC +
//! SHA-256 encryption (including encrypted headers).

use std::fs::{self, File};
use std::io::{self, BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sevenz_rust2::encoder_options::{
    AesEncoderOptions, DeflateOptions, DeltaOptions, Lzma2Options, LzmaOptions,
};
use sevenz_rust2::{
    ArchiveEntry, ArchiveReader, ArchiveWriter, EncoderConfiguration, EncoderMethod, EntryDecision,
    Password, SourceReader,
};

use crate::context::{OperationContext, ProgressTracker};
use crate::crypto::SecretString;
use crate::error::DiriangenError;
use crate::extract_policy::{
    ExtractFileOutcome, ExtractOptions, ExtractReport, ExtractWriterRequest, PathMode,
    extract_with_writer, resolve_effective_root_for_entries, resolve_entry_target,
};
use crate::format::{
    ArchiveBackend, ArchiveEntryInfo, ArchiveOptions, FormatId, SevenZCodec, TestReport,
    collect_source_items,
};
use crate::path_guard::{CopyProgressMeta, STREAM_BUF_SIZE, sanitize_relative_path};
use crate::test_audit::{BackendTestOutcome, TestIssue, TestOptions};
use crate::virtual_tree::{EntryPreview, normalize_archive_entry_path};
use crate::volumes::{VolumeReader, open_volume_reader};

const READER_MEMORY_LIMIT_KB: usize = 512 * 1024;
const MAX_SOLID_BLOCK_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const FILETIME_UNIX_DIFF: u64 = 134_774 * 86_400 * 10_000_000;

pub struct SevenZBackend;

impl SevenZBackend {
    fn open_reader(
        archive_path: &Path,
        password: Option<&SecretString>,
    ) -> Result<ArchiveReader<VolumeReader>, DiriangenError> {
        let (_set, reader) = open_volume_reader(archive_path)?;
        let pwd = password
            .filter(|p| !p.is_empty())
            .map(|p| Password::from(p.expose_secret()))
            .unwrap_or_else(Password::empty);
        ArchiveReader::new_with_memory_limit(reader, pwd, READER_MEMORY_LIMIT_KB)
            .map_err(|err| map_error(archive_path, err))
    }
}

impl ArchiveBackend for SevenZBackend {
    fn list(&self, archive_path: &Path) -> Result<Vec<ArchiveEntryInfo>, DiriangenError> {
        self.list_with_password(archive_path, None)
    }

    fn list_with_password(
        &self,
        archive_path: &Path,
        password: Option<&SecretString>,
    ) -> Result<Vec<ArchiveEntryInfo>, DiriangenError> {
        let reader = Self::open_reader(archive_path, password)?;
        Ok(reader
            .archive()
            .files
            .iter()
            .map(|entry| ArchiveEntryInfo {
                path: entry.name.clone(),
                is_dir: entry.is_directory,
                uncompressed_size: entry.size,
                compressed_size: (entry.compressed_size > 0).then_some(entry.compressed_size),
                crc32: entry.has_crc.then_some(entry.crc as u32),
                modified: entry_modified_display(entry),
            })
            .collect())
    }

    fn extract_with_options(
        &self,
        archive_path: &Path,
        dest_dir: &Path,
        opts: &ExtractOptions,
        ctx: &OperationContext,
    ) -> Result<ExtractReport, DiriangenError> {
        let password = opts.password.as_ref().or(ctx.password.as_ref());
        let mut reader = Self::open_reader(archive_path, password)?;
        let files = reader.archive().files.clone();
        let entry_meta: Vec<(String, bool)> = files
            .iter()
            .map(|e| (e.name.clone(), e.is_directory))
            .collect();
        let effective_root = resolve_effective_root_for_entries(
            dest_dir,
            archive_path,
            opts.path_mode,
            &entry_meta,
        )?;
        fs::create_dir_all(&effective_root).map_err(|source| DiriangenError::Io {
            path: effective_root.clone(),
            source,
        })?;

        let total_uncompressed: Option<u64> = files
            .iter()
            .filter(|e| !e.is_directory)
            .try_fold(0u64, |acc, e| acc.checked_add(e.size));
        let tracker = ProgressTracker::new(total_uncompressed, Some(files.len()));

        let mut total_written = 0u64;
        let mut extracted_files = 0usize;
        let mut extracted_dirs = 0usize;
        let mut skipped_conflicts = 0usize;
        let mut renamed_conflicts = 0usize;
        let mut stored_error: Option<DiriangenError> = None;

        let is_solid = reader.archive().is_solid;
        let iteration = reader.for_each_entries_with_decision(|entry, stream| {
            if let Err(err) = ctx.cancel_token.check() {
                stored_error = Some(err);
                return Err(sevenz_rust2::Error::Other("cancelled".into()));
            }
            if entry.is_directory {
                if opts.path_mode != PathMode::Flatten {
                    match resolve_entry_target(&effective_root, &entry.name, opts.path_mode) {
                        Ok(target_dir) => {
                            if let Err(source) = fs::create_dir_all(&target_dir) {
                                stored_error = Some(DiriangenError::Io {
                                    path: target_dir,
                                    source,
                                });
                                return Err(sevenz_rust2::Error::Other("mkdir failed".into()));
                            }
                            extracted_dirs = extracted_dirs.saturating_add(1);
                        }
                        Err(err) => {
                            stored_error = Some(err);
                            return Err(sevenz_rust2::Error::Other("unsafe directory".into()));
                        }
                    }
                }
                return Ok(EntryDecision::Continue);
            }

            if let Some(filter) = &opts.filter
                && !filter.matches(&entry.name)
            {
                // Non-solid 7z blocks hold a single entry, so skipping the block is safe;
                // solid blocks must continue draining to reach later entries.
                return Ok(if is_solid {
                    EntryDecision::Continue
                } else {
                    EntryDecision::SkipBlock
                });
            }

            let clean_rel = match sanitize_relative_path(&entry.name) {
                Ok(rel) => rel,
                Err(err) => {
                    stored_error = Some(err);
                    return Err(sevenz_rust2::Error::Other("unsafe entry path".into()));
                }
            };
            let entry_label = clean_rel.to_string_lossy().into_owned();
            let target_path =
                match resolve_entry_target(&effective_root, &entry.name, opts.path_mode) {
                    Ok(path) => path,
                    Err(err) => {
                        stored_error = Some(err);
                        return Err(sevenz_rust2::Error::Other("unsafe target path".into()));
                    }
                };
            let compressed_hint = (entry.compressed_size > 0).then_some(entry.compressed_size);
            let unix_mode = unix_mode_from_attributes(entry);
            let entries_processed = extracted_files
                .saturating_add(extracted_dirs)
                .saturating_add(skipped_conflicts)
                .saturating_add(renamed_conflicts)
                .saturating_add(1);

            let outcome = extract_with_writer(
                ExtractWriterRequest {
                    target_path: &target_path,
                    archive_path,
                    compressed_hint,
                    incoming_mtime: entry_modified_time(entry),
                    unix_mode,
                    opts,
                    meta: CopyProgressMeta {
                        entry_name: &entry_label,
                        entries_processed,
                        tracker: &tracker,
                    },
                },
                ctx,
                &mut total_written,
                |writer| copy_stream(stream, writer, ctx, archive_path),
            );
            match outcome {
                Ok(ExtractFileOutcome::Skipped) => {
                    skipped_conflicts = skipped_conflicts.saturating_add(1);
                }
                Ok(ExtractFileOutcome::Extracted { renamed, .. }) => {
                    extracted_files = extracted_files.saturating_add(1);
                    if renamed {
                        renamed_conflicts = renamed_conflicts.saturating_add(1);
                    }
                }
                Err(err) => {
                    stored_error = Some(err);
                    return Err(sevenz_rust2::Error::Other("extract failed".into()));
                }
            }
            Ok(EntryDecision::Continue)
        });

        if let Some(err) = stored_error {
            return Err(err);
        }
        if let Err(err) = iteration {
            return Err(map_error(archive_path, err));
        }

        Ok(ExtractReport {
            format: FormatId::SevenZ,
            extracted_files,
            extracted_dirs,
            skipped_conflicts,
            renamed_conflicts,
            total_bytes_extracted: total_written,
        })
    }

    fn test_detailed(
        &self,
        archive_path: &Path,
        opts: &TestOptions,
        ctx: &OperationContext,
    ) -> Result<BackendTestOutcome, DiriangenError> {
        let password_secret = opts.password.as_ref().or(ctx.password.as_ref());
        let (_set, mut source) = open_volume_reader(archive_path)?;
        let password = password_secret
            .filter(|p| !p.is_empty())
            .map(|p| Password::from(p.expose_secret()))
            .unwrap_or_else(Password::empty);
        let archive = sevenz_rust2::Archive::read_with_memory_limit(
            &mut source,
            &password,
            READER_MEMORY_LIMIT_KB,
        )
        .map_err(|err| map_error(archive_path, err))?;
        let files = &archive.files;
        let total_entries = files.len();
        let total_uncompressed: Option<u64> = files
            .iter()
            .filter(|e| !e.is_directory)
            .try_fold(0u64, |acc, e| acc.checked_add(e.size));
        let tracker = ProgressTracker::new(total_uncompressed, Some(total_entries));

        let mut total_verified = 0u64;
        let mut entries_tested = 0usize;
        let mut issues = Vec::new();
        let mut stored_error: Option<DiriangenError> = None;
        let thread_count = 1u32;

        for block_index in 0..archive.blocks.len() {
            ctx.cancel_token.check()?;
            let mut callback_handled = false;
            let decoder = sevenz_rust2::BlockDecoder::new_with_memory_limit(
                thread_count,
                READER_MEMORY_LIMIT_KB,
                block_index,
                &archive,
                &password,
                &mut source,
            );
            let mut each = |entry: &ArchiveEntry, stream: &mut dyn Read| {
                if let Err(err) = ctx.cancel_token.check() {
                    stored_error = Some(err);
                    return Err(sevenz_rust2::Error::Other("cancelled".into()));
                }
                if entry.is_directory {
                    return Ok(true);
                }
                entries_tested = entries_tested.saturating_add(1);
                let entry_label = match sanitize_relative_path(&entry.name) {
                    Ok(p) => p.to_string_lossy().into_owned(),
                    Err(err) => {
                        if opts.continue_on_error {
                            issues.push(TestIssue::from_error(entry.name.clone(), &err));
                            callback_handled = true;
                            return Err(sevenz_rust2::Error::Other("unsafe entry".into()));
                        }
                        stored_error = Some(err);
                        return Err(sevenz_rust2::Error::Other("unsafe entry".into()));
                    }
                };
                let compressed_hint = (entry.compressed_size > 0).then_some(entry.compressed_size);
                let meta = CopyProgressMeta {
                    entry_name: &entry_label,
                    entries_processed: entries_tested,
                    tracker: &tracker,
                };
                let mut sink = io::sink();
                let res = crate::path_guard::copy_verified(
                    stream,
                    &mut sink,
                    ctx,
                    &mut total_verified,
                    compressed_hint,
                    meta,
                    archive_path,
                );
                if let Err(err) = res {
                    if matches!(err, DiriangenError::Cancelled) {
                        stored_error = Some(err);
                        return Err(sevenz_rust2::Error::Other("cancelled".into()));
                    }
                    if opts.continue_on_error {
                        issues.push(TestIssue::from_error(entry_label, &err));
                        callback_handled = true;
                        return Err(sevenz_rust2::Error::Other("entry failed".into()));
                    }
                    stored_error = Some(err);
                    return Err(sevenz_rust2::Error::Other("entry failed".into()));
                }
                Ok(true)
            };
            let block_result = decoder.for_each_entries(&mut each);
            if let Some(err) = stored_error.take() {
                return Err(err);
            }
            if let Err(err) = block_result {
                let core_err = map_error(archive_path, err);
                if matches!(core_err, DiriangenError::Cancelled) {
                    return Err(core_err);
                }
                if opts.continue_on_error {
                    if !callback_handled {
                        issues.push(TestIssue::from_error(
                            format!("<7z block {block_index}>"),
                            &core_err,
                        ));
                    }
                } else {
                    return Err(core_err);
                }
            }
        }

        Ok(BackendTestOutcome {
            report: TestReport {
                format: FormatId::SevenZ,
                entries_tested: total_entries,
                total_bytes_verified: total_verified,
            },
            issues,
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
        let items = collect_source_items(sources, exclude_paths, ctx)?;
        let total_bytes: Option<u64> = items
            .iter()
            .try_fold(0u64, |acc, item| acc.checked_add(item.size));
        let tracker = ProgressTracker::new(total_bytes, Some(items.len()));
        let bytes_counter = Arc::new(AtomicU64::new(0));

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
        let mut writer =
            ArchiveWriter::new(out_file).map_err(|err| map_write_error(output_path, err, ctx))?;

        let methods = build_encoder_methods(opts);
        writer.set_content_methods(methods);
        let has_password = opts.password.as_ref().is_some_and(|p| !p.is_empty());
        writer.set_encrypt_header(has_password && opts.encrypt_filenames);

        let result = write_entries(&mut writer, &items, opts, ctx, &tracker, &bytes_counter);
        if let Err(err) = result {
            if ctx.cancel_token.is_cancelled() {
                return Err(DiriangenError::Cancelled);
            }
            return Err(err);
        }
        let finished = writer
            .finish()
            .map_err(|err| map_io_or_cancel(err, output_path, ctx))?;
        finished
            .sync_all()
            .or_else(|err| {
                // Some filesystems do not support sync on certain handles; ignore benign failures.
                if err.kind() == io::ErrorKind::InvalidInput {
                    Ok(())
                } else {
                    Err(err)
                }
            })
            .map_err(|source| DiriangenError::Io {
                path: output_path.to_path_buf(),
                source,
            })?;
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
        let mut reader = Self::open_reader(archive_path, ctx.password.as_ref())?;
        let mut result: Option<EntryPreview> = None;
        let mut stored_error: Option<DiriangenError> = None;

        let iteration = reader.for_each_entries_with_decision(|entry, stream| {
            if result.is_some() {
                return Ok(EntryDecision::Stop);
            }
            if entry.is_directory {
                return Ok(EntryDecision::Continue);
            }
            let Ok(norm) = normalize_archive_entry_path(&entry.name) else {
                return Ok(EntryDecision::Continue);
            };
            if norm != target {
                return Ok(EntryDecision::Continue);
            }
            let mut bytes = Vec::new();
            let cap = max_bytes.saturating_add(1);
            let mut buf = [0u8; 8192];
            let mut truncated = false;
            loop {
                if let Err(err) = ctx.cancel_token.check() {
                    stored_error = Some(err);
                    return Err(sevenz_rust2::Error::Other("cancelled".into()));
                }
                match stream.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let take = n.min(cap.saturating_sub(bytes.len()));
                        if let Some(chunk) = buf.get(..take) {
                            bytes.extend_from_slice(chunk);
                        }
                        if bytes.len() >= cap {
                            truncated = true;
                            break;
                        }
                    }
                    Err(err) => {
                        stored_error = Some(map_io_error(archive_path, err));
                        return Err(sevenz_rust2::Error::Other("read failed".into()));
                    }
                }
            }
            if bytes.len() > max_bytes {
                bytes.truncate(max_bytes);
                truncated = true;
            }
            if entry.size > max_bytes as u64 {
                truncated = true;
            }
            result = Some(EntryPreview {
                entry_path: target.clone(),
                bytes,
                total_size: Some(entry.size),
                truncated,
            });
            Ok(EntryDecision::Stop)
        });

        if let Some(preview) = result {
            return Ok(preview);
        }
        if let Some(err) = stored_error {
            return Err(err);
        }
        if let Err(err) = iteration {
            return Err(map_error(archive_path, err));
        }
        Err(DiriangenError::NotFound(PathBuf::from(target)))
    }

    fn delete_entries(
        &self,
        _archive_path: &Path,
        _output_path: &Path,
        _targets: &[String],
        _ctx: &OperationContext,
    ) -> Result<usize, DiriangenError> {
        Err(DiriangenError::WriteUnsupportedFormat("7Z".to_string()))
    }
}

fn write_entries(
    writer: &mut ArchiveWriter<File>,
    items: &[crate::format::SourceItem],
    opts: &ArchiveOptions,
    ctx: &OperationContext,
    tracker: &ProgressTracker,
    bytes_counter: &Arc<AtomicU64>,
) -> Result<(), DiriangenError> {
    if opts.solid {
        let mut entries: Vec<ArchiveEntry> = Vec::new();
        let mut readers: Vec<SourceReader<Box<dyn Read>>> = Vec::new();
        let mut batch_bytes = 0u64;
        for (idx, item) in items.iter().enumerate() {
            ctx.cancel_token.check()?;
            let entry = ArchiveEntry::from_path(&item.disk_path, item.archive_path.clone());
            let entry_size = item.size;
            if !item.is_dir
                && batch_bytes.saturating_add(entry_size) > MAX_SOLID_BLOCK_BYTES
                && !entries.is_empty()
            {
                writer
                    .push_archive_entries(entries, readers)
                    .map_err(|err| map_write_error(&item.disk_path, err, ctx))?;
                entries = Vec::new();
                readers = Vec::new();
                batch_bytes = 0;
            }
            let reader: Box<dyn Read> = if item.is_dir {
                Box::new(io::empty())
            } else {
                let file = File::open(&item.disk_path).map_err(|source| DiriangenError::Io {
                    path: item.disk_path.clone(),
                    source,
                })?;
                Box::new(ProgressReader::new(
                    BufReader::new(file),
                    item.archive_path.clone(),
                    idx.saturating_add(1),
                    ctx.clone(),
                    tracker.clone(),
                    Arc::clone(bytes_counter),
                ))
            };
            entries.push(entry);
            readers.push(SourceReader::new(reader));
            if !item.is_dir {
                batch_bytes = batch_bytes.saturating_add(entry_size);
            }
        }
        if !entries.is_empty() {
            writer
                .push_archive_entries(entries, readers)
                .map_err(|err| map_write_error(Path::new("<7z>"), err, ctx))?;
        }
    } else {
        for (idx, item) in items.iter().enumerate() {
            ctx.cancel_token.check()?;
            let entry = ArchiveEntry::from_path(&item.disk_path, item.archive_path.clone());
            if item.is_dir {
                writer
                    .push_archive_entry::<Box<dyn Read>>(entry, None)
                    .map_err(|err| map_write_error(Path::new("<7z>"), err, ctx))?;
            } else {
                let file = File::open(&item.disk_path).map_err(|source| DiriangenError::Io {
                    path: item.disk_path.clone(),
                    source,
                })?;
                let reader: Box<dyn Read> = Box::new(ProgressReader::new(
                    BufReader::new(file),
                    item.archive_path.clone(),
                    idx.saturating_add(1),
                    ctx.clone(),
                    tracker.clone(),
                    Arc::clone(bytes_counter),
                ));
                writer
                    .push_archive_entry(entry, Some(reader))
                    .map_err(|err| map_write_error(Path::new("<7z>"), err, ctx))?;
            }
        }
    }
    Ok(())
}

fn build_encoder_methods(opts: &ArchiveOptions) -> Vec<EncoderConfiguration> {
    let level = opts.compression_level.clamp(0, 9);
    let dict_bytes = opts
        .dictionary_size_kb
        .map(|kb| kb.saturating_mul(1024))
        .filter(|bytes| *bytes >= 4096);
    let lzma2 = || {
        let mut options = Lzma2Options::from_level(level);
        if let Some(bytes) = dict_bytes {
            options.set_dictionary_size(bytes);
        }
        options
    };
    let lzma = || {
        let mut options = LzmaOptions::from_level(level);
        if let Some(bytes) = dict_bytes {
            options.set_dictionary_size(bytes);
        }
        options
    };

    let mut data_methods: Vec<EncoderConfiguration> = match opts.sevenz_codec {
        SevenZCodec::Lzma2 => vec![lzma2().into()],
        SevenZCodec::Lzma => vec![lzma().into()],
        SevenZCodec::DeltaLzma2 => {
            vec![lzma2().into(), DeltaOptions::from_distance(1).into()]
        }
        SevenZCodec::BcjX86Lzma2 => {
            vec![lzma2().into(), EncoderMethod::BCJ_X86_FILTER.into()]
        }
        SevenZCodec::Deflate => {
            vec![DeflateOptions::from_level(level.min(9)).into()]
        }
        SevenZCodec::Store => vec![EncoderMethod::COPY.into()],
    };
    if data_methods.is_empty() {
        data_methods.push(EncoderMethod::LZMA2.into());
    }

    if let Some(password) = opts.password.as_ref().filter(|p| !p.is_empty()) {
        let mut aes = AesEncoderOptions::new(Password::from(password.expose_secret()));
        aes.num_cycles_power = 19;
        let mut combined = vec![aes.into()];
        combined.extend(data_methods);
        combined
    } else {
        data_methods
    }
}

struct ProgressReader<R: Read> {
    inner: R,
    entry_name: String,
    entries_processed: usize,
    ctx: OperationContext,
    tracker: ProgressTracker,
    total_bytes: Arc<AtomicU64>,
}

impl<R: Read> ProgressReader<R> {
    fn new(
        inner: R,
        entry_name: String,
        entries_processed: usize,
        ctx: OperationContext,
        tracker: ProgressTracker,
        total_bytes: Arc<AtomicU64>,
    ) -> Self {
        Self {
            inner,
            entry_name,
            entries_processed,
            ctx,
            tracker,
            total_bytes,
        }
    }
}

impl<R: Read> Read for ProgressReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.ctx.cancel_token.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "operation cancelled",
            ));
        }
        let n = self.inner.read(buf)?;
        if n > 0 {
            let total = self
                .total_bytes
                .fetch_add(n as u64, Ordering::Relaxed)
                .saturating_add(n as u64);
            self.tracker
                .emit(&self.ctx, &self.entry_name, total, self.entries_processed);
        }
        Ok(n)
    }
}

fn copy_stream(
    reader: &mut dyn Read,
    writer: &mut dyn io::Write,
    ctx: &OperationContext,
    archive_path: &Path,
) -> Result<(), DiriangenError> {
    let mut buf = [0u8; STREAM_BUF_SIZE];
    loop {
        ctx.cancel_token.check()?;
        let n = reader
            .read(&mut buf)
            .map_err(|err| map_io_error(archive_path, err))?;
        if n == 0 {
            break;
        }
        if let Some(chunk) = buf.get(..n) {
            writer
                .write_all(chunk)
                .map_err(|source| DiriangenError::Io {
                    path: archive_path.to_path_buf(),
                    source,
                })?;
        }
    }
    Ok(())
}

fn map_error(archive_path: &Path, err: sevenz_rust2::Error) -> DiriangenError {
    match err {
        sevenz_rust2::Error::PasswordRequired => {
            DiriangenError::PasswordRequired(archive_path.to_path_buf())
        }
        sevenz_rust2::Error::MaybeBadPassword(_) => {
            DiriangenError::InvalidPassword(archive_path.to_path_buf())
        }
        sevenz_rust2::Error::FileOpen(source, _) | sevenz_rust2::Error::Io(source, _) => {
            if source.kind() == io::ErrorKind::NotFound {
                DiriangenError::NotFound(archive_path.to_path_buf())
            } else {
                DiriangenError::Io {
                    path: archive_path.to_path_buf(),
                    source,
                }
            }
        }
        sevenz_rust2::Error::TotalSizeLimitExceeded { max, actual } => {
            DiriangenError::ZipBombLimitExceeded { limit: max, actual }
        }
        sevenz_rust2::Error::EntryLimitExceeded { actual, .. } => {
            DiriangenError::ZipBombLimitExceeded {
                limit: u64::MAX,
                actual: actual as u64,
            }
        }
        other => DiriangenError::CorruptArchive(format!("7z: {other}")),
    }
}

fn map_write_error(
    path: &Path,
    err: sevenz_rust2::Error,
    ctx: &OperationContext,
) -> DiriangenError {
    if ctx.cancel_token.is_cancelled() {
        return DiriangenError::Cancelled;
    }
    match err {
        sevenz_rust2::Error::Io(source, _) | sevenz_rust2::Error::FileOpen(source, _) => {
            DiriangenError::Io {
                path: path.to_path_buf(),
                source,
            }
        }
        other => DiriangenError::CorruptArchive(format!("7z create: {other}")),
    }
}

fn map_io_error(archive_path: &Path, err: io::Error) -> DiriangenError {
    if let Some(inner) = err
        .get_ref()
        .and_then(|e| e.downcast_ref::<sevenz_rust2::Error>())
    {
        return match inner {
            sevenz_rust2::Error::PasswordRequired => {
                DiriangenError::PasswordRequired(archive_path.to_path_buf())
            }
            sevenz_rust2::Error::MaybeBadPassword(_) => {
                DiriangenError::InvalidPassword(archive_path.to_path_buf())
            }
            _ => DiriangenError::CorruptArchive(format!("7z: {inner}")),
        };
    }
    if err.kind() == io::ErrorKind::InvalidData || err.kind() == io::ErrorKind::UnexpectedEof {
        DiriangenError::CorruptArchive(err.to_string())
    } else {
        DiriangenError::Io {
            path: archive_path.to_path_buf(),
            source: err,
        }
    }
}

fn map_io_or_cancel(err: io::Error, path: &Path, ctx: &OperationContext) -> DiriangenError {
    if ctx.cancel_token.is_cancelled() {
        return DiriangenError::Cancelled;
    }
    DiriangenError::Io {
        path: path.to_path_buf(),
        source: err,
    }
}

fn entry_modified_time(entry: &ArchiveEntry) -> Option<SystemTime> {
    if !entry.has_last_modified_date {
        return None;
    }
    nt_time_to_system_time(entry.last_modified_date)
}

fn entry_modified_display(entry: &ArchiveEntry) -> Option<String> {
    entry_modified_time(entry).map(|time| {
        let dt: chrono::DateTime<chrono::Local> = time.into();
        dt.format("%-m/%-d/%Y %-I:%M %p").to_string()
    })
}

fn nt_time_to_system_time(time: sevenz_rust2::NtTime) -> Option<SystemTime> {
    let raw = u64::from(time);
    if raw >= FILETIME_UNIX_DIFF {
        let nanos = (raw - FILETIME_UNIX_DIFF).checked_mul(100)?;
        UNIX_EPOCH.checked_add(Duration::from_nanos(nanos))
    } else {
        let nanos = (FILETIME_UNIX_DIFF - raw).checked_mul(100)?;
        UNIX_EPOCH.checked_sub(Duration::from_nanos(nanos))
    }
}

fn unix_mode_from_attributes(entry: &ArchiveEntry) -> Option<u32> {
    if !entry.has_windows_attributes {
        return None;
    }
    let unix_bits = entry.windows_attributes >> 16;
    (unix_bits != 0).then_some(unix_bits)
}
