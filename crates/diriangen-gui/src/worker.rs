use std::fs;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use diriangen_core::{
    ArchiveDigests, ArchiveOptions, BatchTestReport, CancellationToken, DeleteMode, DeleteReport,
    DiriangenError, EntryPreview, ExtractOptions, ExtractReport, FormatId, InspectReport,
    OperationContext, ProgressUpdate, RepairReport, SearchHit, SearchQuery, SearchReport,
    SecretString, TestOptions, TestReport, compute_file_digests, create_archive,
    delete_archive_entries, delete_disk_paths, extract_archive_with_options, inspect_path,
    read_entry_preview, read_file_preview, repair_archive, search_streaming, test_archive,
    test_archives,
};

use crate::i18n::TextKey;

const CHANNEL_CAPACITY: usize = 32;
const PROGRESS_THROTTLE: Duration = Duration::from_millis(33);

/// Events emitted by a background worker thread to the GUI loop.
#[derive(Debug)]
pub enum WorkerEvent<R> {
    Phase(TextKey),
    Progress(ProgressUpdate),
    Finished(WorkerOutcome<R>),
}

/// Terminal outcome of a background worker job.
#[derive(Debug)]
pub enum WorkerOutcome<R> {
    Completed(R),
    Cancelled,
    Failed(DiriangenError),
}

/// Non-blocking status reporter passed to worker jobs.
#[derive(Debug, Clone)]
pub struct WorkerReporter {
    tx: SyncSender<TextKey>,
}

impl WorkerReporter {
    /// Updates the current phase key (non-blocking).
    pub fn set_phase(&self, phase: TextKey) {
        let _ = self.tx.try_send(phase);
    }
}

/// Handle owning the communication channel and cancellation token of a running worker.
pub struct WorkerHandle<R> {
    cancel_token: CancellationToken,
    rx: Receiver<WorkerEvent<R>>,
    finished: bool,
}

impl<R: Send + 'static> WorkerHandle<R> {
    /// Spawns a background worker thread wired to a throttled `OperationContext` (~30 Hz).
    pub fn spawn<F>(job: F) -> Self
    where
        F: FnOnce(&OperationContext, &WorkerReporter) -> Result<R, DiriangenError> + Send + 'static,
    {
        let (event_tx, event_rx) = mpsc::sync_channel::<WorkerEvent<R>>(CHANNEL_CAPACITY);
        let (phase_tx, phase_rx) = mpsc::sync_channel::<TextKey>(8);

        let cancel_token = CancellationToken::new();
        let last_emit = Arc::new(Mutex::new(None::<Instant>));

        let progress_tx = event_tx.clone();
        let last_emit_cb = Arc::clone(&last_emit);
        let progress_cb = Arc::new(move |update: ProgressUpdate| {
            let now = Instant::now();
            let should_emit = match last_emit_cb.lock() {
                Ok(mut guard) => {
                    let due =
                        guard.is_none_or(|prev| now.duration_since(prev) >= PROGRESS_THROTTLE);
                    let completed_now = update
                        .total_bytes
                        .is_some_and(|total| update.bytes_processed >= total);
                    if due || completed_now {
                        *guard = Some(now);
                        true
                    } else {
                        false
                    }
                }
                Err(_) => false,
            };

            if should_emit {
                let _ = progress_tx.try_send(WorkerEvent::Progress(update));
            }
        });

        let ctx = OperationContext::new()
            .with_cancel_token(cancel_token.clone())
            .with_progress(progress_cb);

        let phase_forward_tx = event_tx.clone();
        std::thread::spawn(move || {
            while let Ok(phase) = phase_rx.recv() {
                let _ = phase_forward_tx.try_send(WorkerEvent::Phase(phase));
            }
        });

        let reporter = WorkerReporter { tx: phase_tx };

        std::thread::spawn(move || {
            let outcome = match job(&ctx, &reporter) {
                Ok(value) => WorkerOutcome::Completed(value),
                Err(DiriangenError::Cancelled) => WorkerOutcome::Cancelled,
                Err(err) => WorkerOutcome::Failed(err),
            };
            drop(reporter);
            let _ = event_tx.send(WorkerEvent::Finished(outcome));
        });

        Self {
            cancel_token,
            rx: event_rx,
            finished: false,
        }
    }

    /// Requests cooperative cancellation of the background operation.
    pub fn cancel(&self) {
        self.cancel_token.cancel();
    }

    /// Returns `true` once a `WorkerEvent::Finished` has been drained.
    #[cfg(test)]
    pub fn is_finished(&self) -> bool {
        self.finished
    }

    /// Drains all pending events without blocking the UI thread.
    pub fn drain_events(&mut self) -> Vec<WorkerEvent<R>> {
        let mut events = Vec::new();
        while let Ok(ev) = self.rx.try_recv() {
            if matches!(ev, WorkerEvent::Finished(_)) {
                self.finished = true;
            }
            events.push(ev);
        }
        events
    }
}

/// Specification for an `Add` (archive creation) background job.
#[derive(Debug, Clone)]
pub struct AddJobSpec {
    pub sources: Vec<PathBuf>,
    pub output_path: PathBuf,
    pub format: FormatId,
    pub options: ArchiveOptions,
    pub test_after_archive: bool,
    pub delete_after_archive: bool,
}

/// Result produced after a successful `Add` background job.
#[derive(Debug, Clone)]
pub struct AddJobResult {
    pub output_path: PathBuf,
    pub test_report: Option<TestReport>,
    pub deleted_sources: usize,
}

fn effective_archive_path(output_path: &std::path::Path, split_size: Option<u64>) -> PathBuf {
    if split_size.is_some_and(|size| size > 0) && !output_path.exists() {
        let file_name = output_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "archive".to_string());
        let parent = output_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        parent.join(format!("{file_name}.001"))
    } else {
        output_path.to_path_buf()
    }
}

/// Executes archive creation, optional verification, and optional source deletion.
pub fn run_add_job(
    spec: AddJobSpec,
    ctx: &OperationContext,
    reporter: &WorkerReporter,
) -> Result<AddJobResult, DiriangenError> {
    ctx.cancel_token.check()?;
    reporter.set_phase(TextKey::PhaseCreatingArchive);
    create_archive(
        &spec.sources,
        &spec.output_path,
        spec.format,
        &spec.options,
        ctx,
    )?;

    let verify_target = effective_archive_path(&spec.output_path, spec.options.split_volume_size);
    let test_report = if spec.test_after_archive {
        ctx.cancel_token.check()?;
        reporter.set_phase(TextKey::PhaseTestingArchive);
        let test_ctx = if spec.options.password.is_some() {
            ctx.clone().with_password(spec.options.password.clone())
        } else {
            ctx.clone()
        };
        Some(test_archive(&verify_target, &test_ctx)?)
    } else {
        None
    };

    let mut deleted_sources = 0usize;
    if spec.delete_after_archive {
        ctx.cancel_token.check()?;
        reporter.set_phase(TextKey::PhaseDeletingSources);
        deleted_sources = delete_archived_sources(&spec.sources, &verify_target, ctx)?;
    }

    Ok(AddJobResult {
        output_path: spec.output_path,
        test_report,
        deleted_sources,
    })
}

/// Specification for an `Extract To` background job.
#[derive(Debug, Clone)]
pub struct ExtractJobSpec {
    pub archive_path: PathBuf,
    pub dest_dir: PathBuf,
    pub options: ExtractOptions,
}

/// Result produced after a successful `Extract To` background job.
#[derive(Debug, Clone)]
pub struct ExtractJobResult {
    pub archive_path: PathBuf,
    pub report: ExtractReport,
}

/// Executes archive extraction with progress tracking and cancellation.
pub fn run_extract_job(
    spec: ExtractJobSpec,
    ctx: &OperationContext,
    reporter: &WorkerReporter,
) -> Result<ExtractJobResult, DiriangenError> {
    ctx.cancel_token.check()?;
    reporter.set_phase(TextKey::PhaseExtractingArchive);
    let report =
        extract_archive_with_options(&spec.archive_path, &spec.dest_dir, &spec.options, ctx)?;
    Ok(ExtractJobResult {
        archive_path: spec.archive_path,
        report,
    })
}

/// Specification for a `Test` (`Alt+T`) single or batch integrity audit job.
#[derive(Debug, Clone)]
pub struct TestJobSpec {
    pub archives: Vec<PathBuf>,
    pub options: TestOptions,
}

/// Executes detailed single- or multi-archive integrity testing.
pub fn run_test_job(
    spec: TestJobSpec,
    ctx: &OperationContext,
    reporter: &WorkerReporter,
) -> Result<BatchTestReport, DiriangenError> {
    ctx.cancel_token.check()?;
    reporter.set_phase(TextKey::PhaseTestingArchives);
    test_archives(&spec.archives, &spec.options, ctx)
}

/// Target source for a bounded `View` preview job.
#[derive(Debug, Clone)]
pub enum PreviewSource {
    Filesystem(PathBuf),
    Archive {
        archive_path: PathBuf,
        entry_path: String,
    },
}

/// Specification for a bounded `View` (`Alt+V`) preview job.
#[derive(Debug, Clone)]
pub struct ViewJobSpec {
    pub source: PreviewSource,
    pub max_bytes: usize,
    pub password: Option<SecretString>,
}

/// Loads up to `spec.max_bytes` from either a disk file or an archive entry.
pub fn run_view_job(
    spec: ViewJobSpec,
    ctx: &OperationContext,
    reporter: &WorkerReporter,
) -> Result<EntryPreview, DiriangenError> {
    ctx.cancel_token.check()?;
    reporter.set_phase(TextKey::PhaseLoadingPreview);
    let ctx_with_password = if spec.password.is_some() {
        ctx.clone().with_password(spec.password)
    } else {
        ctx.clone()
    };
    match spec.source {
        PreviewSource::Filesystem(path) => {
            read_file_preview(&path, spec.max_bytes, &ctx_with_password)
        }
        PreviewSource::Archive {
            archive_path,
            entry_path,
        } => read_entry_preview(
            &archive_path,
            &entry_path,
            spec.max_bytes,
            &ctx_with_password,
        ),
    }
}

/// Target for a `Delete` (`Del` / `Shift+Del`) background job.
#[derive(Debug, Clone)]
pub enum DeleteTarget {
    Disk {
        paths: Vec<PathBuf>,
        mode: DeleteMode,
    },
    Archive {
        archive_path: PathBuf,
        entries: Vec<String>,
    },
}

/// Result produced after a `Delete` background job completes.
#[derive(Debug, Clone)]
pub enum DeleteJobResult {
    Disk {
        report: DeleteReport,
        mode: DeleteMode,
    },
    Archive {
        archive_path: PathBuf,
        deleted_count: usize,
    },
}

/// Executes safe disk deletion (Trash/Permanent) or atomic archive entry removal.
pub fn run_delete_job(
    target: DeleteTarget,
    ctx: &OperationContext,
    reporter: &WorkerReporter,
) -> Result<DeleteJobResult, DiriangenError> {
    ctx.cancel_token.check()?;
    reporter.set_phase(TextKey::PhaseDeletingItems);
    match target {
        DeleteTarget::Disk { paths, mode } => {
            let report = delete_disk_paths(&paths, mode, ctx)?;
            Ok(DeleteJobResult::Disk { report, mode })
        }
        DeleteTarget::Archive {
            archive_path,
            entries,
        } => {
            let deleted_count = delete_archive_entries(&archive_path, &entries, ctx)?;
            Ok(DeleteJobResult::Archive {
                archive_path,
                deleted_count,
            })
        }
    }
}

/// Executes recursive metadata & archive inspection in the background.
pub fn run_inspect_job(
    path: PathBuf,
    ctx: &OperationContext,
    reporter: &WorkerReporter,
) -> Result<InspectReport, DiriangenError> {
    ctx.cancel_token.check()?;
    reporter.set_phase(TextKey::PhaseInspecting);
    inspect_path(&path, ctx)
}

/// Computes pure-Rust CRC32 / SHA-256 / BLAKE2b digests in streaming mode.
pub fn run_checksums_job(
    path: PathBuf,
    ctx: &OperationContext,
    reporter: &WorkerReporter,
) -> Result<ArchiveDigests, DiriangenError> {
    ctx.cancel_token.check()?;
    reporter.set_phase(TextKey::PhaseComputingChecksums);
    compute_file_digests(&path, ctx)
}

/// Executes archive repair using its sidecar Reed-Solomon recovery record.
pub fn run_repair_job(
    archive_path: PathBuf,
    ctx: &OperationContext,
    reporter: &WorkerReporter,
) -> Result<RepairReport, DiriangenError> {
    ctx.cancel_token.check()?;
    reporter.set_phase(TextKey::PhaseRepairingArchive);
    repair_archive(&archive_path, ctx)
}

/// Live events emitted by a streaming `Find` background search thread.
#[derive(Debug)]
pub enum SearchEvent {
    Hit(SearchHit),
    Finished(WorkerOutcome<SearchReport>),
}

/// Handle managing a live streaming `Find` search job.
pub struct SearchWorkerHandle {
    cancel_token: CancellationToken,
    rx: Receiver<SearchEvent>,
}

impl SearchWorkerHandle {
    /// Spawns a live search worker streaming `SearchHit` results back to the GUI loop.
    pub fn spawn(query: SearchQuery) -> Self {
        let (tx, rx) = mpsc::sync_channel::<SearchEvent>(128);
        let cancel_token = CancellationToken::new();
        let ctx = OperationContext::new().with_cancel_token(cancel_token.clone());

        std::thread::spawn(move || {
            let outcome = match search_streaming(&query, &ctx, |hit| {
                let _ = tx.send(SearchEvent::Hit(hit));
            }) {
                Ok(report) => WorkerOutcome::Completed(report),
                Err(DiriangenError::Cancelled) => WorkerOutcome::Cancelled,
                Err(err) => WorkerOutcome::Failed(err),
            };
            let _ = tx.send(SearchEvent::Finished(outcome));
        });

        Self { cancel_token, rx }
    }

    pub fn cancel(&self) {
        self.cancel_token.cancel();
    }

    pub fn drain_events(&mut self) -> Vec<SearchEvent> {
        let mut out = Vec::new();
        while let Ok(ev) = self.rx.try_recv() {
            out.push(ev);
        }
        out
    }
}

fn delete_archived_sources(
    sources: &[PathBuf],
    output_path: &PathBuf,
    ctx: &OperationContext,
) -> Result<usize, DiriangenError> {
    let canonical_output = fs::canonicalize(output_path).ok();
    let mut deleted = 0usize;

    for src in sources {
        ctx.cancel_token.check()?;

        if src == output_path {
            continue;
        }
        if let (Some(canon_out), Ok(canon_src)) = (&canonical_output, fs::canonicalize(src))
            && &canon_src == canon_out
        {
            continue;
        }

        let meta = match fs::symlink_metadata(src) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(DiriangenError::Io {
                    path: src.clone(),
                    source,
                });
            }
        };

        // Never follow symlinks when deleting sources after archiving.
        if meta.file_type().is_symlink() {
            continue;
        }

        if meta.is_dir() {
            fs::remove_dir_all(src).map_err(|source| DiriangenError::Io {
                path: src.clone(),
                source,
            })?;
        } else {
            fs::remove_file(src).map_err(|source| DiriangenError::Io {
                path: src.clone(),
                source,
            })?;
        }
        deleted = deleted.saturating_add(1);
    }

    Ok(deleted)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::thread;

    use tempfile::tempdir;

    use super::*;

    fn wait_for_outcome<R: Send + 'static>(handle: &mut WorkerHandle<R>) -> WorkerOutcome<R> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            for ev in handle.drain_events() {
                if let WorkerEvent::Finished(outcome) = ev {
                    return outcome;
                }
            }
            if Instant::now() >= deadline {
                panic!("worker timed out");
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn add_job_succeeds_tests_and_deletes_sources() {
        let dir = tempdir().expect("tempdir");
        let src_file = dir.path().join("hello.txt");
        fs::write(&src_file, b"Diriangen Archiver worker test payload").expect("write source");
        let out_zip = dir.path().join("out.zip");

        let spec = AddJobSpec {
            sources: vec![src_file.clone()],
            output_path: out_zip.clone(),
            format: FormatId::Zip,
            options: ArchiveOptions::default(),
            test_after_archive: true,
            delete_after_archive: true,
        };

        let mut handle = WorkerHandle::spawn(move |ctx, reporter| run_add_job(spec, ctx, reporter));
        let outcome = wait_for_outcome(&mut handle);

        match outcome {
            WorkerOutcome::Completed(res) => {
                assert_eq!(res.output_path, out_zip);
                assert!(res.test_report.is_some());
                assert_eq!(res.deleted_sources, 1);
            }
            other => panic!("expected Completed, got {other:?}"),
        }

        assert!(out_zip.exists());
        assert!(!src_file.exists());
        assert!(handle.is_finished());
    }

    #[test]
    fn add_job_cancellation_preserves_existing_target_and_cleans_part_files() {
        let dir = tempdir().expect("tempdir");
        let big_file = dir.path().join("big.bin");
        let payload = vec![0x5Au8; 8 * 1024 * 1024];
        fs::write(&big_file, payload).expect("write big file");

        let out_zip = dir.path().join("existing.zip");
        fs::write(&out_zip, b"ORIGINAL_BYTES").expect("write sentinel");

        let spec = AddJobSpec {
            sources: vec![big_file],
            output_path: out_zip.clone(),
            format: FormatId::Zip,
            options: ArchiveOptions {
                compression_level: 9,
                comment: None,
                ..ArchiveOptions::default()
            },
            test_after_archive: false,
            delete_after_archive: false,
        };

        let mut handle = WorkerHandle::spawn(move |ctx, reporter| run_add_job(spec, ctx, reporter));
        handle.cancel();
        let outcome = wait_for_outcome(&mut handle);

        assert!(matches!(outcome, WorkerOutcome::Cancelled));
        assert_eq!(
            fs::read(&out_zip).expect("read existing"),
            b"ORIGINAL_BYTES"
        );

        let left_part = fs::read_dir(dir.path())
            .expect("read_dir")
            .filter_map(Result::ok)
            .any(|entry| entry.file_name().to_string_lossy().ends_with(".part"));
        assert!(!left_part, "temporary .part file should be cleaned up");
    }

    #[test]
    fn add_job_propagates_io_error_without_panicking() {
        let dir = tempdir().expect("tempdir");
        let missing = dir.path().join("does_not_exist.txt");
        let out_zip = dir.path().join("fail.zip");

        let spec = AddJobSpec {
            sources: vec![missing],
            output_path: out_zip.clone(),
            format: FormatId::Zip,
            options: ArchiveOptions::default(),
            test_after_archive: false,
            delete_after_archive: false,
        };

        let mut handle = WorkerHandle::spawn(move |ctx, reporter| run_add_job(spec, ctx, reporter));
        let outcome = wait_for_outcome(&mut handle);

        assert!(matches!(outcome, WorkerOutcome::Failed(_)));
        assert!(!out_zip.exists());
    }

    #[test]
    fn extract_job_extracts_into_subdir_and_reports_counts() {
        let dir = tempdir().expect("tempdir");
        let src_file = dir.path().join("doc.txt");
        fs::write(&src_file, b"extract worker test").expect("write source");
        let archive = dir.path().join("bundle.zip");

        let add_spec = AddJobSpec {
            sources: vec![src_file],
            output_path: archive.clone(),
            format: FormatId::Zip,
            options: ArchiveOptions::default(),
            test_after_archive: false,
            delete_after_archive: false,
        };
        let mut add_handle =
            WorkerHandle::spawn(move |ctx, reporter| run_add_job(add_spec, ctx, reporter));
        assert!(matches!(
            wait_for_outcome(&mut add_handle),
            WorkerOutcome::Completed(_)
        ));

        let dest_dir = dir.path().join("extracted");
        let extract_spec = ExtractJobSpec {
            archive_path: archive,
            dest_dir: dest_dir.clone(),
            options: ExtractOptions {
                path_mode: diriangen_core::PathMode::SubdirFromArchive,
                ..Default::default()
            },
        };
        let mut extract_handle =
            WorkerHandle::spawn(move |ctx, reporter| run_extract_job(extract_spec, ctx, reporter));
        match wait_for_outcome(&mut extract_handle) {
            WorkerOutcome::Completed(res) => {
                assert_eq!(res.report.extracted_files, 1);
                assert_eq!(
                    fs::read(dest_dir.join("bundle/doc.txt")).expect("read extracted"),
                    b"extract worker test"
                );
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    #[test]
    fn extract_job_prompts_and_uses_password_for_encrypted_7z() {
        let dir = tempdir().expect("tempdir");
        let src_file = dir.path().join("secret.txt");
        fs::write(&src_file, b"encrypted worker payload").expect("write source");
        let archive = dir.path().join("secret.7z");

        let add_spec = AddJobSpec {
            sources: vec![src_file],
            output_path: archive.clone(),
            format: FormatId::SevenZ,
            options: ArchiveOptions {
                password: Some(SecretString::from("worker-password")),
                encrypt_filenames: true,
                ..ArchiveOptions::default()
            },
            test_after_archive: true,
            delete_after_archive: false,
        };
        let mut add_handle =
            WorkerHandle::spawn(move |ctx, reporter| run_add_job(add_spec, ctx, reporter));
        assert!(matches!(
            wait_for_outcome(&mut add_handle),
            WorkerOutcome::Completed(_)
        ));

        // Without password, extraction fails with a typed password error.
        let dest_fail = dir.path().join("fail");
        let fail_spec = ExtractJobSpec {
            archive_path: archive.clone(),
            dest_dir: dest_fail,
            options: ExtractOptions::default(),
        };
        let mut fail_handle =
            WorkerHandle::spawn(move |ctx, reporter| run_extract_job(fail_spec, ctx, reporter));
        match wait_for_outcome(&mut fail_handle) {
            WorkerOutcome::Failed(err) => assert!(matches!(
                err,
                DiriangenError::PasswordRequired(_) | DiriangenError::InvalidPassword(_)
            )),
            other => panic!("expected password error, got {other:?}"),
        }

        let dest_ok = dir.path().join("ok");
        let ok_spec = ExtractJobSpec {
            archive_path: archive,
            dest_dir: dest_ok.clone(),
            options: ExtractOptions {
                password: Some(SecretString::from("worker-password")),
                path_mode: diriangen_core::PathMode::Flatten,
                ..ExtractOptions::default()
            },
        };
        let mut ok_handle =
            WorkerHandle::spawn(move |ctx, reporter| run_extract_job(ok_spec, ctx, reporter));
        match wait_for_outcome(&mut ok_handle) {
            WorkerOutcome::Completed(res) => {
                assert_eq!(res.report.extracted_files, 1);
                assert_eq!(
                    fs::read(dest_ok.join("secret.txt")).expect("read extracted"),
                    b"encrypted worker payload"
                );
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    #[test]
    fn encrypted_zip_end_to_end_via_add_dialog_and_worker_is_unbreakable_and_recognizes_password() {
        use crate::i18n::Locale;
        use crate::ui::add_dialog::AddDialogState;

        let dir = tempdir().expect("tempdir");
        let src_file = dir.path().join("confidencial.txt");
        let sentinel = b"SECRET_PLAINTEXT_SENTINEL_99887766";
        let payload = [sentinel.as_slice(), b"\nlinea-2-utf8-ni\xc3\xb1o\n"].concat();
        fs::write(&src_file, &payload).expect("write source");

        let password = "Ñandú!@# 2026";
        let archive = dir.path().join("caja_fuerte.zip");

        // 1. Build real AddJobSpec through AddDialogState (same path as GUI OK button).
        let mut dlg = AddDialogState::new(dir.path().to_path_buf(), vec![src_file], Locale::Es);
        dlg.set_format(FormatId::Zip, Locale::Es);
        dlg.set_archive_path(archive.display().to_string(), Locale::Es);
        dlg.set_password(password.to_string());
        dlg.set_password_confirm(password.to_string());
        dlg.test_after_archive = true;
        let add_spec = dlg.validate(Locale::Es).expect("valid encrypted zip spec");
        assert_eq!(add_spec.format, FormatId::Zip);
        assert!(add_spec.options.password.is_some());

        // 2. Run real worker Add job (includes post-archive test_archive with password).
        let mut add_handle =
            WorkerHandle::spawn(move |ctx, reporter| run_add_job(add_spec, ctx, reporter));
        assert!(matches!(
            wait_for_outcome(&mut add_handle),
            WorkerOutcome::Completed(_)
        ));

        // 3. Verify raw ZIP bytes on disk do NOT contain the plaintext sentinel.
        let raw_zip = fs::read(&archive).expect("read raw zip");
        assert!(
            !raw_zip.windows(sentinel.len()).any(|w| w == sentinel),
            "plaintext leaked into encrypted ZIP!"
        );

        // 4. Without password -> PasswordRequired.
        let mut no_pw = WorkerHandle::spawn({
            let archive = archive.clone();
            let dest = dir.path().join("out_none");
            move |ctx, reporter| {
                run_extract_job(
                    ExtractJobSpec {
                        archive_path: archive,
                        dest_dir: dest,
                        options: ExtractOptions::default(),
                    },
                    ctx,
                    reporter,
                )
            }
        });
        assert!(matches!(
            wait_for_outcome(&mut no_pw),
            WorkerOutcome::Failed(DiriangenError::PasswordRequired(_))
        ));

        // 5. Empty password -> PasswordRequired.
        let mut empty_pw = WorkerHandle::spawn({
            let archive = archive.clone();
            let dest = dir.path().join("out_empty");
            move |ctx, reporter| {
                run_extract_job(
                    ExtractJobSpec {
                        archive_path: archive,
                        dest_dir: dest,
                        options: ExtractOptions {
                            password: Some(SecretString::from("")),
                            ..ExtractOptions::default()
                        },
                    },
                    ctx,
                    reporter,
                )
            }
        });
        assert!(matches!(
            wait_for_outcome(&mut empty_pw),
            WorkerOutcome::Failed(DiriangenError::PasswordRequired(_))
        ));

        // 6. Wrong password -> InvalidPassword (extract and test) and no file leaked.
        let wrong_dest = dir.path().join("out_wrong");
        let mut wrong_pw = WorkerHandle::spawn({
            let archive = archive.clone();
            let dest = wrong_dest.clone();
            move |ctx, reporter| {
                run_extract_job(
                    ExtractJobSpec {
                        archive_path: archive,
                        dest_dir: dest,
                        options: ExtractOptions {
                            password: Some(SecretString::from("Ñandú!@# 2025")),
                            ..ExtractOptions::default()
                        },
                    },
                    ctx,
                    reporter,
                )
            }
        });
        assert!(matches!(
            wait_for_outcome(&mut wrong_pw),
            WorkerOutcome::Failed(DiriangenError::InvalidPassword(_))
        ));
        assert!(!wrong_dest.join("confidencial.txt").exists());

        // 7. Tampered ciphertext must be rejected even with the correct password (AES-HMAC check).
        let tampered_path = dir.path().join("tampered.zip");
        let mut tampered_bytes = raw_zip.clone();
        // Flip a byte inside the encrypted payload/auth-code area (after local header).
        let flip_idx = 64.min(tampered_bytes.len().saturating_sub(1));
        tampered_bytes[flip_idx] ^= 0xFF;
        fs::write(&tampered_path, &tampered_bytes).expect("write tampered");
        let mut tampered_handle = WorkerHandle::spawn({
            let dest = dir.path().join("out_tampered");
            move |ctx, reporter| {
                run_extract_job(
                    ExtractJobSpec {
                        archive_path: tampered_path,
                        dest_dir: dest,
                        options: ExtractOptions {
                            password: Some(SecretString::from(password)),
                            ..ExtractOptions::default()
                        },
                    },
                    ctx,
                    reporter,
                )
            }
        });
        assert!(matches!(
            wait_for_outcome(&mut tampered_handle),
            WorkerOutcome::Failed(_)
        ));

        // 8. Correct password -> Test and Extract both succeed with exact original bytes.
        let mut test_ok = WorkerHandle::spawn({
            let archive = archive.clone();
            move |ctx, reporter| {
                run_test_job(
                    TestJobSpec {
                        archives: vec![archive],
                        options: TestOptions {
                            password: Some(SecretString::from(password)),
                            ..TestOptions::default()
                        },
                    },
                    ctx,
                    reporter,
                )
            }
        });
        match wait_for_outcome(&mut test_ok) {
            WorkerOutcome::Completed(report) => assert!(report.all_ok()),
            other => panic!("expected test Completed, got {other:?}"),
        }

        let ok_dest = dir.path().join("out_ok");
        let mut ok_handle = WorkerHandle::spawn({
            let dest = ok_dest.clone();
            move |ctx, reporter| {
                run_extract_job(
                    ExtractJobSpec {
                        archive_path: archive,
                        dest_dir: dest,
                        options: ExtractOptions {
                            password: Some(SecretString::from(password)),
                            path_mode: diriangen_core::PathMode::Flatten,
                            ..ExtractOptions::default()
                        },
                    },
                    ctx,
                    reporter,
                )
            }
        });
        match wait_for_outcome(&mut ok_handle) {
            WorkerOutcome::Completed(res) => {
                assert_eq!(res.report.extracted_files, 1);
                assert_eq!(
                    fs::read(ok_dest.join("confidencial.txt")).expect("read decrypted"),
                    payload
                );
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    #[test]
    fn repair_job_reconstructs_corrupted_archive_from_recovery_record() {
        let dir = tempdir().expect("tempdir");
        let src_file = dir.path().join("data.bin");
        let payload: Vec<u8> = (0u8..=255).cycle().take(256 * 1024).collect();
        fs::write(&src_file, &payload).expect("write source");
        let archive = dir.path().join("repair.zip");
        let ctx = OperationContext::new();
        create_archive(
            std::slice::from_ref(&src_file),
            &archive,
            FormatId::Zip,
            &ArchiveOptions {
                compression_level: 0,
                recovery_record_percent: Some(20),
                ..ArchiveOptions::default()
            },
            &ctx,
        )
        .expect("create protected archive");

        let mut bytes = fs::read(&archive).expect("read archive");
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0xFF;
        fs::write(&archive, bytes).expect("write corrupted");

        let handle =
            WorkerHandle::spawn(move |ctx, reporter| run_repair_job(archive, ctx, reporter));
        let mut handle = handle;
        match wait_for_outcome(&mut handle) {
            WorkerOutcome::Completed(report) => {
                assert!(report.checksum_verified);
                assert!(report.rebuilt_path.exists());
                let out = dir.path().join("rebuilt_out");
                diriangen_core::extract_archive(
                    &report.rebuilt_path,
                    &out,
                    &OperationContext::new(),
                )
                .expect("extract rebuilt");
                assert_eq!(fs::read(out.join("data.bin")).expect("read data"), payload);
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    #[test]
    fn test_job_audits_archive_and_computes_digests() {
        let dir = tempdir().expect("tempdir");
        let src_file = dir.path().join("doc.txt");
        fs::write(&src_file, b"test worker payload").expect("write source");
        let archive = dir.path().join("check.zip");

        let add_spec = AddJobSpec {
            sources: vec![src_file],
            output_path: archive.clone(),
            format: FormatId::Zip,
            options: ArchiveOptions::default(),
            test_after_archive: false,
            delete_after_archive: false,
        };
        let mut add_handle =
            WorkerHandle::spawn(move |ctx, reporter| run_add_job(add_spec, ctx, reporter));
        assert!(matches!(
            wait_for_outcome(&mut add_handle),
            WorkerOutcome::Completed(_)
        ));

        let test_spec = TestJobSpec {
            archives: vec![archive],
            options: TestOptions {
                continue_on_error: true,
                compute_digests: true,
                password: None,
            },
        };
        let mut test_handle =
            WorkerHandle::spawn(move |ctx, reporter| run_test_job(test_spec, ctx, reporter));
        match wait_for_outcome(&mut test_handle) {
            WorkerOutcome::Completed(report) => {
                assert!(report.all_ok());
                assert_eq!(report.ok_count(), 1);
                assert!(report.results[0].digests.is_some());
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }
}
