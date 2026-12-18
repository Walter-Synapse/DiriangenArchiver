use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use crate::crypto::SecretString;
use crate::error::DiriangenError;

/// Cooperative cancellation token shared across long-running archive operations.
#[derive(Debug, Clone, Default)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
}

impl CancellationToken {
    /// Creates a new uncancelled token.
    pub fn new() -> Self {
        Self::default()
    }

    /// Signals cancellation to any operation observing this token.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    /// Returns `true` if cancellation has been requested.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    /// Returns `Err(DiriangenError::Cancelled)` when cancelled.
    pub fn check(&self) -> Result<(), DiriangenError> {
        if self.is_cancelled() {
            Err(DiriangenError::Cancelled)
        } else {
            Ok(())
        }
    }
}

/// Progress snapshot emitted during compression, extraction, or testing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgressUpdate {
    pub current_entry: String,
    pub bytes_processed: u64,
    pub total_bytes: Option<u64>,
    pub entries_processed: usize,
    pub total_entries: Option<usize>,
    pub bytes_per_sec: u64,
    pub eta_seconds: Option<u64>,
}

/// Centralized DRY progress tracker computing throughput (`bytes_per_sec`) and ETA.
#[derive(Debug, Clone)]
pub struct ProgressTracker {
    started_at: Instant,
    total_bytes: Option<u64>,
    total_entries: Option<usize>,
}

impl ProgressTracker {
    /// Creates a new tracker anchored at the current monotonic timestamp.
    pub fn new(total_bytes: Option<u64>, total_entries: Option<usize>) -> Self {
        Self {
            started_at: Instant::now(),
            total_bytes,
            total_entries,
        }
    }

    /// Computes a `ProgressUpdate` snapshot using checked/saturating integer arithmetic.
    pub fn snapshot(
        &self,
        current_entry: impl Into<String>,
        bytes_processed: u64,
        entries_processed: usize,
    ) -> ProgressUpdate {
        let elapsed_ms = self.started_at.elapsed().as_millis();
        let bytes_per_sec = u128::from(bytes_processed)
            .saturating_mul(1000)
            .checked_div(elapsed_ms)
            .map_or(bytes_processed, |rate| {
                u64::try_from(rate).unwrap_or(u64::MAX)
            });

        let eta_seconds = self.total_bytes.and_then(|total| {
            let remaining = total.saturating_sub(bytes_processed);
            if remaining == 0 {
                Some(0)
            } else {
                remaining.checked_div(bytes_per_sec)
            }
        });

        ProgressUpdate {
            current_entry: current_entry.into(),
            bytes_processed,
            total_bytes: self.total_bytes,
            entries_processed,
            total_entries: self.total_entries,
            bytes_per_sec,
            eta_seconds,
        }
    }

    /// Emits a progress update through `ctx` if a callback is registered.
    pub fn emit(
        &self,
        ctx: &OperationContext,
        current_entry: impl Into<String>,
        bytes_processed: u64,
        entries_processed: usize,
    ) {
        if ctx.on_progress.is_some() {
            ctx.emit_progress(self.snapshot(current_entry, bytes_processed, entries_processed));
        }
    }
}

/// Configurable safety limits defending against Zip-Bombs and symlink escapes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityLimits {
    pub max_entry_bytes: u64,
    pub max_total_bytes: u64,
    pub max_compression_ratio: Option<u64>,
    pub allow_symlinks: bool,
}

impl Default for SecurityLimits {
    fn default() -> Self {
        Self {
            max_entry_bytes: 4 * 1024 * 1024 * 1024,
            max_total_bytes: 16 * 1024 * 1024 * 1024,
            max_compression_ratio: Some(1000),
            allow_symlinks: false,
        }
    }
}

/// Thread-safe callback receiving progress updates.
pub type ProgressCallback = Arc<dyn Fn(ProgressUpdate) + Send + Sync>;

/// Shared execution context carrying cancellation, security limits, and progress reporting.
#[derive(Clone, Default)]
pub struct OperationContext {
    pub cancel_token: CancellationToken,
    pub limits: SecurityLimits,
    pub on_progress: Option<ProgressCallback>,
    pub password: Option<SecretString>,
}

impl std::fmt::Debug for OperationContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperationContext")
            .field("cancel_token", &self.cancel_token)
            .field("limits", &self.limits)
            .field("has_progress_callback", &self.on_progress.is_some())
            .finish()
    }
}

impl OperationContext {
    /// Creates a new context with default limits and no progress callback.
    pub fn new() -> Self {
        Self::default()
    }

    /// Overrides the security limits on this context.
    pub fn with_limits(mut self, limits: SecurityLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Attaches a cancellation token to this context.
    pub fn with_cancel_token(mut self, cancel_token: CancellationToken) -> Self {
        self.cancel_token = cancel_token;
        self
    }

    /// Attaches a progress callback to this context.
    pub fn with_progress(mut self, callback: ProgressCallback) -> Self {
        self.on_progress = Some(callback);
        self
    }

    /// Attaches an archive password to this context (used for previews/listings).
    pub fn with_password(mut self, password: Option<SecretString>) -> Self {
        self.password = password;
        self
    }

    /// Emits a progress update if a callback is registered.
    pub fn emit_progress(&self, update: ProgressUpdate) {
        if let Some(cb) = &self.on_progress {
            cb(update);
        }
    }
}
