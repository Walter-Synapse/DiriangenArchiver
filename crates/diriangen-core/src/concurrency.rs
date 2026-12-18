//! Bounded, pure-Rust concurrency engine for parallel entry processing and multi-threaded hashing.
//!
//! Uses `std::thread::scope` with an atomic work-stealing index — zero unsafe code,
//! zero external thread-pool dependencies, deterministic output ordering, and instant
//! cooperative cancellation via [`CancellationToken`].

use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use crate::context::{CancellationToken, OperationContext};
use crate::error::DiriangenError;
use crate::test_audit::{ArchiveDigests, compute_file_digests};

/// Default upper bound on worker threads when hardware parallelism is high.
pub const DEFAULT_MAX_THREADS: usize = 4;

/// Configuration for bounded parallel execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConcurrencyConfig {
    /// Maximum number of worker threads to spawn (`>= 1`).
    pub max_threads: usize,
}

impl Default for ConcurrencyConfig {
    fn default() -> Self {
        let hw = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        Self {
            max_threads: hw.clamp(1, DEFAULT_MAX_THREADS),
        }
    }
}

impl ConcurrencyConfig {
    /// Creates a bounded concurrency configuration clamped to `[1, max_hw]`.
    pub fn with_threads(threads: usize) -> Self {
        let hw = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        Self {
            max_threads: threads.clamp(1, hw.max(1)),
        }
    }

    /// Returns the effective worker count for `item_count` items.
    pub fn effective_workers(&self, item_count: usize) -> usize {
        if item_count <= 1 {
            1
        } else {
            self.max_threads.max(1).min(item_count)
        }
    }
}

/// Processes `items` in parallel using at most `config.max_threads` worker threads,
/// preserving the original item order and stopping immediately on cancellation or error.
pub fn parallel_map<T, R, F>(
    items: &[T],
    config: ConcurrencyConfig,
    cancel: &CancellationToken,
    work: F,
) -> Result<Vec<R>, DiriangenError>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> Result<R, DiriangenError> + Sync,
{
    if items.is_empty() {
        return Ok(Vec::new());
    }
    cancel.check()?;

    let workers = config.effective_workers(items.len());
    if workers <= 1 {
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            cancel.check()?;
            out.push(work(item)?);
        }
        return Ok(out);
    }

    let next_idx = AtomicUsize::new(0);
    let results: Mutex<Vec<Option<R>>> = Mutex::new((0..items.len()).map(|_| None).collect());
    let first_error: Mutex<Option<DiriangenError>> = Mutex::new(None);

    thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    if cancel.is_cancelled() {
                        break;
                    }
                    if first_error.lock().map(|g| g.is_some()).unwrap_or(true) {
                        break;
                    }
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    if idx >= items.len() {
                        break;
                    }
                    match work(&items[idx]) {
                        Ok(val) => {
                            if let Ok(mut guard) = results.lock() {
                                guard[idx] = Some(val);
                            }
                        }
                        Err(err) => {
                            if let Ok(mut guard) = first_error.lock()
                                && guard.is_none()
                            {
                                *guard = Some(err);
                            }
                            break;
                        }
                    }
                }
            });
        }
    });

    if let Ok(mut err_guard) = first_error.lock()
        && let Some(err) = err_guard.take()
    {
        return Err(err);
    }
    cancel.check()?;

    let mut guard = results
        .into_inner()
        .map_err(|_| DiriangenError::CorruptArchive("parallel_map mutex poisoned".into()))?;
    let mut out = Vec::with_capacity(items.len());
    for slot in guard.drain(..) {
        match slot {
            Some(val) => out.push(val),
            None => return Err(DiriangenError::Cancelled),
        }
    }
    Ok(out)
}

/// Computes CRC32, SHA-256, and BLAKE2b digests for multiple files in parallel
/// using a bounded thread pool with cooperative cancellation.
pub fn parallel_hash_files(
    paths: &[PathBuf],
    config: ConcurrencyConfig,
    cancel: &CancellationToken,
) -> Result<Vec<(PathBuf, ArchiveDigests)>, DiriangenError> {
    parallel_map(paths, config, cancel, |path| {
        let ctx = OperationContext {
            cancel_token: cancel.clone(),
            ..OperationContext::default()
        };
        let digests = compute_file_digests(path, &ctx)?;
        Ok((path.clone(), digests))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::Write;
    use tempfile::tempdir;

    #[test]
    fn parallel_map_preserves_order_and_respects_cancellation() {
        let items: Vec<usize> = (0..64).collect();
        let cancel = CancellationToken::new();
        let res = parallel_map(&items, ConcurrencyConfig::with_threads(4), &cancel, |&x| {
            Ok(x * 3)
        })
        .expect("parallel_map");
        let expected: Vec<usize> = (0..64).map(|x| x * 3).collect();
        assert_eq!(res, expected);

        cancel.cancel();
        assert!(matches!(
            parallel_map(
                &items,
                ConcurrencyConfig::with_threads(4),
                &cancel,
                |&x| Ok(x)
            ),
            Err(DiriangenError::Cancelled)
        ));
    }

    #[test]
    fn parallel_hash_files_computes_digests_across_threads() {
        let dir = tempdir().expect("tempdir");
        let mut paths = Vec::new();
        for i in 0..8 {
            let p = dir.path().join(format!("f{i}.bin"));
            let mut f = File::create(&p).expect("create");
            f.write_all(format!("payload-{i}").as_bytes())
                .expect("write");
            paths.push(p);
        }

        let cancel = CancellationToken::new();
        let results =
            parallel_hash_files(&paths, ConcurrencyConfig::with_threads(4), &cancel).expect("hash");
        assert_eq!(results.len(), 8);
        for (idx, (p, d)) in results.iter().enumerate() {
            assert_eq!(p, &paths[idx]);
            assert!(!d.sha256.is_empty());
            assert!(!d.blake2b.is_empty());
        }
    }
}
