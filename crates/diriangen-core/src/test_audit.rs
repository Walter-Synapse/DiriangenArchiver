use std::fmt::Write as _;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

use blake2::{Blake2b512, Digest};
use crc32fast::Hasher as Crc32Hasher;
use sha2::Sha256;

use crate::context::OperationContext;
use crate::crypto::SecretString;
use crate::error::DiriangenError;
use crate::format::{FormatId, TestReport};
use crate::path_guard::STREAM_BUF_SIZE;

/// Classification of an integrity or security issue discovered during `test_archive_detailed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestIssueKind {
    CorruptData,
    PathTraversal,
    SymlinkEscape,
    ZipBombLimit,
    CompressionRatio,
    IoError,
    UnsupportedFormat,
}

/// Single granular failure detected for a specific archive entry or stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestIssue {
    pub entry_path: String,
    pub kind: TestIssueKind,
    pub detail: String,
}

impl TestIssue {
    /// Converts a `DiriangenError` into a structured `TestIssue` attached to `entry_path`.
    pub fn from_error(entry_path: impl Into<String>, err: &DiriangenError) -> Self {
        let kind = match err {
            DiriangenError::PathTraversal(_) => TestIssueKind::PathTraversal,
            DiriangenError::SymlinkEscape(_) => TestIssueKind::SymlinkEscape,
            DiriangenError::ZipBombLimitExceeded { .. } => TestIssueKind::ZipBombLimit,
            DiriangenError::CompressionRatioExceeded { .. } => TestIssueKind::CompressionRatio,
            DiriangenError::UnsupportedFormat(_) | DiriangenError::WriteUnsupportedFormat(_) => {
                TestIssueKind::UnsupportedFormat
            }
            DiriangenError::Io { .. } | DiriangenError::NotFound(_) => TestIssueKind::IoError,
            _ => TestIssueKind::CorruptData,
        };
        Self {
            entry_path: entry_path.into(),
            kind,
            detail: err.to_string(),
        }
    }
}

/// Pure-Rust cryptographic and integrity digests of an archive file on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveDigests {
    pub crc32: u32,
    pub sha256: String,
    pub blake2b: String,
}

/// Options configuring detailed single- or multi-archive integrity testing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestOptions {
    pub continue_on_error: bool,
    pub compute_digests: bool,
    /// Optional password used to decrypt encrypted entries during the audit.
    pub password: Option<SecretString>,
}

impl Default for TestOptions {
    fn default() -> Self {
        Self {
            continue_on_error: true,
            compute_digests: false,
            password: None,
        }
    }
}

/// Detailed audit outcome for a single archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveTestResult {
    pub archive_path: PathBuf,
    pub format: Option<FormatId>,
    pub entries_tested: usize,
    pub total_bytes_verified: u64,
    pub duration_ms: u64,
    pub issues: Vec<TestIssue>,
    pub digests: Option<ArchiveDigests>,
}

impl ArchiveTestResult {
    /// Returns `true` when zero integrity or security issues were found.
    pub fn is_ok(&self) -> bool {
        self.issues.is_empty()
    }
}

/// Aggregate audit report across one or more archives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchTestReport {
    pub results: Vec<ArchiveTestResult>,
    pub total_duration_ms: u64,
}

impl BatchTestReport {
    pub fn ok_count(&self) -> usize {
        self.results.iter().filter(|r| r.is_ok()).count()
    }

    pub fn failed_count(&self) -> usize {
        self.results.iter().filter(|r| !r.is_ok()).count()
    }

    pub fn total_entries(&self) -> usize {
        self.results
            .iter()
            .fold(0usize, |acc, r| acc.saturating_add(r.entries_tested))
    }

    pub fn total_bytes(&self) -> u64 {
        self.results
            .iter()
            .fold(0u64, |acc, r| acc.saturating_add(r.total_bytes_verified))
    }

    pub fn all_ok(&self) -> bool {
        self.failed_count() == 0
    }

    /// Formats a clean plain-text audit log suitable for clipboard export or CLI output.
    pub fn format_plain_log(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Diriangen Archiver Integrity Audit — {} OK, {} FAILED ({} entries, {} bytes, {} ms)",
            self.ok_count(),
            self.failed_count(),
            self.total_entries(),
            self.total_bytes(),
            self.total_duration_ms,
        );

        for res in &self.results {
            let status = if res.is_ok() { "OK" } else { "FAILED" };
            let fmt_label = res.format.map_or("UNKNOWN", FormatId::display_name);
            let _ = writeln!(
                out,
                "[{status}] {} ({fmt_label}) — {} entries, {} bytes, {} ms",
                res.archive_path.display(),
                res.entries_tested,
                res.total_bytes_verified,
                res.duration_ms,
            );
            if let Some(d) = &res.digests {
                let _ = writeln!(out, "  CRC32  : {:08x}", d.crc32);
                let _ = writeln!(out, "  SHA256 : {}", d.sha256);
                let _ = writeln!(out, "  BLAKE2b: {}", d.blake2b);
            }
            for issue in &res.issues {
                let _ = writeln!(
                    out,
                    "  ! [{}] {:?}: {}",
                    issue.entry_path, issue.kind, issue.detail
                );
            }
        }

        out
    }
}

/// Internal outcome returned by backend `test_detailed` implementations.
pub struct BackendTestOutcome {
    pub report: TestReport,
    pub issues: Vec<TestIssue>,
}

/// Computes CRC32, SHA-256, and BLAKE2b digests of `path` in a single 64 KiB streaming pass.
pub fn compute_file_digests(
    path: &Path,
    ctx: &OperationContext,
) -> Result<ArchiveDigests, DiriangenError> {
    let file = File::open(path).map_err(|source| DiriangenError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut reader = BufReader::new(file);
    let mut buf = [0u8; STREAM_BUF_SIZE];

    let mut crc = Crc32Hasher::new();
    let mut sha = Sha256::new();
    let mut blake = Blake2b512::new();

    loop {
        ctx.cancel_token.check()?;
        let n = reader.read(&mut buf).map_err(|source| DiriangenError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if n == 0 {
            break;
        }
        if let Some(chunk) = buf.get(..n) {
            crc.update(chunk);
            sha.update(chunk);
            blake.update(chunk);
        }
    }

    Ok(ArchiveDigests {
        crc32: crc.finalize(),
        sha256: bytes_to_hex(&sha.finalize()),
        blake2b: bytes_to_hex(&blake.finalize()),
    })
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}
