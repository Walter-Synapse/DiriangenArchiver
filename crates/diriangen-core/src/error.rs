use std::path::PathBuf;

use thiserror::Error;

/// Core error type for Diriangen Archiver operations.
#[derive(Debug, Error)]
pub enum DiriangenError {
    #[error("I/O error accessing '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("path does not exist: '{0}'")]
    NotFound(PathBuf),
    #[error("path is not a directory: '{0}'")]
    NotADirectory(PathBuf),
    #[error("unsupported archive format: '{0}'")]
    UnsupportedFormat(PathBuf),
    #[error("creating archives is not supported for format: {0}")]
    WriteUnsupportedFormat(String),
    #[error("format {0} only supports compressing a single regular file")]
    SingleFileFormatRequiresOneFile(String),
    #[error("unsafe path traversal detected in archive entry: '{0}'")]
    PathTraversal(String),
    #[error("unsafe symlink entry rejected: '{0}'")]
    SymlinkEscape(String),
    #[error("archive decompression exceeded limit ({actual} bytes > {limit} bytes)")]
    ZipBombLimitExceeded { limit: u64, actual: u64 },
    #[error("compression ratio exceeded limit ({actual_ratio}:1 > {max_ratio}:1)")]
    CompressionRatioExceeded { max_ratio: u64, actual_ratio: u64 },
    #[error("operation cancelled")]
    Cancelled,
    #[error("destination already exists: '{0}'")]
    ConflictExists(PathBuf),
    #[error("corrupt or invalid archive: {0}")]
    CorruptArchive(String),
    #[error("password required for encrypted archive: '{0}'")]
    PasswordRequired(PathBuf),
    #[error("invalid password or bad key for encrypted archive: '{0}'")]
    InvalidPassword(PathBuf),
    #[error("archive is locked and cannot be modified: '{0}'")]
    LockedArchive(PathBuf),
    #[error("encryption is not supported for format: {0}")]
    EncryptionUnsupportedFormat(String),
    #[error("cryptographic operation failed: {0}")]
    Crypto(String),
    #[error("recovery/repair failed: {0}")]
    Recovery(String),
}
