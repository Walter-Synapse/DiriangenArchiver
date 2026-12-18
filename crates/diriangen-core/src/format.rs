use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use walkdir::WalkDir;

use crate::context::OperationContext;
use crate::crypto::SecretString;
use crate::error::DiriangenError;
use crate::extract_policy::{ExtractOptions, ExtractReport};
use crate::formats::codecs::{self, CompressionCodec};
use crate::formats::rar::RarBackend;
use crate::formats::sevenz_format::SevenZBackend;
use crate::formats::single_format::SingleFileBackend;
use crate::formats::tar_format::TarBackend;
use crate::formats::zip_format::ZipBackend;
use crate::recovery::{is_archive_locked, write_recovery_record};
use crate::test_audit::{
    ArchiveTestResult, BackendTestOutcome, BatchTestReport, TestIssue, TestOptions,
    compute_file_digests,
};
use crate::virtual_tree::{EntryPreview, VirtualArchiveTree, read_bounded_preview};
use crate::volumes::resolve_volume_set;

/// Supported archive and compression formats in `diriangen-core`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatId {
    Zip,
    Tar,
    TarGz,
    TarXz,
    TarZst,
    TarBz2,
    Gz,
    Xz,
    Zst,
    Bz2,
    Rar,
    SevenZ,
}

impl FormatId {
    /// Detects archive format from a file path extension (case-insensitive).
    pub fn from_path(path: &Path) -> Option<Self> {
        let raw_name = path.file_name()?.to_str()?.to_ascii_lowercase();
        // Split volumes such as `archive.zip.001`, `archive.7z.002` carry the real
        // extension before the numeric suffix.
        let name = if let Some((base, suffix)) = raw_name.rsplit_once('.')
            && suffix.len() >= 3
            && suffix.bytes().all(|b| b.is_ascii_digit())
            && !base.is_empty()
        {
            base.to_string()
        } else if let Some((base, ext)) = raw_name.rsplit_once('.')
            && crate::volumes::is_split_zip_volume_ext(ext)
        {
            format!("{base}.zip")
        } else {
            raw_name
        };
        if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
            Some(Self::TarGz)
        } else if name.ends_with(".tar.xz") || name.ends_with(".txz") {
            Some(Self::TarXz)
        } else if name.ends_with(".tar.zst") || name.ends_with(".tzst") {
            Some(Self::TarZst)
        } else if name.ends_with(".tar.bz2") || name.ends_with(".tbz2") {
            Some(Self::TarBz2)
        } else if name.ends_with(".tar") {
            Some(Self::Tar)
        } else if name.ends_with(".zip") {
            Some(Self::Zip)
        } else if name.ends_with(".gz") {
            Some(Self::Gz)
        } else if name.ends_with(".xz") {
            Some(Self::Xz)
        } else if name.ends_with(".zst") {
            Some(Self::Zst)
        } else if name.ends_with(".bz2") {
            Some(Self::Bz2)
        } else if name.ends_with(".7z") {
            Some(Self::SevenZ)
        } else if name.ends_with(".rar") {
            // Covers single-file RAR and `.partN.rar` multi-volume sets.
            Some(Self::Rar)
        } else if name
            .rsplit_once('.')
            .is_some_and(|(_, ext)| crate::volumes::is_old_rar_volume_ext(ext))
        {
            // Legacy RAR volumes use `.r00`..`.z99`.
            Some(Self::Rar)
        } else {
            None
        }
    }

    /// Hybrid detection using magic bytes first (including inner `ustar` header peek for
    /// compressed streams), falling back to `from_path` if bytes are corrupt/unrecognized.
    pub fn detect(path: &Path) -> Option<Self> {
        let first_volume = resolve_volume_set(path).first;
        let header = read_header_bytes(&first_volume, 512);

        if let Some(buf) = header {
            if buf.starts_with(&[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]) {
                return Some(Self::SevenZ);
            }
            if buf.starts_with(b"Rar!\x1a\x07\x00") || buf.starts_with(b"Rar!\x1a\x07\x01\x00") {
                return Some(Self::Rar);
            }
            if buf.starts_with(b"PK\x03\x04")
                || buf.starts_with(b"PK\x05\x06")
                || buf.starts_with(b"PK\x07\x08")
            {
                return Some(Self::Zip);
            }
            if is_tar_header(&buf) {
                return Some(Self::Tar);
            }

            let codec = if buf.starts_with(&[0x1f, 0x8b]) {
                Some(CompressionCodec::Gzip)
            } else if buf.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]) {
                Some(CompressionCodec::Xz)
            } else if buf.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
                Some(CompressionCodec::Zstd)
            } else if buf.starts_with(b"BZh") {
                Some(CompressionCodec::Bzip2)
            } else {
                None
            };

            if let Some(codec) = codec {
                return Some(resolve_stream_format(path, codec));
            }
        }

        Self::from_path(path)
    }

    /// Returns `true` when Diriangen Archiver supports creating archives in this format.
    pub fn can_write(self) -> bool {
        matches!(
            self,
            Self::Zip | Self::Tar | Self::TarGz | Self::TarXz | Self::Gz | Self::Xz | Self::SevenZ
        )
    }

    /// Returns `true` when Diriangen Archiver supports editing/deleting entries in this format.
    pub fn can_edit(self) -> bool {
        matches!(self, Self::Zip | Self::Tar | Self::TarGz | Self::TarXz)
    }

    /// Canonical file extension (without leading dot).
    pub fn extension(self) -> &'static str {
        match self {
            Self::Zip => "zip",
            Self::Tar => "tar",
            Self::TarGz => "tar.gz",
            Self::TarXz => "tar.xz",
            Self::TarZst => "tar.zst",
            Self::TarBz2 => "tar.bz2",
            Self::Gz => "gz",
            Self::Xz => "xz",
            Self::Zst => "zst",
            Self::Bz2 => "bz2",
            Self::Rar => "rar",
            Self::SevenZ => "7z",
        }
    }

    /// Human-readable display label.
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Zip => "ZIP",
            Self::Tar => "TAR",
            Self::TarGz => "TAR.GZ",
            Self::TarXz => "TAR.XZ",
            Self::TarZst => "TAR.ZST",
            Self::TarBz2 => "TAR.BZ2",
            Self::Gz => "GZ",
            Self::Xz => "XZ",
            Self::Zst => "ZST",
            Self::Bz2 => "BZ2",
            Self::Rar => "RAR",
            Self::SevenZ => "7Z",
        }
    }

    /// All formats recognized by `diriangen-core`.
    pub fn all() -> &'static [Self] {
        &[
            Self::Zip,
            Self::Tar,
            Self::TarGz,
            Self::TarXz,
            Self::TarZst,
            Self::TarBz2,
            Self::Gz,
            Self::Xz,
            Self::Zst,
            Self::Bz2,
            Self::Rar,
            Self::SevenZ,
        ]
    }

    /// Multi-file container formats supporting creation in `diriangen-core`.
    pub fn writable() -> &'static [Self] {
        &[Self::Zip, Self::Tar, Self::TarGz, Self::TarXz, Self::SevenZ]
    }

    /// Single-file stream formats supporting creation in `diriangen-core`.
    pub fn writable_single() -> &'static [Self] {
        &[Self::Gz, Self::Xz]
    }
}

fn read_header_bytes(path: &Path, max_len: usize) -> Option<Vec<u8>> {
    let mut file = File::open(path).ok()?;
    let mut buf = vec![0u8; max_len];
    let n = file.read(&mut buf).ok()?;
    buf.truncate(n);
    Some(buf)
}

fn is_tar_header(buf: &[u8]) -> bool {
    buf.len() >= 263 && buf.get(257..262) == Some(b"ustar")
}

fn resolve_stream_format(path: &Path, codec: CompressionCodec) -> FormatId {
    let by_ext = FormatId::from_path(path);
    let (tar_fmt, single_fmt) = match codec {
        CompressionCodec::Gzip => (FormatId::TarGz, FormatId::Gz),
        CompressionCodec::Xz => (FormatId::TarXz, FormatId::Xz),
        CompressionCodec::Zstd => (FormatId::TarZst, FormatId::Zst),
        CompressionCodec::Bzip2 => (FormatId::TarBz2, FormatId::Bz2),
    };

    if by_ext == Some(tar_fmt) {
        return tar_fmt;
    }

    if let Ok(prefix) = codecs::peek_decompressed_prefix(codec, path, 512)
        && is_tar_header(&prefix)
    {
        return tar_fmt;
    }

    single_fmt
}

/// Metadata describing a single entry inside an archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveEntryInfo {
    pub path: String,
    pub is_dir: bool,
    pub uncompressed_size: u64,
    pub compressed_size: Option<u64>,
    pub crc32: Option<u32>,
    pub modified: Option<String>,
}

/// Summary produced by `test_archive`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestReport {
    pub format: FormatId,
    pub entries_tested: usize,
    pub total_bytes_verified: u64,
}

/// Update mode controlling how `create_archive` interacts with an existing archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UpdateMode {
    #[default]
    AddAndReplace,
    AddAndUpdate,
    FreshenExisting,
    UpdateExisting,
}

impl UpdateMode {
    pub fn as_id(self) -> &'static str {
        match self {
            Self::AddAndReplace => "add_and_replace",
            Self::AddAndUpdate => "add_and_update",
            Self::FreshenExisting => "freshen_existing",
            Self::UpdateExisting => "update_existing",
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        match id.trim().to_ascii_lowercase().as_str() {
            "add_and_replace" => Some(Self::AddAndReplace),
            "add_and_update" => Some(Self::AddAndUpdate),
            "freshen_existing" => Some(Self::FreshenExisting),
            "update_existing" => Some(Self::UpdateExisting),
            _ => None,
        }
    }
}

/// Codec selection for 7z archive creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SevenZCodec {
    #[default]
    Lzma2,
    Lzma,
    DeltaLzma2,
    BcjX86Lzma2,
    Deflate,
    Store,
}

impl SevenZCodec {
    pub const ALL: &'static [Self] = &[
        Self::Lzma2,
        Self::Lzma,
        Self::DeltaLzma2,
        Self::BcjX86Lzma2,
        Self::Deflate,
        Self::Store,
    ];

    pub fn as_id(self) -> &'static str {
        match self {
            Self::Lzma2 => "lzma2",
            Self::Lzma => "lzma",
            Self::DeltaLzma2 => "delta_lzma2",
            Self::BcjX86Lzma2 => "bcj_x86_lzma2",
            Self::Deflate => "deflate",
            Self::Store => "store",
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        match id.trim().to_ascii_lowercase().as_str() {
            "lzma2" => Some(Self::Lzma2),
            "lzma" => Some(Self::Lzma),
            "delta_lzma2" | "delta" => Some(Self::DeltaLzma2),
            "bcj_x86_lzma2" | "bcj" | "bcj_x86" => Some(Self::BcjX86Lzma2),
            "deflate" => Some(Self::Deflate),
            "store" | "copy" => Some(Self::Store),
            _ => None,
        }
    }
}

/// Options controlling archive creation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveOptions {
    pub compression_level: u32,
    pub comment: Option<String>,
    pub update_mode: UpdateMode,
    pub exclude_patterns: Vec<String>,
    pub store_full_paths: bool,
    pub preserve_mtime: bool,
    pub set_archive_time_to_latest: bool,
    /// Dictionary size in KiB for LZMA/LZMA2 (7z). `None` uses the codec default.
    pub dictionary_size_kb: Option<u32>,
    /// 7z compression method/filter pipeline.
    pub sevenz_codec: SevenZCodec,
    /// Compress entries into solid blocks (7z).
    pub solid: bool,
    /// Optional AES-256 password for encrypted archive creation (7z).
    pub password: Option<SecretString>,
    /// Encrypt 7z headers / filenames when a password is set.
    pub encrypt_filenames: bool,
    /// Split the resulting archive into volumes of this many bytes.
    pub split_volume_size: Option<u64>,
    /// Generate a Reed-Solomon recovery record with this parity percentage.
    pub recovery_record_percent: Option<u8>,
    /// Mark the resulting archive as locked against modification.
    pub lock_archive: bool,
}

impl Default for ArchiveOptions {
    fn default() -> Self {
        Self {
            compression_level: 6,
            comment: None,
            update_mode: UpdateMode::AddAndReplace,
            exclude_patterns: Vec::new(),
            store_full_paths: false,
            preserve_mtime: true,
            set_archive_time_to_latest: false,
            dictionary_size_kb: None,
            sevenz_codec: SevenZCodec::Lzma2,
            solid: false,
            password: None,
            encrypt_filenames: true,
            split_volume_size: None,
            recovery_record_percent: None,
            lock_archive: false,
        }
    }
}

/// Result of a pure-Rust in-memory compression benchmark.
#[derive(Debug, Clone, PartialEq)]
pub struct BenchmarkReport {
    pub payload_bytes: u64,
    pub compressed_bytes: u64,
    pub compress_mb_per_sec: f64,
    pub decompress_mb_per_sec: f64,
    pub elapsed_ms: u64,
}

/// Normalized input item collected from disk for archive creation.
#[derive(Debug, Clone)]
pub struct SourceItem {
    pub disk_path: PathBuf,
    pub archive_path: String,
    pub is_dir: bool,
    pub size: u64,
}

/// Shared trait implemented by every archive format backend.
pub trait ArchiveBackend: Sync {
    fn list(&self, archive_path: &Path) -> Result<Vec<ArchiveEntryInfo>, DiriangenError>;

    /// Lists entries using an optional archive password (overridden by encrypted backends).
    fn list_with_password(
        &self,
        archive_path: &Path,
        _password: Option<&SecretString>,
    ) -> Result<Vec<ArchiveEntryInfo>, DiriangenError> {
        self.list(archive_path)
    }

    fn extract(
        &self,
        archive_path: &Path,
        dest_dir: &Path,
        ctx: &OperationContext,
    ) -> Result<(), DiriangenError> {
        self.extract_with_options(archive_path, dest_dir, &ExtractOptions::default(), ctx)?;
        Ok(())
    }

    fn extract_with_options(
        &self,
        archive_path: &Path,
        dest_dir: &Path,
        opts: &ExtractOptions,
        ctx: &OperationContext,
    ) -> Result<ExtractReport, DiriangenError>;

    fn test(
        &self,
        archive_path: &Path,
        ctx: &OperationContext,
    ) -> Result<TestReport, DiriangenError> {
        let strict = TestOptions {
            continue_on_error: false,
            compute_digests: false,
            password: None,
        };
        let outcome = self.test_detailed(archive_path, &strict, ctx)?;
        Ok(outcome.report)
    }

    fn test_detailed(
        &self,
        archive_path: &Path,
        opts: &TestOptions,
        ctx: &OperationContext,
    ) -> Result<BackendTestOutcome, DiriangenError>;

    fn create(
        &self,
        sources: &[PathBuf],
        output_path: &Path,
        exclude_paths: &[PathBuf],
        opts: &ArchiveOptions,
        ctx: &OperationContext,
    ) -> Result<(), DiriangenError>;

    fn read_entry_preview(
        &self,
        archive_path: &Path,
        entry_path: &str,
        max_bytes: usize,
        ctx: &OperationContext,
    ) -> Result<EntryPreview, DiriangenError>;

    fn delete_entries(
        &self,
        archive_path: &Path,
        output_path: &Path,
        targets: &[String],
        ctx: &OperationContext,
    ) -> Result<usize, DiriangenError>;
}

/// Collects files and directories from `sources`, normalizing archive-relative paths with `/`
/// and excluding any paths listed in `exclude_paths` (preventing self-inclusion).
pub fn collect_source_items(
    sources: &[PathBuf],
    exclude_paths: &[PathBuf],
    ctx: &OperationContext,
) -> Result<Vec<SourceItem>, DiriangenError> {
    let canonical_excludes: Vec<PathBuf> = exclude_paths
        .iter()
        .filter_map(|p| fs::canonicalize(p).ok())
        .collect();

    let mut items = Vec::new();

    for src in sources {
        ctx.cancel_token.check()?;
        if !src.exists() {
            return Err(DiriangenError::NotFound(src.clone()));
        }

        let base_parent = src.parent();
        for walked in WalkDir::new(src).follow_links(ctx.limits.allow_symlinks) {
            ctx.cancel_token.check()?;
            let entry = walked.map_err(|err| {
                let path = err.path().unwrap_or(src).to_path_buf();
                let source = err
                    .into_io_error()
                    .unwrap_or_else(|| std::io::Error::other("walkdir error"));
                DiriangenError::Io { path, source }
            })?;

            if entry.file_type().is_symlink() && !ctx.limits.allow_symlinks {
                continue;
            }

            let entry_path = entry.path();
            if is_excluded(entry_path, exclude_paths, &canonical_excludes) {
                continue;
            }

            let rel = match base_parent {
                Some(parent) if !parent.as_os_str().is_empty() => {
                    entry_path.strip_prefix(parent).unwrap_or(entry_path)
                }
                _ => entry_path,
            };

            let archive_path = normalize_archive_rel(rel, entry_path);
            if archive_path.is_empty() {
                continue;
            }

            let is_dir = entry.file_type().is_dir();
            let size = if is_dir {
                0
            } else {
                entry
                    .metadata()
                    .map_err(|err| {
                        let source = err
                            .into_io_error()
                            .unwrap_or_else(|| std::io::Error::other("metadata error"));
                        DiriangenError::Io {
                            path: entry_path.to_path_buf(),
                            source,
                        }
                    })?
                    .len()
            };

            items.push(SourceItem {
                disk_path: entry_path.to_path_buf(),
                archive_path,
                is_dir,
                size,
            });
        }
    }

    Ok(items)
}

fn is_excluded(
    entry_path: &Path,
    raw_excludes: &[PathBuf],
    canonical_excludes: &[PathBuf],
) -> bool {
    if raw_excludes.iter().any(|p| p == entry_path) {
        return true;
    }
    if !canonical_excludes.is_empty()
        && let Ok(canon) = fs::canonicalize(entry_path)
    {
        return canonical_excludes.iter().any(|c| c == &canon);
    }
    false
}

fn normalize_archive_rel(rel: &Path, fallback: &Path) -> String {
    let parts: Vec<String> = rel
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();

    if parts.is_empty() {
        fallback
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    } else {
        parts.join("/")
    }
}

/// RAII guard writing into a sibling `.part` temporary file and renaming atomically
/// on `commit()`. Automatically cleans up the `.part` file on error or cancellation.
struct AtomicOutputFile {
    temp_path: PathBuf,
    final_path: PathBuf,
    committed: bool,
}

impl AtomicOutputFile {
    fn prepare(final_path: &Path) -> Result<Self, DiriangenError> {
        let parent = final_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));

        fs::create_dir_all(parent).map_err(|source| DiriangenError::Io {
            path: parent.to_path_buf(),
            source,
        })?;

        let file_name = final_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "archive".to_string());
        let pid = std::process::id();
        let temp_name = format!(".{file_name}.diriangen.{pid}.part");
        let temp_path = parent.join(temp_name);

        Ok(Self {
            temp_path,
            final_path: final_path.to_path_buf(),
            committed: false,
        })
    }

    fn temp_path(&self) -> &Path {
        &self.temp_path
    }

    fn commit(mut self) -> Result<(), DiriangenError> {
        fs::rename(&self.temp_path, &self.final_path).map_err(|source| DiriangenError::Io {
            path: self.final_path.clone(),
            source,
        })?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for AtomicOutputFile {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.temp_path);
        }
    }
}

fn backend_for(format: FormatId) -> Box<dyn ArchiveBackend> {
    match format {
        FormatId::Zip => Box::new(ZipBackend),
        FormatId::Tar | FormatId::TarGz | FormatId::TarXz | FormatId::TarZst | FormatId::TarBz2 => {
            Box::new(TarBackend::new(format))
        }
        FormatId::Gz => Box::new(SingleFileBackend::new(format, CompressionCodec::Gzip)),
        FormatId::Xz => Box::new(SingleFileBackend::new(format, CompressionCodec::Xz)),
        FormatId::Zst => Box::new(SingleFileBackend::new(format, CompressionCodec::Zstd)),
        FormatId::Bz2 => Box::new(SingleFileBackend::new(format, CompressionCodec::Bzip2)),
        FormatId::Rar => Box::new(RarBackend),
        FormatId::SevenZ => Box::new(SevenZBackend),
    }
}

fn detect_backend(
    archive_path: &Path,
) -> Result<(FormatId, Box<dyn ArchiveBackend>), DiriangenError> {
    if !archive_path.exists() {
        return Err(DiriangenError::NotFound(archive_path.to_path_buf()));
    }
    let format = FormatId::detect(archive_path)
        .ok_or_else(|| DiriangenError::UnsupportedFormat(archive_path.to_path_buf()))?;
    Ok((format, backend_for(format)))
}

/// Lists all entries inside an archive without extracting to disk.
pub fn list_archive(archive_path: &Path) -> Result<Vec<ArchiveEntryInfo>, DiriangenError> {
    let (_, backend) = detect_backend(archive_path)?;
    backend.list(archive_path)
}

/// Lists entries using an optional password for encrypted archives (e.g. 7z).
pub fn list_archive_with_password(
    archive_path: &Path,
    password: Option<&SecretString>,
) -> Result<Vec<ArchiveEntryInfo>, DiriangenError> {
    let (_, backend) = detect_backend(archive_path)?;
    backend.list_with_password(archive_path, password)
}

/// Detects an archive's format and builds an in-memory `VirtualArchiveTree` for exploration.
pub fn open_archive_tree(
    archive_path: &Path,
) -> Result<(FormatId, VirtualArchiveTree), DiriangenError> {
    open_archive_tree_with_password(archive_path, None)
}

/// Builds a `VirtualArchiveTree` using an optional password for encrypted archives.
pub fn open_archive_tree_with_password(
    archive_path: &Path,
    password: Option<&SecretString>,
) -> Result<(FormatId, VirtualArchiveTree), DiriangenError> {
    let (format, backend) = detect_backend(archive_path)?;
    let entries = backend.list_with_password(archive_path, password)?;
    Ok((format, VirtualArchiveTree::from_entries(entries)))
}

/// Reads up to `max_bytes` of a single entry inside an archive in streaming mode.
pub fn read_entry_preview(
    archive_path: &Path,
    entry_path: &str,
    max_bytes: usize,
    ctx: &OperationContext,
) -> Result<EntryPreview, DiriangenError> {
    ctx.cancel_token.check()?;
    let (_, backend) = detect_backend(archive_path)?;
    backend.read_entry_preview(archive_path, entry_path, max_bytes, ctx)
}

/// Reads up to `max_bytes` of a local file on disk in streaming mode.
pub fn read_file_preview(
    path: &Path,
    max_bytes: usize,
    ctx: &OperationContext,
) -> Result<EntryPreview, DiriangenError> {
    ctx.cancel_token.check()?;
    if !path.exists() {
        return Err(DiriangenError::NotFound(path.to_path_buf()));
    }
    let meta = fs::metadata(path).map_err(|source| DiriangenError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !meta.is_file() {
        return Err(DiriangenError::NotFound(path.to_path_buf()));
    }
    let file = File::open(path).map_err(|source| DiriangenError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut reader = std::io::BufReader::new(file);
    let label = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    read_bounded_preview(&mut reader, &label, max_bytes, Some(meta.len()), ctx, path)
}

/// Atomically creates a new archive in the specified `format` from `sources`.
/// Writes to a sibling `.part` file and commits via rename only on success,
/// preserving any existing destination file if cancelled or failed.
/// When `opts.update_mode` is incremental and `output_path` already exists as an editable
/// archive, existing entries are merged according to `opts.update_mode`.
pub fn create_archive(
    sources: &[PathBuf],
    output_path: &Path,
    format: FormatId,
    opts: &ArchiveOptions,
    ctx: &OperationContext,
) -> Result<(), DiriangenError> {
    ctx.cancel_token.check()?;
    if !format.can_write() {
        return Err(DiriangenError::WriteUnsupportedFormat(
            format.display_name().to_string(),
        ));
    }
    if opts.password.as_ref().is_some_and(|p| !p.is_empty())
        && !matches!(format, FormatId::SevenZ | FormatId::Zip)
    {
        return Err(DiriangenError::EncryptionUnsupportedFormat(
            format.display_name().to_string(),
        ));
    }
    if output_path.exists() && is_archive_locked(output_path) {
        return Err(DiriangenError::LockedArchive(output_path.to_path_buf()));
    }

    let latest_mtime = if opts.set_archive_time_to_latest {
        find_latest_mtime(sources)
    } else {
        None
    };

    let split_size = opts.split_volume_size.filter(|size| *size > 0);

    if opts.update_mode != UpdateMode::AddAndReplace
        && split_size.is_none()
        && output_path.exists()
        && format.can_edit()
    {
        create_archive_incremental(sources, output_path, format, opts, ctx)?;
    } else {
        let atomic = AtomicOutputFile::prepare(output_path)?;
        let excludes = [output_path.to_path_buf(), atomic.temp_path().to_path_buf()];
        let backend = backend_for(format);
        if opts.exclude_patterns.is_empty() {
            backend.create(sources, atomic.temp_path(), &excludes, opts, ctx)?;
        } else {
            let filtered = stage_filtered_sources(sources, &opts.exclude_patterns, ctx)?;
            let staged_sources = collect_top_level_children(filtered.path())?;
            backend.create(&staged_sources, atomic.temp_path(), &excludes, opts, ctx)?;
        }
        if let Some(size) = split_size {
            let volumes = split_file_into_volumes(atomic.temp_path(), output_path, size, ctx)?;
            // AtomicOutputFile drops and removes the unsplit temp file.
            drop(atomic);
            apply_recovery_and_lock(&volumes, opts, ctx)?;
            return Ok(());
        }
        atomic.commit()?;
    }

    if let Some(mtime) = latest_mtime
        && let Ok(file) = fs::OpenOptions::new().write(true).open(output_path)
    {
        let _ = file.set_modified(mtime);
    }
    apply_recovery_and_lock(&[output_path.to_path_buf()], opts, ctx)?;

    Ok(())
}

fn apply_recovery_and_lock(
    paths: &[PathBuf],
    opts: &ArchiveOptions,
    ctx: &OperationContext,
) -> Result<(), DiriangenError> {
    if opts.recovery_record_percent.is_none() && !opts.lock_archive {
        return Ok(());
    }
    for path in paths {
        ctx.cancel_token.check()?;
        write_recovery_record(path, opts.recovery_record_percent, opts.lock_archive, ctx)?;
    }
    Ok(())
}

/// Splits `source_file` into `.001`, `.002`, ... volumes beside `output_path` atomically.
fn split_file_into_volumes(
    source_file: &Path,
    output_path: &Path,
    volume_size: u64,
    ctx: &OperationContext,
) -> Result<Vec<PathBuf>, DiriangenError> {
    let parent = output_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let base_name = output_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "archive".to_string());
    let source_len = fs::metadata(source_file)
        .map_err(|source| DiriangenError::Io {
            path: source_file.to_path_buf(),
            source,
        })?
        .len();
    let volume_count = if source_len == 0 {
        1
    } else {
        source_len.div_ceil(volume_size)
    };
    let pid = std::process::id();
    let mut staged: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(volume_count as usize);

    let build = (|| -> Result<(), DiriangenError> {
        let mut input = fs::File::open(source_file).map_err(|source| DiriangenError::Io {
            path: source_file.to_path_buf(),
            source,
        })?;
        let mut buf = vec![0u8; 64 * 1024];
        let mut remaining_total = source_len;
        let mut volume_index = 1u64;

        while remaining_total > 0 {
            ctx.cancel_token.check()?;
            let final_path = parent.join(format!("{base_name}.{volume_index:03}"));
            let temp_path = parent.join(format!(
                ".{base_name}.{volume_index:03}.diriangen.{pid}.part"
            ));
            let out_file = fs::File::create(&temp_path).map_err(|source| DiriangenError::Io {
                path: temp_path.clone(),
                source,
            })?;
            let mut writer = std::io::BufWriter::new(out_file);
            let mut remaining_volume = remaining_total.min(volume_size);
            while remaining_volume > 0 {
                ctx.cancel_token.check()?;
                let want = usize::try_from(remaining_volume.min(buf.len() as u64)).unwrap_or(0);
                let Some(slice) = buf.get_mut(..want) else {
                    break;
                };
                let n = input.read(slice).map_err(|source| DiriangenError::Io {
                    path: source_file.to_path_buf(),
                    source,
                })?;
                if n == 0 {
                    break;
                }
                writer
                    .write_all(&buf[..n])
                    .map_err(|source| DiriangenError::Io {
                        path: temp_path.clone(),
                        source,
                    })?;
                remaining_volume = remaining_volume.saturating_sub(n as u64);
                remaining_total = remaining_total.saturating_sub(n as u64);
            }
            writer.flush().map_err(|source| DiriangenError::Io {
                path: temp_path.clone(),
                source,
            })?;
            staged.push((temp_path, final_path));
            volume_index = volume_index.saturating_add(1);
        }
        Ok(())
    })();

    if let Err(err) = build {
        for (temp_path, _) in &staged {
            let _ = fs::remove_file(temp_path);
        }
        return Err(err);
    }

    let mut committed: Vec<PathBuf> = Vec::with_capacity(staged.len());
    for (temp_path, final_path) in &staged {
        if let Err(source) = fs::rename(temp_path, final_path) {
            for (temp, _) in &staged {
                let _ = fs::remove_file(temp);
            }
            for path in &committed {
                let _ = fs::remove_file(path);
            }
            return Err(DiriangenError::Io {
                path: final_path.clone(),
                source,
            });
        }
        committed.push(final_path.clone());
    }
    Ok(committed)
}

/// Converts an existing archive into another writable format atomically via extract + create.
pub fn convert_archive(
    source_archive: &Path,
    dest_archive: &Path,
    dest_format: FormatId,
    opts: &ArchiveOptions,
    ctx: &OperationContext,
) -> Result<(), DiriangenError> {
    ctx.cancel_token.check()?;
    if !dest_format.can_write() {
        return Err(DiriangenError::WriteUnsupportedFormat(
            dest_format.display_name().to_string(),
        ));
    }
    let staging = tempfile::tempdir().map_err(|source| DiriangenError::Io {
        path: source_archive.to_path_buf(),
        source,
    })?;
    extract_archive(source_archive, staging.path(), ctx)?;
    let children = collect_top_level_children(staging.path())?;
    let mut create_opts = opts.clone();
    create_opts.update_mode = UpdateMode::AddAndReplace;
    create_archive(&children, dest_archive, dest_format, &create_opts, ctx)
}

/// Runs a pure-Rust in-memory Deflate compression & decompression benchmark.
pub fn run_benchmark(ctx: &OperationContext) -> Result<BenchmarkReport, DiriangenError> {
    use std::io::Write;
    ctx.cancel_token.check()?;
    let started = Instant::now();

    // 4 MiB deterministic structured payload (mix of text & binary patterns)
    const PAYLOAD_SIZE: usize = 4 * 1024 * 1024;
    let mut payload = Vec::with_capacity(PAYLOAD_SIZE);
    let pattern = b"Diriangen Archiver 100% Pure Rust Benchmark Payload 0123456789ABCDEF\n";
    while payload.len() < PAYLOAD_SIZE {
        let remain = PAYLOAD_SIZE.saturating_sub(payload.len());
        let take = remain.min(pattern.len());
        payload.extend_from_slice(&pattern[..take]);
    }

    ctx.cancel_token.check()?;
    let comp_start = Instant::now();
    let mut encoder =
        flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    for chunk in payload.chunks(64 * 1024) {
        ctx.cancel_token.check()?;
        encoder
            .write_all(chunk)
            .map_err(|source| DiriangenError::Io {
                path: PathBuf::from("<benchmark>"),
                source,
            })?;
    }
    let compressed = encoder.finish().map_err(|source| DiriangenError::Io {
        path: PathBuf::from("<benchmark>"),
        source,
    })?;
    let comp_secs = comp_start.elapsed().as_secs_f64().max(1e-6);

    ctx.cancel_token.check()?;
    let decomp_start = Instant::now();
    let mut decoder = flate2::read::DeflateDecoder::new(compressed.as_slice());
    let mut out = Vec::with_capacity(PAYLOAD_SIZE);
    let mut buf = [0u8; 64 * 1024];
    loop {
        ctx.cancel_token.check()?;
        let n = decoder
            .read(&mut buf)
            .map_err(|source| DiriangenError::Io {
                path: PathBuf::from("<benchmark>"),
                source,
            })?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    let decomp_secs = decomp_start.elapsed().as_secs_f64().max(1e-6);

    let payload_mb = (payload.len() as f64) / (1024.0 * 1024.0);
    Ok(BenchmarkReport {
        payload_bytes: payload.len() as u64,
        compressed_bytes: compressed.len() as u64,
        compress_mb_per_sec: payload_mb / comp_secs,
        decompress_mb_per_sec: payload_mb / decomp_secs,
        elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
}

/// Generates a structured text report for a directory or archive.
pub fn generate_report(path: &Path) -> Result<String, DiriangenError> {
    let mut out = String::new();
    out.push_str(&format!(
        "Diriangen Archiver Report\nPath: {}\n",
        path.display()
    ));
    if path.is_dir() {
        let listing = crate::list_directory(path)?;
        out.push_str(&format!(
            "Type: Directory\nFiles: {}\nTotal bytes: {}\n\nEntries:\n",
            listing.total_files,
            crate::format_size_with_commas(listing.total_bytes)
        ));
        for entry in &listing.entries {
            if entry.kind == crate::EntryKind::ParentDir {
                continue;
            }
            let size_str = entry
                .size
                .map(crate::format_size_with_commas)
                .unwrap_or_else(|| "<DIR>".to_string());
            out.push_str(&format!("  {:>14}  {}\n", size_str, entry.name));
        }
    } else if let Some(fmt) = FormatId::detect(path) {
        let entries = list_archive(path)?;
        let total_unpacked: u64 = entries
            .iter()
            .fold(0u64, |acc, e| acc.saturating_add(e.uncompressed_size));
        out.push_str(&format!(
            "Type: Archive ({})\nEntries: {}\nTotal uncompressed bytes: {}\n\nEntries:\n",
            fmt.display_name(),
            entries.len(),
            crate::format_size_with_commas(total_unpacked)
        ));
        for entry in &entries {
            let size_str = if entry.is_dir {
                "<DIR>".to_string()
            } else {
                crate::format_size_with_commas(entry.uncompressed_size)
            };
            out.push_str(&format!("  {:>14}  {}\n", size_str, entry.path));
        }
    } else {
        return Err(DiriangenError::UnsupportedFormat(path.to_path_buf()));
    }
    Ok(out)
}

fn create_archive_incremental(
    sources: &[PathBuf],
    output_path: &Path,
    format: FormatId,
    opts: &ArchiveOptions,
    ctx: &OperationContext,
) -> Result<(), DiriangenError> {
    let staging = tempfile::tempdir().map_err(|source| DiriangenError::Io {
        path: output_path.to_path_buf(),
        source,
    })?;
    extract_archive(output_path, staging.path(), ctx)?;

    let items = collect_source_items(sources, &[output_path.to_path_buf()], ctx)?;
    for item in items {
        ctx.cancel_token.check()?;
        if matches_exclude_patterns(&item.archive_path, &opts.exclude_patterns) {
            continue;
        }
        let target = staging.path().join(&item.archive_path);
        if item.is_dir {
            if matches!(
                opts.update_mode,
                UpdateMode::AddAndReplace | UpdateMode::AddAndUpdate
            ) {
                let _ = fs::create_dir_all(&target);
            }
            continue;
        }

        let exists = target.exists();
        let should_copy = match opts.update_mode {
            UpdateMode::AddAndReplace => true,
            UpdateMode::AddAndUpdate => !exists || is_source_newer(&item.disk_path, &target),
            UpdateMode::FreshenExisting => exists && is_source_newer(&item.disk_path, &target),
            UpdateMode::UpdateExisting => exists,
        };

        if should_copy {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|source| DiriangenError::Io {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
            fs::copy(&item.disk_path, &target).map_err(|source| DiriangenError::Io {
                path: target.clone(),
                source,
            })?;
            if opts.preserve_mtime
                && let Ok(meta) = fs::metadata(&item.disk_path)
                && let Ok(mtime) = meta.modified()
                && let Ok(f) = fs::OpenOptions::new().write(true).open(&target)
            {
                let _ = f.set_modified(mtime);
            }
        }
    }

    let staged_sources = collect_top_level_children(staging.path())?;
    let atomic = AtomicOutputFile::prepare(output_path)?;
    let excludes = [output_path.to_path_buf(), atomic.temp_path().to_path_buf()];
    let backend = backend_for(format);
    backend.create(&staged_sources, atomic.temp_path(), &excludes, opts, ctx)?;
    atomic.commit()
}

fn is_source_newer(src: &Path, dst: &Path) -> bool {
    let src_m = fs::metadata(src).and_then(|m| m.modified()).ok();
    let dst_m = fs::metadata(dst).and_then(|m| m.modified()).ok();
    match (src_m, dst_m) {
        (Some(s), Some(d)) => s > d,
        _ => true,
    }
}

fn stage_filtered_sources(
    sources: &[PathBuf],
    exclude_patterns: &[String],
    ctx: &OperationContext,
) -> Result<tempfile::TempDir, DiriangenError> {
    let staging = tempfile::tempdir().map_err(|source| DiriangenError::Io {
        path: PathBuf::from("<staging>"),
        source,
    })?;
    let items = collect_source_items(sources, &[], ctx)?;
    for item in items {
        ctx.cancel_token.check()?;
        if matches_exclude_patterns(&item.archive_path, exclude_patterns) {
            continue;
        }
        let target = staging.path().join(&item.archive_path);
        if item.is_dir {
            fs::create_dir_all(&target).map_err(|source| DiriangenError::Io {
                path: target,
                source,
            })?;
        } else {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|source| DiriangenError::Io {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
            fs::copy(&item.disk_path, &target).map_err(|source| DiriangenError::Io {
                path: target,
                source,
            })?;
        }
    }
    Ok(staging)
}

fn collect_top_level_children(dir: &Path) -> Result<Vec<PathBuf>, DiriangenError> {
    let mut children = Vec::new();
    let rd = fs::read_dir(dir).map_err(|source| DiriangenError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    for entry in rd {
        let entry = entry.map_err(|source| DiriangenError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        children.push(entry.path());
    }
    Ok(children)
}

fn matches_exclude_patterns(archive_path: &str, patterns: &[String]) -> bool {
    let lower_path = archive_path.to_ascii_lowercase();
    let file_name = archive_path
        .rsplit('/')
        .next()
        .unwrap_or(archive_path)
        .to_ascii_lowercase();
    for raw in patterns {
        let pat = raw.trim().to_ascii_lowercase();
        if pat.is_empty() {
            continue;
        }
        if simple_glob_match(&pat, &file_name) || simple_glob_match(&pat, &lower_path) {
            return true;
        }
    }
    false
}

fn simple_glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx: usize = 0;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi = pi.saturating_add(1);
            ti = ti.saturating_add(1);
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi = pi.saturating_add(1);
        } else if let Some(si) = star_idx {
            pi = si.saturating_add(1);
            match_idx = match_idx.saturating_add(1);
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi = pi.saturating_add(1);
    }
    pi == p.len()
}

fn find_latest_mtime(sources: &[PathBuf]) -> Option<std::time::SystemTime> {
    let mut latest: Option<std::time::SystemTime> = None;
    for src in sources {
        for entry in WalkDir::new(src).into_iter().flatten() {
            if let Ok(meta) = entry.metadata()
                && let Ok(mtime) = meta.modified()
            {
                latest = Some(match latest {
                    Some(prev) if prev >= mtime => prev,
                    _ => mtime,
                });
            }
        }
    }
    latest
}

/// Atomically deletes `targets` (files or folder prefixes) from an editable archive.
/// Returns the number of archive entries removed.
pub fn delete_archive_entries(
    archive_path: &Path,
    targets: &[String],
    ctx: &OperationContext,
) -> Result<usize, DiriangenError> {
    ctx.cancel_token.check()?;
    if targets.is_empty() {
        return Ok(0);
    }
    if is_archive_locked(archive_path) {
        return Err(DiriangenError::LockedArchive(archive_path.to_path_buf()));
    }
    let (format, backend) = detect_backend(archive_path)?;
    if !format.can_edit() {
        return Err(DiriangenError::WriteUnsupportedFormat(
            format.display_name().to_string(),
        ));
    }

    let atomic = AtomicOutputFile::prepare(archive_path)?;
    let deleted = backend.delete_entries(archive_path, atomic.temp_path(), targets, ctx)?;
    atomic.commit()?;
    Ok(deleted)
}

/// Extracts an archive into `dest_dir`, enforcing `path_guard` and `OperationContext`.
pub fn extract_archive(
    archive_path: &Path,
    dest_dir: &Path,
    ctx: &OperationContext,
) -> Result<(), DiriangenError> {
    extract_archive_with_options(archive_path, dest_dir, &ExtractOptions::default(), ctx)?;
    Ok(())
}

/// Extracts an archive into `dest_dir` with full `ExtractOptions` policies.
pub fn extract_archive_with_options(
    archive_path: &Path,
    dest_dir: &Path,
    opts: &ExtractOptions,
    ctx: &OperationContext,
) -> Result<ExtractReport, DiriangenError> {
    let (_, backend) = detect_backend(archive_path)?;
    backend.extract_with_options(archive_path, dest_dir, opts, ctx)
}

/// Verifies archive integrity by streaming decompression in memory without writing to disk.
pub fn test_archive(
    archive_path: &Path,
    ctx: &OperationContext,
) -> Result<TestReport, DiriangenError> {
    let (_, backend) = detect_backend(archive_path)?;
    backend.test(archive_path, ctx)
}

/// Performs a detailed integrity audit on a single archive, optionally continuing past corrupt
/// entries and computing pure-Rust CRC32 / SHA-256 / BLAKE2b digests.
pub fn test_archive_detailed(
    archive_path: &Path,
    opts: &TestOptions,
    ctx: &OperationContext,
) -> Result<ArchiveTestResult, DiriangenError> {
    ctx.cancel_token.check()?;
    let started = Instant::now();

    let detected_format = if archive_path.exists() {
        FormatId::detect(archive_path)
    } else {
        None
    };

    let digests = if opts.compute_digests && archive_path.is_file() {
        Some(compute_file_digests(archive_path, ctx)?)
    } else {
        None
    };

    let (format, backend) = match detect_backend(archive_path) {
        Ok(found) => found,
        Err(DiriangenError::Cancelled) => return Err(DiriangenError::Cancelled),
        Err(err) if opts.continue_on_error => {
            return Ok(ArchiveTestResult {
                archive_path: archive_path.to_path_buf(),
                format: detected_format,
                entries_tested: 0,
                total_bytes_verified: 0,
                duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                issues: vec![TestIssue::from_error(
                    archive_path.display().to_string(),
                    &err,
                )],
                digests,
            });
        }
        Err(err) => return Err(err),
    };

    match backend.test_detailed(archive_path, opts, ctx) {
        Ok(outcome) => Ok(ArchiveTestResult {
            archive_path: archive_path.to_path_buf(),
            format: Some(outcome.report.format),
            entries_tested: outcome.report.entries_tested,
            total_bytes_verified: outcome.report.total_bytes_verified,
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            issues: outcome.issues,
            digests,
        }),
        Err(DiriangenError::Cancelled) => Err(DiriangenError::Cancelled),
        Err(err) if opts.continue_on_error => Ok(ArchiveTestResult {
            archive_path: archive_path.to_path_buf(),
            format: Some(format),
            entries_tested: 0,
            total_bytes_verified: 0,
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            issues: vec![TestIssue::from_error(
                archive_path.display().to_string(),
                &err,
            )],
            digests,
        }),
        Err(err) => Err(err),
    }
}

/// Audits multiple archives sequentially using a single `OperationContext` with cumulative progress.
pub fn test_archives(
    archives: &[PathBuf],
    opts: &TestOptions,
    ctx: &OperationContext,
) -> Result<BatchTestReport, DiriangenError> {
    ctx.cancel_token.check()?;
    let started = Instant::now();

    let total_file_bytes: Option<u64> = archives
        .iter()
        .filter_map(|p| fs::metadata(p).ok().map(|m| m.len()))
        .try_fold(0u64, |acc, len| acc.checked_add(len));

    let mut results = Vec::with_capacity(archives.len());
    let mut completed_archive_bytes: u64 = 0;

    for (idx, path) in archives.iter().enumerate() {
        ctx.cancel_token.check()?;
        let archive_len = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        let sub_ctx = batch_sub_context(
            ctx,
            completed_archive_bytes,
            total_file_bytes,
            idx,
            archives.len(),
        );
        let res = test_archive_detailed(path, opts, &sub_ctx)?;
        completed_archive_bytes = completed_archive_bytes.saturating_add(archive_len);
        results.push(res);
    }

    Ok(BatchTestReport {
        results,
        total_duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
}

fn batch_sub_context(
    parent: &OperationContext,
    base_bytes: u64,
    total_archive_file_bytes: Option<u64>,
    archive_idx: usize,
    total_archives: usize,
) -> OperationContext {
    let mut sub = parent.clone();
    if let Some(parent_cb) = parent.on_progress.clone() {
        sub.on_progress = Some(Arc::new(move |mut update| {
            update.bytes_processed = base_bytes.saturating_add(update.bytes_processed);
            if total_archives > 1 {
                update.total_bytes = total_archive_file_bytes;
                update.entries_processed = archive_idx.saturating_add(1);
                update.total_entries = Some(total_archives);
            }
            parent_cb(update);
        }));
    }
    sub
}
