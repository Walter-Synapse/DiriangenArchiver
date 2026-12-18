use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use chrono::{DateTime, Local, NaiveDateTime, TimeZone};
use regex::{Regex, RegexBuilder};
use walkdir::WalkDir;

use crate::context::{OperationContext, ProgressTracker};
use crate::error::DiriangenError;
use crate::format::{FormatId, list_archive_with_password, read_entry_preview, read_file_preview};
use crate::path_guard::sanitize_relative_path;

pub const DEFAULT_CONTENT_MAX_BYTES: usize = 512 * 1024;

/// How `SearchQuery::name_pattern` is matched against entry filenames.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum NameMatchMode {
    #[default]
    Glob,
    Substring,
    Regex,
}

/// Unified criteria for searching files on disk and inside archives.
#[derive(Debug, Clone)]
pub struct SearchQuery {
    pub root: PathBuf,
    pub name_pattern: String,
    pub match_mode: NameMatchMode,
    pub case_sensitive: bool,
    pub min_bytes: Option<u64>,
    pub max_bytes: Option<u64>,
    pub modified_after: Option<SystemTime>,
    pub modified_before: Option<SystemTime>,
    pub search_in_archives: bool,
    pub content_pattern: Option<String>,
    pub content_max_bytes: usize,
}

impl Default for SearchQuery {
    fn default() -> Self {
        Self {
            root: PathBuf::from("."),
            name_pattern: String::new(),
            match_mode: NameMatchMode::Glob,
            case_sensitive: false,
            min_bytes: None,
            max_bytes: None,
            modified_after: None,
            modified_before: None,
            search_in_archives: true,
            content_pattern: None,
            content_max_bytes: DEFAULT_CONTENT_MAX_BYTES,
        }
    }
}

/// Where a search hit resides: directly on disk or inside an archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SearchOrigin {
    Disk(PathBuf),
    Archive {
        archive_path: PathBuf,
        inner_path: String,
    },
}

/// A single item matched by `search_streaming`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchHit {
    pub name: String,
    pub origin: SearchOrigin,
    pub is_dir: bool,
    pub size: u64,
    pub modified: String,
}

impl SearchHit {
    /// Human-readable origin location (`path` on disk or `archive.zip :: inner/path`).
    pub fn display_location(&self) -> String {
        match &self.origin {
            SearchOrigin::Disk(path) => path.display().to_string(),
            SearchOrigin::Archive {
                archive_path,
                inner_path,
            } => format!("{} :: {inner_path}", archive_path.display()),
        }
    }
}

/// Non-fatal warning recorded during recursive scanning (e.g. a corrupt archive).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchWarning {
    pub path: PathBuf,
    pub message: String,
}

/// Summary returned when `search_streaming` completes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SearchReport {
    pub scanned_files: usize,
    pub scanned_archives: usize,
    pub hits_count: usize,
    pub warnings: Vec<SearchWarning>,
}

enum CompiledNameMatcher {
    MatchAll,
    Substring {
        pattern: String,
        case_sensitive: bool,
    },
    Regex(Regex),
}

impl CompiledNameMatcher {
    fn compile(query: &SearchQuery) -> Result<Self, DiriangenError> {
        let trimmed = query.name_pattern.trim();
        if trimmed.is_empty() {
            return Ok(Self::MatchAll);
        }

        match query.match_mode {
            NameMatchMode::Substring => Ok(Self::Substring {
                pattern: if query.case_sensitive {
                    trimmed.to_string()
                } else {
                    trimmed.to_ascii_lowercase()
                },
                case_sensitive: query.case_sensitive,
            }),
            NameMatchMode::Glob => {
                if !trimmed.contains('*') && !trimmed.contains('?') {
                    return Ok(Self::Substring {
                        pattern: if query.case_sensitive {
                            trimmed.to_string()
                        } else {
                            trimmed.to_ascii_lowercase()
                        },
                        case_sensitive: query.case_sensitive,
                    });
                }
                let regex_src = glob_to_regex(trimmed);
                let regex = RegexBuilder::new(&regex_src)
                    .case_insensitive(!query.case_sensitive)
                    .dot_matches_new_line(true)
                    .build()
                    .map_err(|err| DiriangenError::Io {
                        path: query.root.clone(),
                        source: io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("invalid glob pattern '{trimmed}': {err}"),
                        ),
                    })?;
                Ok(Self::Regex(regex))
            }
            NameMatchMode::Regex => {
                let regex = RegexBuilder::new(trimmed)
                    .case_insensitive(!query.case_sensitive)
                    .build()
                    .map_err(|err| DiriangenError::Io {
                        path: query.root.clone(),
                        source: io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("invalid regex '{trimmed}': {err}"),
                        ),
                    })?;
                Ok(Self::Regex(regex))
            }
        }
    }

    fn matches(&self, candidate: &str) -> bool {
        match self {
            Self::MatchAll => true,
            Self::Substring {
                pattern,
                case_sensitive,
            } => {
                if *case_sensitive {
                    candidate.contains(pattern.as_str())
                } else {
                    candidate.to_ascii_lowercase().contains(pattern.as_str())
                }
            }
            Self::Regex(re) => re.is_match(candidate),
        }
    }
}

fn glob_to_regex(glob: &str) -> String {
    let mut out = String::with_capacity(glob.len().saturating_mul(2).saturating_add(2));
    out.push('^');
    for ch in glob.chars() {
        match ch {
            '*' => out.push_str(".*"),
            '?' => out.push('.'),
            other => {
                if matches!(
                    other,
                    '\\' | '.' | '+' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
                ) {
                    out.push('\\');
                }
                out.push(other);
            }
        }
    }
    out.push('$');
    out
}

/// Recursively searches `query.root` (and optionally inside supported archives) in streaming mode,
/// invoking `on_hit` as soon as each match is found and supporting immediate cancellation.
pub fn search_streaming<F>(
    query: &SearchQuery,
    ctx: &OperationContext,
    mut on_hit: F,
) -> Result<SearchReport, DiriangenError>
where
    F: FnMut(SearchHit),
{
    ctx.cancel_token.check()?;
    if !query.root.exists() {
        return Err(DiriangenError::NotFound(query.root.clone()));
    }

    let matcher = CompiledNameMatcher::compile(query)?;
    let content_needle = query
        .content_pattern
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            if query.case_sensitive {
                s.to_string()
            } else {
                s.to_ascii_lowercase()
            }
        });

    let tracker = ProgressTracker::new(None, None);
    let mut report = SearchReport::default();

    for entry_res in WalkDir::new(&query.root).min_depth(1).follow_links(false) {
        ctx.cancel_token.check()?;

        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                let path = err
                    .path()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| query.root.clone());
                report.warnings.push(SearchWarning {
                    path,
                    message: err.to_string(),
                });
                continue;
            }
        };

        let path = entry.path();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }

        let is_dir = meta.is_dir();
        let size = if is_dir { 0 } else { meta.len() };
        let mtime = meta.modified().ok();
        let modified_str = mtime.map(format_system_time).unwrap_or_default();
        let name = entry.file_name().to_string_lossy().into_owned();

        if !is_dir {
            report.scanned_files = report.scanned_files.saturating_add(1);
        }

        tracker.emit(ctx, &name, 0, report.scanned_files);

        let is_archive = !is_dir && query.search_in_archives && FormatId::detect(path).is_some();

        let disk_matches = matcher.matches(&name)
            && matches_size(is_dir, size, query)
            && matches_date(mtime, query)
            && (!is_archive || content_needle.is_none())
            && matches_disk_content(
                path,
                is_dir || is_archive,
                content_needle.as_deref(),
                query,
                ctx,
            )?;

        if disk_matches {
            report.hits_count = report.hits_count.saturating_add(1);
            on_hit(SearchHit {
                name: name.clone(),
                origin: SearchOrigin::Disk(path.to_path_buf()),
                is_dir,
                size,
                modified: modified_str,
            });
        }

        if is_archive {
            scan_archive_entries(
                path,
                query,
                &matcher,
                content_needle.as_deref(),
                ctx,
                &mut report,
                &mut on_hit,
            )?;
        }
    }

    Ok(report)
}

fn scan_archive_entries<F>(
    archive_path: &Path,
    query: &SearchQuery,
    matcher: &CompiledNameMatcher,
    content_needle: Option<&str>,
    ctx: &OperationContext,
    report: &mut SearchReport,
    on_hit: &mut F,
) -> Result<(), DiriangenError>
where
    F: FnMut(SearchHit),
{
    ctx.cancel_token.check()?;
    report.scanned_archives = report.scanned_archives.saturating_add(1);

    let entries = match list_archive_with_password(archive_path, ctx.password.as_ref()) {
        Ok(items) => items,
        Err(DiriangenError::Cancelled) => return Err(DiriangenError::Cancelled),
        Err(err) => {
            report.warnings.push(SearchWarning {
                path: archive_path.to_path_buf(),
                message: err.to_string(),
            });
            return Ok(());
        }
    };

    for entry in entries {
        ctx.cancel_token.check()?;
        let Ok(clean_rel) = sanitize_relative_path(&entry.path) else {
            continue;
        };
        let inner_path = clean_rel
            .components()
            .filter_map(|c| match c {
                std::path::Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("/");
        if inner_path.is_empty() {
            continue;
        }

        let name = inner_path
            .rsplit('/')
            .next()
            .unwrap_or(&inner_path)
            .to_string();

        if !matcher.matches(&name) && !matcher.matches(&inner_path) {
            continue;
        }
        if !matches_size(entry.is_dir, entry.uncompressed_size, query) {
            continue;
        }

        let entry_mtime = entry.modified.as_deref().and_then(parse_zip_modified_time);
        if !matches_date(entry_mtime, query) {
            continue;
        }

        if let Some(needle) = content_needle {
            if entry.is_dir {
                continue;
            }
            if entry.uncompressed_size > ctx.limits.max_entry_bytes {
                continue;
            }
            match read_entry_preview(archive_path, &inner_path, query.content_max_bytes, ctx) {
                Ok(preview) => {
                    if !bytes_contain(&preview.bytes, needle, query.case_sensitive) {
                        continue;
                    }
                }
                Err(DiriangenError::Cancelled) => return Err(DiriangenError::Cancelled),
                Err(err) => {
                    report.warnings.push(SearchWarning {
                        path: archive_path.to_path_buf(),
                        message: format!("{inner_path}: {err}"),
                    });
                    continue;
                }
            }
        }

        report.hits_count = report.hits_count.saturating_add(1);
        on_hit(SearchHit {
            name,
            origin: SearchOrigin::Archive {
                archive_path: archive_path.to_path_buf(),
                inner_path,
            },
            is_dir: entry.is_dir,
            size: entry.uncompressed_size,
            modified: entry.modified.unwrap_or_default(),
        });
    }

    Ok(())
}

fn matches_size(is_dir: bool, size: u64, query: &SearchQuery) -> bool {
    if query.min_bytes.is_none() && query.max_bytes.is_none() {
        return true;
    }
    if is_dir {
        return false;
    }
    if let Some(min) = query.min_bytes
        && size < min
    {
        return false;
    }
    if let Some(max) = query.max_bytes
        && size > max
    {
        return false;
    }
    true
}

fn matches_date(mtime: Option<SystemTime>, query: &SearchQuery) -> bool {
    if query.modified_after.is_none() && query.modified_before.is_none() {
        return true;
    }
    let Some(ts) = mtime else {
        return false;
    };
    if let Some(after) = query.modified_after
        && ts < after
    {
        return false;
    }
    if let Some(before) = query.modified_before
        && ts > before
    {
        return false;
    }
    true
}

fn matches_disk_content(
    path: &Path,
    is_dir: bool,
    needle: Option<&str>,
    query: &SearchQuery,
    ctx: &OperationContext,
) -> Result<bool, DiriangenError> {
    let Some(needle) = needle else {
        return Ok(true);
    };
    if is_dir {
        return Ok(false);
    }
    match read_file_preview(path, query.content_max_bytes, ctx) {
        Ok(preview) => Ok(bytes_contain(&preview.bytes, needle, query.case_sensitive)),
        Err(DiriangenError::Cancelled) => Err(DiriangenError::Cancelled),
        Err(_) => Ok(false),
    }
}

fn bytes_contain(bytes: &[u8], needle: &str, case_sensitive: bool) -> bool {
    let text = String::from_utf8_lossy(bytes);
    if case_sensitive {
        text.contains(needle)
    } else {
        text.to_ascii_lowercase().contains(needle)
    }
}

fn format_system_time(time: SystemTime) -> String {
    let dt: DateTime<Local> = time.into();
    dt.format("%-m/%-d/%Y %-I:%M %p").to_string()
}

fn parse_zip_modified_time(raw: &str) -> Option<SystemTime> {
    let naive = NaiveDateTime::parse_from_str(raw.trim(), "%m/%d/%Y %H:%M").ok()?;
    let local = Local.from_local_datetime(&naive).earliest()?;
    Some(SystemTime::from(local))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use crate::{ArchiveOptions, CancellationToken, create_archive};

    use super::*;

    #[test]
    fn glob_size_and_regex_match_disk_and_archive_entries() {
        let tmp = TempDir::new().expect("tempdir");
        let src_dir = tmp.path().join("src");
        fs::create_dir_all(src_dir.join("nested")).expect("mkdir");

        let small_txt = src_dir.join("small.txt");
        let big_log = src_dir.join("nested/app_01.log");
        fs::write(&small_txt, b"tiny").expect("write small");
        fs::write(&big_log, b"0123456789_NEEDLE_content_payload").expect("write big");

        let ctx = OperationContext::new();
        let zip_path = tmp.path().join("bundle.zip");
        create_archive(
            std::slice::from_ref(&src_dir),
            &zip_path,
            FormatId::Zip,
            &ArchiveOptions::default(),
            &ctx,
        )
        .expect("create zip");

        let tgz_path = tmp.path().join("bundle.tar.gz");
        create_archive(
            std::slice::from_ref(&src_dir),
            &tgz_path,
            FormatId::TarGz,
            &ArchiveOptions::default(),
            &ctx,
        )
        .expect("create tar.gz");

        // Glob + size filter matching disk + zip + tar.gz
        let mut hits = Vec::new();
        let query = SearchQuery {
            root: tmp.path().to_path_buf(),
            name_pattern: "*.log".to_string(),
            match_mode: NameMatchMode::Glob,
            min_bytes: Some(10),
            search_in_archives: true,
            ..Default::default()
        };
        let report = search_streaming(&query, &ctx, |h| hits.push(h)).expect("search glob");
        assert!(report.scanned_archives >= 2);
        assert!(
            hits.iter()
                .any(|h| matches!(&h.origin, SearchOrigin::Disk(_)))
        );
        assert!(hits.iter().any(|h| matches!(
            &h.origin,
            SearchOrigin::Archive { archive_path, .. } if archive_path == &zip_path
        )));
        assert!(hits.iter().any(|h| matches!(
            &h.origin,
            SearchOrigin::Archive { archive_path, .. } if archive_path == &tgz_path
        )));

        // Content search inside archives (case-insensitive)
        let mut content_hits = Vec::new();
        let content_query = SearchQuery {
            root: tmp.path().to_path_buf(),
            name_pattern: String::new(),
            content_pattern: Some("needle".to_string()),
            search_in_archives: true,
            ..Default::default()
        };
        search_streaming(&content_query, &ctx, |h| content_hits.push(h)).expect("content search");
        assert_eq!(content_hits.len(), 3); // disk + zip + tar.gz

        // Regex match mode
        let mut regex_hits = Vec::new();
        let regex_query = SearchQuery {
            root: src_dir,
            name_pattern: r"^app_\d{2}\.log$".to_string(),
            match_mode: NameMatchMode::Regex,
            search_in_archives: false,
            ..Default::default()
        };
        search_streaming(&regex_query, &ctx, |h| regex_hits.push(h)).expect("regex search");
        assert_eq!(regex_hits.len(), 1);
        assert_eq!(regex_hits[0].name, "app_01.log");
    }

    #[test]
    fn corrupt_archive_records_warning_without_aborting_scan() {
        let tmp = TempDir::new().expect("tempdir");
        fs::write(tmp.path().join("good.txt"), b"valid file").expect("write good");
        fs::write(tmp.path().join("broken.zip"), b"PK\x03\x04corrupt_payload")
            .expect("write corrupt");

        let ctx = OperationContext::new();
        let mut hits = Vec::new();
        let query = SearchQuery {
            root: tmp.path().to_path_buf(),
            name_pattern: "good*".to_string(),
            search_in_archives: true,
            ..Default::default()
        };

        let report = search_streaming(&query, &ctx, |h| hits.push(h)).expect("search survives");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].name, "good.txt");
        assert_eq!(report.warnings.len(), 1);
        assert!(report.warnings[0].path.ends_with("broken.zip"));
    }

    #[test]
    fn search_cancels_mid_scan() {
        let tmp = TempDir::new().expect("tempdir");
        for i in 0..10 {
            fs::write(tmp.path().join(format!("item_{i}.txt")), b"hello").expect("write");
        }

        let token = CancellationToken::new();
        let token_cb = token.clone();
        let ctx = OperationContext::new().with_cancel_token(token);

        let query = SearchQuery {
            root: tmp.path().to_path_buf(),
            name_pattern: "*.txt".to_string(),
            search_in_archives: false,
            ..Default::default()
        };

        let mut count = 0usize;
        let res = search_streaming(&query, &ctx, |_| {
            count += 1;
            if count == 2 {
                token_cb.cancel();
            }
        });
        assert!(matches!(res, Err(DiriangenError::Cancelled)));
        assert_eq!(count, 2);
    }
}
