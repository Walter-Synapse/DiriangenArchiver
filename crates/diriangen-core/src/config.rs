use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::context::SecurityLimits;
use crate::error::DiriangenError;
use crate::format::{FormatId, UpdateMode};

pub const CONFIG_SCHEMA_VERSION: u32 = 1;
const MAX_RECENT_PATHS: usize = 20;

/// A bookmarked directory shown in the `Favorites` menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FavoriteFolder {
    pub name: String,
    pub path: PathBuf,
}

/// Reusable compression preset managed from `Add` -> `Profiles...`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompressionProfile {
    pub name: String,
    pub format: FormatId,
    pub compression_level: u32,
    pub update_mode: UpdateMode,
    pub test_after: bool,
    pub delete_after: bool,
    pub store_full_paths: bool,
    pub exclude_patterns: String,
    pub preserve_mtime: bool,
    pub set_archive_time_to_latest: bool,
    pub generate_backup_name: bool,
}

impl Default for CompressionProfile {
    fn default() -> Self {
        Self {
            name: "Default".to_string(),
            format: FormatId::Zip,
            compression_level: 6,
            update_mode: UpdateMode::AddAndReplace,
            test_after: false,
            delete_after: false,
            store_full_paths: false,
            exclude_patterns: String::new(),
            preserve_mtime: true,
            set_archive_time_to_latest: false,
            generate_backup_name: false,
        }
    }
}

/// Default width of the folder tree side panel.
pub const DEFAULT_FOLDER_TREE_WIDTH: u32 = 240;
/// Allowed range for the folder tree side panel width.
pub const MIN_FOLDER_TREE_WIDTH: u32 = 140;
pub const MAX_FOLDER_TREE_WIDTH: u32 = 640;

/// Clamps a persisted folder tree width into the supported range.
pub fn clamp_folder_tree_width(width: u32) -> u32 {
    width.clamp(MIN_FOLDER_TREE_WIDTH, MAX_FOLDER_TREE_WIDTH)
}

/// Persistent user configuration stored as TOML in the OS config directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppConfig {
    pub version: u32,
    pub language: String,
    pub default_format: FormatId,
    pub default_compression_level: u32,
    pub show_toolbar_labels: bool,
    pub show_folder_tree: bool,
    /// Width in logical pixels of the `FolderTree` side panel (split pane).
    pub folder_tree_width: u32,
    pub security_limits: SecurityLimits,
    pub recent_paths: Vec<PathBuf>,
    pub recent_extract_paths: Vec<PathBuf>,
    pub favorites: Vec<FavoriteFolder>,
    pub profiles: Vec<CompressionProfile>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            version: CONFIG_SCHEMA_VERSION,
            language: "auto".to_string(),
            default_format: FormatId::Zip,
            default_compression_level: 6,
            show_toolbar_labels: true,
            show_folder_tree: false,
            folder_tree_width: DEFAULT_FOLDER_TREE_WIDTH,
            security_limits: SecurityLimits::default(),
            recent_paths: Vec::new(),
            recent_extract_paths: Vec::new(),
            favorites: Vec::new(),
            profiles: vec![CompressionProfile::default()],
        }
    }
}

/// Returns the platform-appropriate configuration directory for Diriangen Archiver.
pub fn config_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Ok(appdata) = env::var("APPDATA")
            && !appdata.trim().is_empty()
        {
            return PathBuf::from(appdata).join("diriangen-archiver");
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = env::var("HOME")
            && !home.trim().is_empty()
        {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("diriangen-archiver");
        }
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        if let Ok(xdg) = env::var("XDG_CONFIG_HOME")
            && !xdg.trim().is_empty()
        {
            return PathBuf::from(xdg).join("diriangen-archiver");
        }
        if let Ok(home) = env::var("HOME")
            && !home.trim().is_empty()
        {
            return PathBuf::from(home)
                .join(".config")
                .join("diriangen-archiver");
        }
    }

    PathBuf::from(".diriangen-archiver")
}

/// Returns the canonical path to `config.toml`.
pub fn config_file_path() -> PathBuf {
    config_dir().join("config.toml")
}

impl AppConfig {
    /// Loads configuration from the default `config.toml` path.
    /// Never fails: returns defaults + an optional recovery warning if the file is corrupt.
    pub fn load() -> (Self, Option<String>) {
        Self::load_from_path(&config_file_path())
    }

    /// Saves configuration atomically to the default `config.toml` path.
    pub fn save(&self) -> Result<(), DiriangenError> {
        self.save_to_path(&config_file_path())
    }

    /// Loads configuration from `path`. Missing file yields defaults without warning.
    /// Corrupt or unparseable files recover cleanly to defaults with a warning string.
    pub fn load_from_path(path: &Path) -> (Self, Option<String>) {
        if !path.exists() {
            return (Self::default(), None);
        }

        let content = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(err) => {
                return (
                    Self::default(),
                    Some(format!(
                        "Could not read config at {}: {err}; using defaults",
                        path.display()
                    )),
                );
            }
        };

        match parse_toml(&content) {
            Ok(mut cfg) => {
                cfg.migrate_if_needed();
                (cfg, None)
            }
            Err(reason) => (
                Self::default(),
                Some(format!(
                    "Config at {} was corrupt ({reason}); recovered with defaults",
                    path.display()
                )),
            ),
        }
    }

    /// Atomically serializes and writes this configuration to `path`.
    pub fn save_to_path(&self, path: &Path) -> Result<(), DiriangenError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|source| DiriangenError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }

        let toml_text = self.to_toml();
        let tmp_path = path.with_extension("toml.part");
        {
            let mut file = fs::File::create(&tmp_path).map_err(|source| DiriangenError::Io {
                path: tmp_path.clone(),
                source,
            })?;
            file.write_all(toml_text.as_bytes())
                .map_err(|source| DiriangenError::Io {
                    path: tmp_path.clone(),
                    source,
                })?;
            file.flush().map_err(|source| DiriangenError::Io {
                path: tmp_path.clone(),
                source,
            })?;
        }

        fs::rename(&tmp_path, path).map_err(|source| {
            let _ = fs::remove_file(&tmp_path);
            DiriangenError::Io {
                path: path.to_path_buf(),
                source,
            }
        })
    }

    /// Serializes configuration to a clean, human-readable TOML document.
    pub fn to_toml(&self) -> String {
        let mut out = String::new();
        out.push_str("# Diriangen Archiver configuration\n");
        out.push_str(&format!("version = {}\n\n", self.version));

        out.push_str("[general]\n");
        out.push_str(&format!("language = {}\n", quote_toml(&self.language)));
        out.push_str(&format!(
            "default_format = {}\n",
            quote_toml(format_to_id(self.default_format))
        ));
        out.push_str(&format!(
            "default_compression_level = {}\n",
            self.default_compression_level.min(9)
        ));
        out.push_str(&format!(
            "show_toolbar_labels = {}\n",
            self.show_toolbar_labels
        ));
        out.push_str(&format!("show_folder_tree = {}\n", self.show_folder_tree));
        out.push_str(&format!(
            "folder_tree_width = {}\n",
            clamp_folder_tree_width(self.folder_tree_width)
        ));
        out.push_str(&format!(
            "recent_paths = {}\n",
            format_path_array(&self.recent_paths)
        ));
        out.push_str(&format!(
            "recent_extract_paths = {}\n\n",
            format_path_array(&self.recent_extract_paths)
        ));

        out.push_str("[security]\n");
        out.push_str(&format!(
            "max_entry_bytes = {}\n",
            self.security_limits.max_entry_bytes
        ));
        out.push_str(&format!(
            "max_total_bytes = {}\n",
            self.security_limits.max_total_bytes
        ));
        if let Some(ratio) = self.security_limits.max_compression_ratio {
            out.push_str(&format!("max_compression_ratio = {ratio}\n"));
        }
        out.push_str(&format!(
            "allow_symlinks = {}\n\n",
            self.security_limits.allow_symlinks
        ));

        for fav in &self.favorites {
            out.push_str("[[favorites]]\n");
            out.push_str(&format!("name = {}\n", quote_toml(&fav.name)));
            out.push_str(&format!(
                "path = {}\n\n",
                quote_toml(&fav.path.to_string_lossy())
            ));
        }

        for prof in &self.profiles {
            out.push_str("[[profiles]]\n");
            out.push_str(&format!("name = {}\n", quote_toml(&prof.name)));
            out.push_str(&format!(
                "format = {}\n",
                quote_toml(format_to_id(prof.format))
            ));
            out.push_str(&format!(
                "compression_level = {}\n",
                prof.compression_level.min(9)
            ));
            out.push_str(&format!(
                "update_mode = {}\n",
                quote_toml(prof.update_mode.as_id())
            ));
            out.push_str(&format!("test_after = {}\n", prof.test_after));
            out.push_str(&format!("delete_after = {}\n", prof.delete_after));
            out.push_str(&format!("store_full_paths = {}\n", prof.store_full_paths));
            out.push_str(&format!(
                "exclude_patterns = {}\n",
                quote_toml(&prof.exclude_patterns)
            ));
            out.push_str(&format!("preserve_mtime = {}\n", prof.preserve_mtime));
            out.push_str(&format!(
                "set_archive_time_to_latest = {}\n",
                prof.set_archive_time_to_latest
            ));
            out.push_str(&format!(
                "generate_backup_name = {}\n\n",
                prof.generate_backup_name
            ));
        }

        out
    }

    /// Migrates older schema versions safely to `CONFIG_SCHEMA_VERSION`.
    pub fn migrate_if_needed(&mut self) {
        if self.version < CONFIG_SCHEMA_VERSION {
            self.version = CONFIG_SCHEMA_VERSION;
        }
        self.default_compression_level = self.default_compression_level.min(9);
        if self.profiles.is_empty() {
            self.profiles.push(CompressionProfile::default());
        }
    }

    pub fn record_recent_path(&mut self, path: PathBuf) {
        push_recent(&mut self.recent_paths, path);
    }

    pub fn record_recent_extract_path(&mut self, path: PathBuf) {
        push_recent(&mut self.recent_extract_paths, path);
    }

    pub fn add_favorite(&mut self, name: String, path: PathBuf) {
        let trimmed = name.trim();
        let label = if trimmed.is_empty() {
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("Folder")
                .to_string()
        } else {
            trimmed.to_string()
        };
        if let Some(existing) = self.favorites.iter_mut().find(|f| f.path == path) {
            existing.name = label;
        } else {
            self.favorites.push(FavoriteFolder { name: label, path });
        }
    }

    pub fn remove_favorite(&mut self, index: usize) {
        if index < self.favorites.len() {
            self.favorites.remove(index);
        }
    }

    pub fn upsert_profile(&mut self, profile: CompressionProfile) {
        if let Some(existing) = self
            .profiles
            .iter_mut()
            .find(|p| p.name.eq_ignore_ascii_case(&profile.name))
        {
            *existing = profile;
        } else {
            self.profiles.push(profile);
        }
    }

    pub fn remove_profile(&mut self, name: &str) {
        self.profiles.retain(|p| !p.name.eq_ignore_ascii_case(name));
        if self.profiles.is_empty() {
            self.profiles.push(CompressionProfile::default());
        }
    }
}

fn push_recent(list: &mut Vec<PathBuf>, path: PathBuf) {
    list.retain(|p| p != &path);
    list.insert(0, path);
    list.truncate(MAX_RECENT_PATHS);
}

fn format_to_id(fmt: FormatId) -> &'static str {
    fmt.extension()
}

fn format_from_id(id: &str) -> Option<FormatId> {
    match id.trim().to_ascii_lowercase().as_str() {
        "zip" => Some(FormatId::Zip),
        "tar" => Some(FormatId::Tar),
        "tar.gz" | "tgz" => Some(FormatId::TarGz),
        "tar.xz" | "txz" => Some(FormatId::TarXz),
        "tar.zst" | "tzst" => Some(FormatId::TarZst),
        "tar.bz2" | "tbz2" => Some(FormatId::TarBz2),
        "gz" => Some(FormatId::Gz),
        "xz" => Some(FormatId::Xz),
        "zst" => Some(FormatId::Zst),
        "bz2" => Some(FormatId::Bz2),
        _ => None,
    }
}

fn quote_toml(s: &str) -> String {
    let mut out = String::with_capacity(s.len().saturating_add(2));
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn format_path_array(paths: &[PathBuf]) -> String {
    let items: Vec<String> = paths
        .iter()
        .map(|p| quote_toml(&p.to_string_lossy()))
        .collect();
    format!("[{}]", items.join(", "))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    Root,
    General,
    Security,
    Favorite,
    Profile,
}

fn parse_toml(input: &str) -> Result<AppConfig, String> {
    let mut cfg = AppConfig {
        profiles: Vec::new(),
        ..AppConfig::default()
    };
    let mut section = Section::Root;
    let mut current_fav: Option<FavoriteFolder> = None;
    let mut current_prof: Option<CompressionProfile> = None;

    for (line_idx, raw_line) in input.lines().enumerate() {
        let line_no = line_idx.saturating_add(1);
        let line = strip_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        if line.starts_with("[[") && line.ends_with("]]") {
            flush_favorite(&mut cfg, &mut current_fav);
            flush_profile(&mut cfg, &mut current_prof);
            let name = line[2..line.len().saturating_sub(2)].trim();
            match name {
                "favorites" => {
                    section = Section::Favorite;
                    current_fav = Some(FavoriteFolder {
                        name: String::new(),
                        path: PathBuf::new(),
                    });
                }
                "profiles" => {
                    section = Section::Profile;
                    current_prof = Some(CompressionProfile::default());
                }
                other => return Err(format!("line {line_no}: unknown array table '{other}'")),
            }
            continue;
        }

        if line.starts_with('[') && line.ends_with(']') {
            flush_favorite(&mut cfg, &mut current_fav);
            flush_profile(&mut cfg, &mut current_prof);
            let name = line[1..line.len().saturating_sub(1)].trim();
            match name {
                "general" => section = Section::General,
                "security" => section = Section::Security,
                other => return Err(format!("line {line_no}: unknown table '{other}'")),
            }
            continue;
        }

        let Some((raw_key, raw_val)) = line.split_once('=') else {
            return Err(format!("line {line_no}: expected key = value"));
        };
        let key = raw_key.trim();
        let val = raw_val.trim();
        if key.is_empty()
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(format!("line {line_no}: invalid key '{key}'"));
        }

        match section {
            Section::Root => {
                if key == "version" {
                    cfg.version = parse_u32(val, line_no)?;
                }
            }
            Section::General => match key {
                "language" => cfg.language = parse_string(val, line_no)?,
                "default_format" => {
                    let s = parse_string(val, line_no)?;
                    cfg.default_format = format_from_id(&s).unwrap_or(FormatId::Zip);
                }
                "default_compression_level" => {
                    cfg.default_compression_level = parse_u32(val, line_no)?.min(9);
                }
                "show_toolbar_labels" => cfg.show_toolbar_labels = parse_bool(val, line_no)?,
                "show_folder_tree" => cfg.show_folder_tree = parse_bool(val, line_no)?,
                "folder_tree_width" => {
                    cfg.folder_tree_width = clamp_folder_tree_width(parse_u32(val, line_no)?);
                }
                "recent_paths" => {
                    cfg.recent_paths = parse_string_array(val, line_no)?
                        .into_iter()
                        .map(PathBuf::from)
                        .take(MAX_RECENT_PATHS)
                        .collect();
                }
                "recent_extract_paths" => {
                    cfg.recent_extract_paths = parse_string_array(val, line_no)?
                        .into_iter()
                        .map(PathBuf::from)
                        .take(MAX_RECENT_PATHS)
                        .collect();
                }
                _ => {}
            },
            Section::Security => match key {
                "max_entry_bytes" => {
                    cfg.security_limits.max_entry_bytes = parse_u64(val, line_no)?;
                }
                "max_total_bytes" => {
                    cfg.security_limits.max_total_bytes = parse_u64(val, line_no)?;
                }
                "max_compression_ratio" => {
                    let r = parse_u64(val, line_no)?;
                    cfg.security_limits.max_compression_ratio = if r == 0 { None } else { Some(r) };
                }
                "allow_symlinks" => {
                    cfg.security_limits.allow_symlinks = parse_bool(val, line_no)?;
                }
                _ => {}
            },
            Section::Favorite => {
                if let Some(fav) = current_fav.as_mut() {
                    match key {
                        "name" => fav.name = parse_string(val, line_no)?,
                        "path" => fav.path = PathBuf::from(parse_string(val, line_no)?),
                        _ => {}
                    }
                }
            }
            Section::Profile => {
                if let Some(prof) = current_prof.as_mut() {
                    match key {
                        "name" => prof.name = parse_string(val, line_no)?,
                        "format" => {
                            let s = parse_string(val, line_no)?;
                            prof.format = format_from_id(&s).unwrap_or(FormatId::Zip);
                        }
                        "compression_level" => {
                            prof.compression_level = parse_u32(val, line_no)?.min(9);
                        }
                        "update_mode" => {
                            let s = parse_string(val, line_no)?;
                            prof.update_mode =
                                UpdateMode::from_id(&s).unwrap_or(UpdateMode::AddAndReplace);
                        }
                        "test_after" => prof.test_after = parse_bool(val, line_no)?,
                        "delete_after" => prof.delete_after = parse_bool(val, line_no)?,
                        "store_full_paths" => prof.store_full_paths = parse_bool(val, line_no)?,
                        "exclude_patterns" => prof.exclude_patterns = parse_string(val, line_no)?,
                        "preserve_mtime" => prof.preserve_mtime = parse_bool(val, line_no)?,
                        "set_archive_time_to_latest" => {
                            prof.set_archive_time_to_latest = parse_bool(val, line_no)?;
                        }
                        "generate_backup_name" => {
                            prof.generate_backup_name = parse_bool(val, line_no)?;
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    flush_favorite(&mut cfg, &mut current_fav);
    flush_profile(&mut cfg, &mut current_prof);

    Ok(cfg)
}

fn flush_favorite(cfg: &mut AppConfig, slot: &mut Option<FavoriteFolder>) {
    if let Some(fav) = slot.take()
        && !fav.path.as_os_str().is_empty()
    {
        cfg.favorites.push(fav);
    }
}

fn flush_profile(cfg: &mut AppConfig, slot: &mut Option<CompressionProfile>) {
    if let Some(prof) = slot.take()
        && !prof.name.trim().is_empty()
    {
        cfg.profiles.push(prof);
    }
}

fn strip_comment(line: &str) -> &str {
    let mut in_string = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_string {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
        } else if ch == '"' {
            in_string = true;
        } else if ch == '#' {
            return &line[..idx];
        }
    }
    line
}

fn parse_bool(val: &str, line_no: usize) -> Result<bool, String> {
    match val {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(format!("line {line_no}: invalid boolean '{val}'")),
    }
}

fn parse_u32(val: &str, line_no: usize) -> Result<u32, String> {
    val.replace('_', "")
        .parse::<u32>()
        .map_err(|_| format!("line {line_no}: invalid u32 '{val}'"))
}

fn parse_u64(val: &str, line_no: usize) -> Result<u64, String> {
    val.replace('_', "")
        .parse::<u64>()
        .map_err(|_| format!("line {line_no}: invalid u64 '{val}'"))
}

fn parse_string(val: &str, line_no: usize) -> Result<String, String> {
    if !(val.starts_with('"') && val.ends_with('"') && val.len() >= 2) {
        return Err(format!("line {line_no}: expected quoted string"));
    }
    let inner = &val[1..val.len().saturating_sub(1)];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    return Err(format!("line {line_no}: unsupported escape '\\{other}'"));
                }
                None => return Err(format!("line {line_no}: trailing backslash")),
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn parse_string_array(val: &str, line_no: usize) -> Result<Vec<String>, String> {
    if !(val.starts_with('[') && val.ends_with(']')) {
        return Err(format!("line {line_no}: expected array [...]"));
    }
    let inner = val[1..val.len().saturating_sub(1)].trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }

    let mut items = Vec::new();
    let mut start = 0;
    let mut in_string = false;
    let mut escaped = false;
    for (idx, ch) in inner.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_string {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
        } else if ch == '"' {
            in_string = true;
        } else if ch == ',' {
            let piece = inner[start..idx].trim();
            if !piece.is_empty() {
                items.push(parse_string(piece, line_no)?);
            }
            start = idx.saturating_add(1);
        }
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        items.push(parse_string(tail, line_no)?);
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_toml_round_trip_preserves_all_fields() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("config.toml");

        let mut cfg = AppConfig {
            language: "es".to_string(),
            default_format: FormatId::TarGz,
            default_compression_level: 9,
            show_toolbar_labels: false,
            show_folder_tree: true,
            folder_tree_width: 333,
            ..AppConfig::default()
        };
        cfg.security_limits.max_total_bytes = 50_000_000;
        cfg.security_limits.max_compression_ratio = Some(250);
        cfg.record_recent_path(PathBuf::from("/tmp/project \"alpha\""));
        cfg.record_recent_extract_path(PathBuf::from("/tmp/out\\dir"));
        cfg.add_favorite("Work".to_string(), PathBuf::from("/home/user/work"));
        cfg.upsert_profile(CompressionProfile {
            name: "Fast Backup".to_string(),
            format: FormatId::TarXz,
            compression_level: 3,
            update_mode: UpdateMode::AddAndUpdate,
            test_after: true,
            delete_after: false,
            store_full_paths: true,
            exclude_patterns: "*.tmp;*.log".to_string(),
            preserve_mtime: true,
            set_archive_time_to_latest: true,
            generate_backup_name: true,
        });

        cfg.save_to_path(&path).expect("save config");
        let (loaded, warning) = AppConfig::load_from_path(&path);
        assert!(warning.is_none());
        assert_eq!(loaded, cfg);
    }

    #[test]
    fn corrupt_config_recovers_cleanly_to_defaults() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("config.toml");
        fs::write(&path, "not valid toml === [[[").expect("write corrupt");

        let (loaded, warning) = AppConfig::load_from_path(&path);
        assert!(warning.is_some());
        assert_eq!(loaded, AppConfig::default());
    }

    #[test]
    fn old_schema_version_migrates_safely() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("config.toml");
        fs::write(
            &path,
            "version = 0\n[general]\nlanguage = \"en\"\ndefault_compression_level = 42\n",
        )
        .expect("write v0");

        let (loaded, warning) = AppConfig::load_from_path(&path);
        assert!(warning.is_none());
        assert_eq!(loaded.version, CONFIG_SCHEMA_VERSION);
        assert_eq!(loaded.default_compression_level, 9);
        assert!(!loaded.profiles.is_empty());
    }
}
