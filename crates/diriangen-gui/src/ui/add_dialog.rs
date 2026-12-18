use std::fmt;
use std::path::{Path, PathBuf};

use diriangen_core::{
    ArchiveOptions, CompressionProfile, FormatId, SecretString, SevenZCodec,
    UpdateMode as CoreUpdateMode,
};
use iced::widget::{
    Space, button, checkbox, column, container, pick_list, radio, row, text, text_input,
};
use iced::{Alignment, Element, Length};

use crate::i18n::{self, Locale, TextKey};
use crate::theme;
use crate::ui::modal::modal_overlay;
use crate::worker::AddJobSpec;

/// Tabs matching the classic *Archive name and parameters* dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddDialogTab {
    General,
    Advanced,
    Options,
    Files,
    Backup,
    Time,
    Comment,
}

impl AddDialogTab {
    pub const ALL: &'static [Self] = &[
        Self::General,
        Self::Advanced,
        Self::Options,
        Self::Files,
        Self::Backup,
        Self::Time,
        Self::Comment,
    ];

    pub fn label_key(self) -> TextKey {
        match self {
            Self::General => TextKey::TabGeneral,
            Self::Advanced => TextKey::TabAdvanced,
            Self::Options => TextKey::TabOptions,
            Self::Files => TextKey::TabFiles,
            Self::Backup => TextKey::TabBackup,
            Self::Time => TextKey::TabTime,
            Self::Comment => TextKey::TabComment,
        }
    }
}

/// Update mode options matching 7-Zip's *Update mode* selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateMode {
    AddAndReplace,
    AddAndUpdate,
    FreshenExisting,
    UpdateExisting,
}

impl UpdateMode {
    pub const ALL: &'static [Self] = &[
        Self::AddAndReplace,
        Self::AddAndUpdate,
        Self::FreshenExisting,
        Self::UpdateExisting,
    ];

    pub fn label_key(self) -> TextKey {
        match self {
            Self::AddAndReplace => TextKey::UpdateAddAndReplace,
            Self::AddAndUpdate => TextKey::UpdateAddAndUpdate,
            Self::FreshenExisting => TextKey::UpdateFreshenExisting,
            Self::UpdateExisting => TextKey::UpdateUpdateExisting,
        }
    }

    pub fn into_core(self) -> CoreUpdateMode {
        match self {
            Self::AddAndReplace => CoreUpdateMode::AddAndReplace,
            Self::AddAndUpdate => CoreUpdateMode::AddAndUpdate,
            Self::FreshenExisting => CoreUpdateMode::FreshenExisting,
            Self::UpdateExisting => CoreUpdateMode::UpdateExisting,
        }
    }

    pub fn from_core(mode: CoreUpdateMode) -> Self {
        match mode {
            CoreUpdateMode::AddAndReplace => Self::AddAndReplace,
            CoreUpdateMode::AddAndUpdate => Self::AddAndUpdate,
            CoreUpdateMode::FreshenExisting => Self::FreshenExisting,
            CoreUpdateMode::UpdateExisting => Self::UpdateExisting,
        }
    }
}

/// Compression method presets matching 7-Zip's compression levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionLevel {
    Store,
    Fastest,
    Fast,
    Normal,
    Good,
    Best,
}

impl CompressionLevel {
    pub const ALL: &'static [Self] = &[
        Self::Store,
        Self::Fastest,
        Self::Fast,
        Self::Normal,
        Self::Good,
        Self::Best,
    ];

    pub fn level(self) -> u32 {
        match self {
            Self::Store => 0,
            Self::Fastest => 1,
            Self::Fast => 3,
            Self::Normal => 6,
            Self::Good => 7,
            Self::Best => 9,
        }
    }

    pub fn from_level(level: u32) -> Self {
        match level {
            0 => Self::Store,
            1..=2 => Self::Fastest,
            3..=4 => Self::Fast,
            5..=6 => Self::Normal,
            7..=8 => Self::Good,
            _ => Self::Best,
        }
    }

    pub fn label_key(self) -> TextKey {
        match self {
            Self::Store => TextKey::LevelStore,
            Self::Fastest => TextKey::LevelFastest,
            Self::Fast => TextKey::LevelFast,
            Self::Normal => TextKey::LevelNormal,
            Self::Good => TextKey::LevelGood,
            Self::Best => TextKey::LevelBest,
        }
    }
}

/// Dictionary size options matching 7-Zip's *Dictionary size* combo box.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DictionarySize {
    Kb64,
    Mb1,
    Mb4,
    Mb16,
    Mb32,
    Mb64,
}

impl DictionarySize {
    pub const ALL: &'static [Self] = &[
        Self::Kb64,
        Self::Mb1,
        Self::Mb4,
        Self::Mb16,
        Self::Mb32,
        Self::Mb64,
    ];
}

impl DictionarySize {
    /// Dictionary size in KiB for core `ArchiveOptions::dictionary_size_kb`.
    pub fn kb(self) -> u32 {
        match self {
            Self::Kb64 => 64,
            Self::Mb1 => 1024,
            Self::Mb4 => 4096,
            Self::Mb16 => 16 * 1024,
            Self::Mb32 => 32 * 1024,
            Self::Mb64 => 64 * 1024,
        }
    }
}

impl fmt::Display for DictionarySize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Kb64 => "64 KB",
            Self::Mb1 => "1 MB",
            Self::Mb4 => "4 MB",
            Self::Mb16 => "16 MB",
            Self::Mb32 => "32 MB",
            Self::Mb64 => "64 MB",
        };
        f.write_str(label)
    }
}

/// Presets for *Split to volumes, size*.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitVolumePreset {
    None,
    Cd700,
    Dvd4480,
    Mb100,
    Gb1,
}

impl SplitVolumePreset {
    pub const ALL: &'static [Self] = &[
        Self::None,
        Self::Cd700,
        Self::Dvd4480,
        Self::Mb100,
        Self::Gb1,
    ];

    /// Computes the split volume size in bytes using the selected unit.
    pub fn bytes(self, unit: VolumeUnit) -> Option<u64> {
        let raw: u64 = match self {
            Self::None => return None,
            Self::Cd700 => 700,
            Self::Dvd4480 => 4480,
            Self::Mb100 => 100,
            Self::Gb1 => 1024,
        };
        if matches!(self, Self::Cd700 | Self::Dvd4480) {
            // CD/DVD presets are always expressed in MiB.
            return Some(raw.saturating_mul(1024 * 1024));
        }
        let multiplier: u64 = match unit {
            VolumeUnit::Bytes => 1,
            VolumeUnit::Kb => 1024,
            VolumeUnit::Mb => 1024 * 1024,
            VolumeUnit::Gb => 1024 * 1024 * 1024,
        };
        Some(raw.saturating_mul(multiplier))
    }

    pub fn label(self, locale: Locale) -> &'static str {
        match self {
            Self::None => i18n::t(locale, TextKey::SplitNone),
            Self::Cd700 => "700 MB (CD700)",
            Self::Dvd4480 => "4480 MB (DVD)",
            Self::Mb100 => "100",
            Self::Gb1 => "1024",
        }
    }
}

/// Unit selector alongside *Split to volumes, size*.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VolumeUnit {
    Bytes,
    Kb,
    Mb,
    Gb,
}

impl VolumeUnit {
    pub const ALL: &'static [Self] = &[Self::Bytes, Self::Kb, Self::Mb, Self::Gb];
}

impl fmt::Display for VolumeUnit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Bytes => "B",
            Self::Kb => "KB",
            Self::Mb => "MB",
            Self::Gb => "GB",
        };
        f.write_str(label)
    }
}

/// Recovery record parity percentage choices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryPercent {
    Off,
    Pct3,
    Pct5,
    Pct10,
}

impl RecoveryPercent {
    pub const ALL: &'static [Self] = &[Self::Off, Self::Pct3, Self::Pct5, Self::Pct10];

    pub fn value(self) -> Option<u8> {
        match self {
            Self::Off => None,
            Self::Pct3 => Some(3),
            Self::Pct5 => Some(5),
            Self::Pct10 => Some(10),
        }
    }
}

impl fmt::Display for RecoveryPercent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Off => "0%",
            Self::Pct3 => "3%",
            Self::Pct5 => "5%",
            Self::Pct10 => "10%",
        })
    }
}

/// Localized codec choices for 7z creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodecChoice {
    pub value: SevenZCodec,
    pub key: TextKey,
}

impl CodecChoice {
    pub const ALL: &'static [Self] = &[
        Self {
            value: SevenZCodec::Lzma2,
            key: TextKey::CodecLzma2,
        },
        Self {
            value: SevenZCodec::Lzma,
            key: TextKey::CodecLzma,
        },
        Self {
            value: SevenZCodec::DeltaLzma2,
            key: TextKey::CodecDeltaLzma2,
        },
        Self {
            value: SevenZCodec::BcjX86Lzma2,
            key: TextKey::CodecBcjX86Lzma2,
        },
        Self {
            value: SevenZCodec::Deflate,
            key: TextKey::CodecDeflate,
        },
        Self {
            value: SevenZCodec::Store,
            key: TextKey::CodecStore,
        },
    ];
}

#[derive(Debug, Clone, Copy)]
pub struct LocalizedCodec {
    pub value: SevenZCodec,
    pub label: &'static str,
}

impl PartialEq for LocalizedCodec {
    fn eq(&self, other: &Self) -> bool {
        self.value == other.value
    }
}
impl Eq for LocalizedCodec {}
impl fmt::Display for LocalizedCodec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label)
    }
}

/// Wrapper implementing `Display` for localized options inside `iced::widget::pick_list`.
#[derive(Debug, Clone, Copy)]
pub struct LocalizedChoice<T: Copy + Eq> {
    pub value: T,
    pub label: &'static str,
}

impl<T: Copy + Eq> PartialEq for LocalizedChoice<T> {
    fn eq(&self, other: &Self) -> bool {
        self.value == other.value
    }
}

impl<T: Copy + Eq> Eq for LocalizedChoice<T> {}

impl<T: Copy + Eq> fmt::Display for LocalizedChoice<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label)
    }
}

/// Label for a quick-folder shortcut button in the `Add` dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuickFolderLabel {
    Localized(TextKey),
    Custom(String),
}

impl QuickFolderLabel {
    pub fn resolve(&self, locale: Locale) -> &str {
        match self {
            Self::Localized(key) => i18n::t(locale, *key),
            Self::Custom(name) => name.as_str(),
        }
    }
}

/// State machine for the 1:1 *Archive name and parameters* (`Add`) modal dialog.
#[derive(Debug, Clone)]
pub struct AddDialogState {
    pub active_tab: AddDialogTab,
    pub base_dir: PathBuf,
    pub sources: Vec<PathBuf>,
    pub archive_path: String,
    pub available_formats: Vec<FormatId>,
    pub selected_format: FormatId,
    pub update_mode: UpdateMode,
    pub compression_level: CompressionLevel,
    pub dictionary_size: DictionarySize,
    pub split_volume_preset: SplitVolumePreset,
    pub split_volume_unit: VolumeUnit,
    pub delete_after_archive: bool,
    pub create_solid: bool,
    pub sevenz_codec: SevenZCodec,
    pub recovery_percent: RecoveryPercent,
    pub password: String,
    pub password_confirm: String,
    pub show_password_panel: bool,
    pub encrypt_filenames: bool,
    pub add_recovery_record: bool,
    pub test_after_archive: bool,
    pub lock_archive: bool,
    pub comment: String,
    pub exclude_patterns: String,
    pub store_full_paths: bool,
    pub generate_backup_name: bool,
    pub preserve_mtime: bool,
    pub set_archive_time_to_latest: bool,
    pub show_browse_panel: bool,
    pub show_profiles_panel: bool,
    pub profile_name_input: String,
    pub profiles: Vec<CompressionProfile>,
    pub quick_folders: Vec<(QuickFolderLabel, PathBuf)>,
    pub overwrite_warning: Option<String>,
    pub info_notice: Option<TextKey>,
    pub validation_error: Option<TextKey>,
}

impl AddDialogState {
    /// Initializes an `Add` dialog pre-filled for the given directory and selected sources.
    pub fn new(base_dir: PathBuf, sources: Vec<PathBuf>, locale: Locale) -> Self {
        let mut formats: Vec<FormatId> = FormatId::writable().to_vec();

        if sources.len() == 1 && sources[0].is_file() {
            formats.extend(FormatId::writable_single().iter().copied());
        }

        let selected_format = FormatId::Zip;
        let suggested = suggest_archive_path(&base_dir, &sources, selected_format);
        let quick_folders = default_quick_folders(&base_dir);

        let mut state = Self {
            active_tab: AddDialogTab::General,
            base_dir,
            sources,
            archive_path: suggested.display().to_string(),
            available_formats: formats,
            selected_format,
            update_mode: UpdateMode::AddAndReplace,
            compression_level: CompressionLevel::Normal,
            dictionary_size: DictionarySize::Mb32,
            split_volume_preset: SplitVolumePreset::None,
            split_volume_unit: VolumeUnit::Mb,
            delete_after_archive: false,
            create_solid: false,
            sevenz_codec: SevenZCodec::Lzma2,
            recovery_percent: RecoveryPercent::Off,
            password: String::new(),
            password_confirm: String::new(),
            show_password_panel: false,
            encrypt_filenames: true,
            add_recovery_record: false,
            test_after_archive: false,
            lock_archive: false,
            comment: String::new(),
            exclude_patterns: String::new(),
            store_full_paths: false,
            generate_backup_name: false,
            preserve_mtime: true,
            set_archive_time_to_latest: false,
            show_browse_panel: false,
            show_profiles_panel: false,
            profile_name_input: String::new(),
            profiles: vec![CompressionProfile::default()],
            quick_folders,
            overwrite_warning: None,
            info_notice: None,
            validation_error: None,
        };
        state.refresh_overwrite_warning(locale);
        state
    }

    pub fn set_tab(&mut self, tab: AddDialogTab) {
        self.active_tab = tab;
        self.info_notice = None;
    }

    pub fn set_archive_path(&mut self, path: String, locale: Locale) {
        self.archive_path = path;
        self.validation_error = None;
        self.refresh_overwrite_warning(locale);
    }

    pub fn set_format(&mut self, format: FormatId, locale: Locale) {
        if !self.available_formats.contains(&format) {
            return;
        }
        self.selected_format = format;
        self.archive_path = replace_archive_extension(&self.archive_path, format);
        self.validation_error = None;
        self.refresh_overwrite_warning(locale);
    }

    pub fn set_update_mode(&mut self, mode: UpdateMode) {
        self.update_mode = mode;
        self.info_notice = None;
    }

    pub fn set_exclude_patterns(&mut self, patterns: String) {
        self.exclude_patterns = patterns;
    }

    pub fn set_store_full_paths(&mut self, enabled: bool) {
        self.store_full_paths = enabled;
    }

    pub fn set_generate_backup_name(&mut self, enabled: bool) {
        self.generate_backup_name = enabled;
    }

    pub fn set_preserve_mtime(&mut self, enabled: bool) {
        self.preserve_mtime = enabled;
    }

    pub fn set_set_archive_time_to_latest(&mut self, enabled: bool) {
        self.set_archive_time_to_latest = enabled;
    }

    pub fn toggle_browse_panel(&mut self) {
        self.show_browse_panel = !self.show_browse_panel;
        if self.show_browse_panel {
            self.show_profiles_panel = false;
        }
        self.info_notice = None;
    }

    pub fn toggle_profiles_panel(&mut self) {
        self.show_profiles_panel = !self.show_profiles_panel;
        if self.show_profiles_panel {
            self.show_browse_panel = false;
        }
        self.info_notice = None;
    }

    pub fn apply_quick_folder(&mut self, folder: &Path, locale: Locale) {
        let file_name = Path::new(&self.archive_path)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| format!("archive.{}", self.selected_format.extension()));
        self.archive_path = folder.join(file_name).display().to_string();
        self.show_browse_panel = false;
        self.refresh_overwrite_warning(locale);
    }

    pub fn apply_profile(&mut self, profile: &CompressionProfile, locale: Locale) {
        if self.available_formats.contains(&profile.format) {
            self.set_format(profile.format, locale);
        }
        self.compression_level = CompressionLevel::from_level(profile.compression_level);
        self.update_mode = UpdateMode::from_core(profile.update_mode);
        self.test_after_archive = profile.test_after;
        self.delete_after_archive = profile.delete_after;
        self.store_full_paths = profile.store_full_paths;
        self.exclude_patterns = profile.exclude_patterns.clone();
        self.preserve_mtime = profile.preserve_mtime;
        self.set_archive_time_to_latest = profile.set_archive_time_to_latest;
        self.generate_backup_name = profile.generate_backup_name;
        self.show_profiles_panel = false;
    }

    pub fn to_profile(&self, name: String) -> CompressionProfile {
        CompressionProfile {
            name,
            format: self.selected_format,
            compression_level: self.compression_level.level(),
            update_mode: self.update_mode.into_core(),
            test_after: self.test_after_archive,
            delete_after: self.delete_after_archive,
            store_full_paths: self.store_full_paths,
            exclude_patterns: self.exclude_patterns.clone(),
            preserve_mtime: self.preserve_mtime,
            set_archive_time_to_latest: self.set_archive_time_to_latest,
            generate_backup_name: self.generate_backup_name,
        }
    }

    pub fn set_compression_level(&mut self, level: CompressionLevel) {
        self.compression_level = level;
    }

    pub fn set_dictionary_size(&mut self, size: DictionarySize) {
        self.dictionary_size = size;
    }

    pub fn set_split_preset(&mut self, preset: SplitVolumePreset) {
        self.split_volume_preset = preset;
        self.info_notice = if preset == SplitVolumePreset::None {
            None
        } else {
            Some(TextKey::NoticeSplitEnabled)
        };
    }

    pub fn set_sevenz_codec(&mut self, codec: SevenZCodec) {
        self.sevenz_codec = codec;
        self.info_notice = None;
    }

    pub fn set_recovery_percent(&mut self, percent: RecoveryPercent) {
        self.recovery_percent = percent;
        self.add_recovery_record = percent != RecoveryPercent::Off;
        self.info_notice = if percent == RecoveryPercent::Off {
            None
        } else {
            Some(TextKey::NoticeRecoveryEnabled)
        };
    }

    pub fn toggle_password_panel(&mut self) {
        self.show_password_panel = !self.show_password_panel;
        self.info_notice = None;
    }

    pub fn set_password(&mut self, password: String) {
        self.password = password;
        self.validation_error = None;
    }

    pub fn set_password_confirm(&mut self, password: String) {
        self.password_confirm = password;
        self.validation_error = None;
    }

    pub fn clear_password(&mut self) {
        self.password.clear();
        self.password_confirm.clear();
        self.info_notice = None;
    }

    pub fn set_encrypt_filenames(&mut self, enabled: bool) {
        self.encrypt_filenames = enabled;
    }

    pub fn set_split_unit(&mut self, unit: VolumeUnit) {
        self.split_volume_unit = unit;
    }

    pub fn set_test_after_archive(&mut self, enabled: bool) {
        self.test_after_archive = enabled;
    }

    pub fn set_delete_after_archive(&mut self, enabled: bool) {
        self.delete_after_archive = enabled;
    }

    pub fn set_create_solid(&mut self, enabled: bool) {
        self.create_solid = enabled;
        self.info_notice = enabled.then_some(TextKey::NoticeSolidEnabled);
    }

    pub fn set_add_recovery_record(&mut self, enabled: bool) {
        self.add_recovery_record = enabled;
        if !enabled {
            self.recovery_percent = RecoveryPercent::Off;
        } else if self.recovery_percent == RecoveryPercent::Off {
            self.recovery_percent = RecoveryPercent::Pct5;
        }
        self.info_notice = enabled.then_some(TextKey::NoticeRecoveryEnabled);
    }

    pub fn set_lock_archive(&mut self, enabled: bool) {
        self.lock_archive = enabled;
        self.info_notice = enabled.then_some(TextKey::NoticeLockEnabled);
    }

    pub fn set_comment(&mut self, comment: String) {
        self.comment = comment;
    }

    pub fn show_notice(&mut self, key: TextKey) {
        self.info_notice = Some(key);
    }

    pub fn refresh_overwrite_warning(&mut self, locale: Locale) {
        let trimmed = self.archive_path.trim();
        if trimmed.is_empty() {
            self.overwrite_warning = None;
            return;
        }
        let resolved = self.resolve_output_path(trimmed);
        if resolved.is_file() {
            let file_name = resolved
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| resolved.display().to_string());
            self.overwrite_warning = Some(i18n::overwrite_warning(locale, &file_name));
        } else {
            self.overwrite_warning = None;
        }
    }

    /// Validates user inputs and produces an `AddJobSpec` or inline localized error key.
    pub fn validate(&mut self, locale: Locale) -> Result<AddJobSpec, TextKey> {
        self.validation_error = None;

        if self.sources.is_empty() {
            self.validation_error = Some(TextKey::ErrNoSelection);
            return Err(TextKey::ErrNoSelection);
        }

        let trimmed = self.archive_path.trim();
        if trimmed.is_empty() {
            self.validation_error = Some(TextKey::ErrEmptyArchivePath);
            return Err(TextKey::ErrEmptyArchivePath);
        }

        let resolved = self.resolve_output_path(trimmed);
        if resolved.is_dir() {
            self.validation_error = Some(TextKey::ErrTargetIsDir);
            return Err(TextKey::ErrTargetIsDir);
        }

        let parent = resolved
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(&self.base_dir);
        if parent.exists()
            && let Ok(meta) = std::fs::metadata(parent)
            && meta.permissions().readonly()
        {
            self.validation_error = Some(TextKey::ErrParentReadOnly);
            return Err(TextKey::ErrParentReadOnly);
        }

        if self.sources.iter().any(|p| !p.exists()) {
            self.validation_error = Some(TextKey::ErrMissingSource);
            return Err(TextKey::ErrMissingSource);
        }

        if !self.password.is_empty() {
            if self.password != self.password_confirm {
                self.validation_error = Some(TextKey::ErrPasswordMismatch);
                return Err(TextKey::ErrPasswordMismatch);
            }
            if !matches!(self.selected_format, FormatId::SevenZ | FormatId::Zip) {
                self.validation_error = Some(TextKey::ErrPasswordUnsupportedFormat);
                return Err(TextKey::ErrPasswordUnsupportedFormat);
            }
        }

        self.refresh_overwrite_warning(locale);

        let comment = (!self.comment.trim().is_empty()).then(|| self.comment.clone());
        let exclude_patterns: Vec<String> = self
            .exclude_patterns
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();

        let output_path = if self.generate_backup_name {
            apply_backup_timestamp(&resolved, self.selected_format)
        } else {
            resolved
        };

        Ok(AddJobSpec {
            sources: self.sources.clone(),
            output_path,
            format: self.selected_format,
            options: ArchiveOptions {
                compression_level: self.compression_level.level(),
                comment,
                update_mode: self.update_mode.into_core(),
                exclude_patterns,
                store_full_paths: self.store_full_paths,
                preserve_mtime: self.preserve_mtime,
                set_archive_time_to_latest: self.set_archive_time_to_latest,
                dictionary_size_kb: Some(self.dictionary_size.kb()),
                sevenz_codec: self.sevenz_codec,
                solid: self.create_solid,
                password: (!self.password.is_empty())
                    .then(|| SecretString::from(self.password.clone())),
                encrypt_filenames: self.encrypt_filenames,
                split_volume_size: self.split_volume_preset.bytes(self.split_volume_unit),
                recovery_record_percent: if self.add_recovery_record {
                    self.recovery_percent.value().or(Some(5))
                } else {
                    None
                },
                lock_archive: self.lock_archive,
            },
            test_after_archive: self.test_after_archive,
            delete_after_archive: self.delete_after_archive,
        })
    }

    fn resolve_output_path(&self, raw: &str) -> PathBuf {
        let candidate = PathBuf::from(raw);
        if candidate.is_absolute() {
            candidate
        } else {
            self.base_dir.join(candidate)
        }
    }
}

/// Messages produced by `view_add_dialog`.
#[derive(Debug, Clone)]
pub enum AddDialogMessage {
    SelectTab(AddDialogTab),
    PathChanged(String),
    BrowseClicked,
    ProfilesClicked,
    UpdateModeSelected(LocalizedChoice<UpdateMode>),
    FormatSelected(FormatId),
    CompressionSelected(LocalizedChoice<CompressionLevel>),
    DictionarySelected(DictionarySize),
    SplitPresetSelected(LocalizedChoice<SplitVolumePreset>),
    SplitUnitSelected(VolumeUnit),
    ToggleDeleteAfter(bool),
    ToggleCreateSolid(bool),
    ToggleAddRecovery(bool),
    ToggleTestAfter(bool),
    ToggleLockArchive(bool),
    SetPasswordClicked,
    PasswordChanged(String),
    PasswordConfirmChanged(String),
    ToggleEncryptFilenames(bool),
    ClearPassword,
    CodecSelected(LocalizedCodec),
    RecoverySelected(RecoveryPercent),
    CommentChanged(String),
    ExcludePatternsChanged(String),
    ToggleStoreFullPaths(bool),
    ToggleGenerateBackupName(bool),
    TogglePreserveMtime(bool),
    ToggleSetArchiveTimeLatest(bool),
    QuickFolderSelected(PathBuf),
    ProfileNameChanged(String),
    LoadProfile(usize),
    SaveProfile,
    DeleteProfile(String),
    HelpClicked,
    Confirm,
    Cancel,
}

/// Renders the 1:1 *Archive name and parameters* dialog inside `modal_overlay`.
pub fn view_add_dialog<'a, Message: Clone + 'a>(
    base: Element<'a, Message>,
    state: &'a AddDialogState,
    locale: Locale,
    map_msg: fn(AddDialogMessage) -> Message,
) -> Element<'a, Message> {
    let summary_text = if state.sources.len() == 1 {
        let name = state.sources[0]
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| state.sources[0].display().to_string());
        i18n::source_single(locale, &name)
    } else {
        i18n::source_multiple(locale, state.sources.len())
    };

    let mut tab_bar = row![].spacing(4).align_y(Alignment::End);
    for &tab in AddDialogTab::ALL {
        let active = state.active_tab == tab;
        tab_bar = tab_bar.push(
            button(text(i18n::t(locale, tab.label_key())).size(12))
                .padding([5, 10])
                .style(theme::tab_button_style(active))
                .on_press(map_msg(AddDialogMessage::SelectTab(tab))),
        );
    }

    let tab_body = match state.active_tab {
        AddDialogTab::General => view_general_tab(state, locale, map_msg),
        AddDialogTab::Advanced => view_advanced_tab(state, locale, map_msg),
        AddDialogTab::Options => view_options_tab(state, locale, map_msg),
        AddDialogTab::Files => view_files_tab(state, locale, map_msg),
        AddDialogTab::Backup => view_backup_tab(state, locale, map_msg),
        AddDialogTab::Time => view_time_tab(state, locale, map_msg),
        AddDialogTab::Comment => view_comment_tab(state, locale, map_msg),
    };

    let mut content = column![
        text(summary_text).size(12).color(theme::TEXT_MUTED),
        tab_bar,
        container(tab_body)
            .width(Length::Fill)
            .padding(12)
            .style(theme::group_box_style),
    ]
    .spacing(8)
    .width(Length::Fill);

    if let Some(warning) = &state.overwrite_warning {
        content = content.push(
            container(text(warning).size(12).color(theme::WARNING_TEXT))
                .width(Length::Fill)
                .padding([7, 10])
                .style(theme::warning_banner_style),
        );
    }

    if let Some(notice_key) = state.info_notice {
        content = content.push(
            container(
                text(i18n::t(locale, notice_key))
                    .size(12)
                    .color(theme::TEXT_SECONDARY),
            )
            .width(Length::Fill)
            .padding([7, 10])
            .style(theme::info_banner_style),
        );
    }

    let ok_btn = button(text(i18n::t(locale, TextKey::BtnOk)).size(13))
        .padding([6, 20])
        .style(theme::primary_button_style)
        .on_press(map_msg(AddDialogMessage::Confirm));

    let cancel_btn = button(text(i18n::t(locale, TextKey::BtnCancel)).size(13))
        .padding([6, 16])
        .style(theme::tool_button_style)
        .on_press(map_msg(AddDialogMessage::Cancel));

    let help_btn = button(text(i18n::t(locale, TextKey::BtnHelp)).size(13))
        .padding([6, 14])
        .style(theme::tool_button_style)
        .on_press(map_msg(AddDialogMessage::HelpClicked));

    let footer = row![
        ok_btn,
        Space::with_width(Length::Fixed(8.0)),
        cancel_btn,
        Space::with_width(Length::Fixed(8.0)),
        help_btn,
    ]
    .align_y(Alignment::Center);

    let err_str = state.validation_error.map(|k| i18n::t(locale, k));

    modal_overlay(
        base,
        i18n::t(locale, TextKey::AddDialogTitle),
        620.0,
        content.into(),
        err_str,
        footer.into(),
        Some(map_msg(AddDialogMessage::Cancel)),
    )
}

fn view_general_tab<'a, Message: Clone + 'a>(
    state: &'a AddDialogState,
    locale: Locale,
    map_msg: fn(AddDialogMessage) -> Message,
) -> Element<'a, Message> {
    let archive_name_row = column![
        row![
            text(i18n::t(locale, TextKey::LabelArchiveName))
                .size(12)
                .color(theme::TEXT_PRIMARY),
            Space::with_width(Length::Fill),
            button(text(i18n::t(locale, TextKey::BtnBrowse)).size(12))
                .padding([4, 14])
                .style(theme::tool_button_style)
                .on_press(map_msg(AddDialogMessage::BrowseClicked)),
        ]
        .align_y(Alignment::Center),
        text_input("", &state.archive_path)
            .on_input(move |v| map_msg(AddDialogMessage::PathChanged(v)))
            .on_submit(map_msg(AddDialogMessage::Confirm))
            .padding([6, 8])
            .size(13)
            .width(Length::Fill),
    ]
    .spacing(5)
    .width(Length::Fill);

    let profiles_block = column![
        text(i18n::t(locale, TextKey::LabelDefaultProfile))
            .size(12)
            .color(theme::TEXT_PRIMARY),
        button(text(i18n::t(locale, TextKey::BtnProfiles)).size(12))
            .width(Length::Fill)
            .padding([5, 10])
            .style(theme::tool_button_style)
            .on_press(map_msg(AddDialogMessage::ProfilesClicked)),
    ]
    .spacing(4)
    .width(Length::Fill);

    let mut format_grid = column![].spacing(6).width(Length::Fill);
    for pair in state.available_formats.chunks(2) {
        let mut format_row = row![]
            .spacing(10)
            .width(Length::Fill)
            .align_y(Alignment::Center);
        for &fmt in pair {
            format_row = format_row.push(
                container(
                    radio(
                        fmt.display_name(),
                        fmt,
                        Some(state.selected_format),
                        move |chosen| map_msg(AddDialogMessage::FormatSelected(chosen)),
                    )
                    .size(15)
                    .text_size(12),
                )
                .width(Length::FillPortion(1)),
            );
        }
        if pair.len() == 1 {
            format_row = format_row.push(Space::with_width(Length::FillPortion(1)));
        }
        format_grid = format_grid.push(format_row);
    }

    let format_box = container(
        column![
            text(i18n::t(locale, TextKey::LabelArchiveFormat))
                .size(12)
                .color(theme::TEXT_PRIMARY),
            format_grid,
        ]
        .spacing(6),
    )
    .width(Length::Fill)
    .padding(8)
    .style(theme::group_box_style);

    let level_choices: Vec<LocalizedChoice<CompressionLevel>> = CompressionLevel::ALL
        .iter()
        .copied()
        .map(|value| LocalizedChoice {
            value,
            label: i18n::t(locale, value.label_key()),
        })
        .collect();
    let selected_level = LocalizedChoice {
        value: state.compression_level,
        label: i18n::t(locale, state.compression_level.label_key()),
    };

    let compression_block = column![
        text(i18n::t(locale, TextKey::LabelCompressionMethod))
            .size(12)
            .color(theme::TEXT_PRIMARY),
        pick_list(level_choices, Some(selected_level), move |choice| {
            map_msg(AddDialogMessage::CompressionSelected(choice))
        })
        .width(Length::Fill)
        .padding([5, 8])
        .text_size(12),
    ]
    .spacing(4)
    .width(Length::Fill);

    let dict_block = column![
        text(i18n::t(locale, TextKey::LabelDictionarySize))
            .size(12)
            .color(theme::TEXT_PRIMARY),
        pick_list(
            DictionarySize::ALL,
            Some(state.dictionary_size),
            move |size| map_msg(AddDialogMessage::DictionarySelected(size)),
        )
        .width(Length::Fill)
        .padding([5, 8])
        .text_size(12),
    ]
    .spacing(4)
    .width(Length::Fill);

    let split_choices: Vec<LocalizedChoice<SplitVolumePreset>> = SplitVolumePreset::ALL
        .iter()
        .copied()
        .map(|value| LocalizedChoice {
            value,
            label: value.label(locale),
        })
        .collect();
    let selected_split = LocalizedChoice {
        value: state.split_volume_preset,
        label: state.split_volume_preset.label(locale),
    };

    let split_block = column![
        text(i18n::t(locale, TextKey::LabelSplitVolumes))
            .size(12)
            .color(theme::TEXT_PRIMARY),
        row![
            pick_list(split_choices, Some(selected_split), move |choice| {
                map_msg(AddDialogMessage::SplitPresetSelected(choice))
            })
            .width(Length::FillPortion(3))
            .padding([5, 8])
            .text_size(12),
            pick_list(
                VolumeUnit::ALL,
                Some(state.split_volume_unit),
                move |unit| map_msg(AddDialogMessage::SplitUnitSelected(unit)),
            )
            .width(Length::FillPortion(1))
            .padding([5, 6])
            .text_size(12),
        ]
        .spacing(6)
        .width(Length::Fill),
    ]
    .spacing(4)
    .width(Length::Fill);

    let left_col = column![
        profiles_block,
        format_box,
        compression_block,
        dict_block,
        split_block,
    ]
    .spacing(10)
    .width(Length::FillPortion(1));

    let update_choices: Vec<LocalizedChoice<UpdateMode>> = UpdateMode::ALL
        .iter()
        .copied()
        .map(|value| LocalizedChoice {
            value,
            label: i18n::t(locale, value.label_key()),
        })
        .collect();
    let selected_update = LocalizedChoice {
        value: state.update_mode,
        label: i18n::t(locale, state.update_mode.label_key()),
    };

    let update_block = column![
        text(i18n::t(locale, TextKey::LabelUpdateMode))
            .size(12)
            .color(theme::TEXT_PRIMARY),
        pick_list(update_choices, Some(selected_update), move |choice| {
            map_msg(AddDialogMessage::UpdateModeSelected(choice))
        })
        .width(Length::Fill)
        .padding([5, 8])
        .text_size(12),
    ]
    .spacing(4)
    .width(Length::Fill);

    let options_box = container(
        column![
            text(i18n::t(locale, TextKey::LabelArchivingOptions))
                .size(12)
                .color(theme::TEXT_PRIMARY),
            checkbox(
                i18n::t(locale, TextKey::OptDeleteAfter),
                state.delete_after_archive,
            )
            .on_toggle(move |v| map_msg(AddDialogMessage::ToggleDeleteAfter(v)))
            .size(15)
            .text_size(12),
            checkbox(i18n::t(locale, TextKey::OptCreateSolid), state.create_solid,)
                .on_toggle(move |v| map_msg(AddDialogMessage::ToggleCreateSolid(v)))
                .size(15)
                .text_size(12),
            checkbox(
                i18n::t(locale, TextKey::OptAddRecovery),
                state.add_recovery_record,
            )
            .on_toggle(move |v| map_msg(AddDialogMessage::ToggleAddRecovery(v)))
            .size(15)
            .text_size(12),
            checkbox(
                i18n::t(locale, TextKey::OptTestArchived),
                state.test_after_archive,
            )
            .on_toggle(move |v| map_msg(AddDialogMessage::ToggleTestAfter(v)))
            .size(15)
            .text_size(12),
            checkbox(i18n::t(locale, TextKey::OptLockArchive), state.lock_archive,)
                .on_toggle(move |v| map_msg(AddDialogMessage::ToggleLockArchive(v)))
                .size(15)
                .text_size(12),
        ]
        .spacing(7),
    )
    .width(Length::Fill)
    .padding(8)
    .style(theme::group_box_style);

    let password_btn = button(text(i18n::t(locale, TextKey::BtnSetPassword)).size(12))
        .width(Length::Fill)
        .padding([6, 12])
        .style(theme::tool_button_style)
        .on_press(map_msg(AddDialogMessage::SetPasswordClicked));

    let mut right_col = column![update_block, options_box, password_btn]
        .spacing(10)
        .width(Length::FillPortion(1));

    if state.show_password_panel {
        let set_badge = (!state.password.is_empty()).then(|| {
            text(i18n::t(locale, TextKey::NoticePasswordSet))
                .size(11)
                .color(theme::TEXT_MUTED)
        });
        let mut panel = column![
            text(i18n::t(locale, TextKey::LabelPassword))
                .size(12)
                .color(theme::TEXT_PRIMARY),
            text_input("", &state.password)
                .on_input(move |v| map_msg(AddDialogMessage::PasswordChanged(v)))
                .size(12)
                .padding([5, 8])
                .width(Length::Fill),
            text(i18n::t(locale, TextKey::LabelConfirmPassword))
                .size(12)
                .color(theme::TEXT_PRIMARY),
            text_input("", &state.password_confirm)
                .on_input(move |v| map_msg(AddDialogMessage::PasswordConfirmChanged(v)))
                .size(12)
                .padding([5, 8])
                .width(Length::Fill),
            checkbox(
                i18n::t(locale, TextKey::OptEncryptFilenames),
                state.encrypt_filenames,
            )
            .on_toggle(move |v| map_msg(AddDialogMessage::ToggleEncryptFilenames(v)))
            .size(14)
            .text_size(12),
        ]
        .spacing(5)
        .width(Length::Fill);
        if let Some(badge) = set_badge {
            panel = panel.push(badge);
        }
        panel = panel.push(
            button(text(i18n::t(locale, TextKey::BtnClearPassword)).size(11))
                .padding([4, 10])
                .style(theme::tool_button_style)
                .on_press(map_msg(AddDialogMessage::ClearPassword)),
        );
        right_col = right_col.push(
            container(panel)
                .width(Length::Fill)
                .padding(8)
                .style(theme::group_box_style),
        );
    }

    let mut col = column![
        archive_name_row,
        row![left_col, right_col].spacing(14).width(Length::Fill),
    ]
    .spacing(10)
    .width(Length::Fill);

    if state.show_browse_panel {
        let mut quick_row = row![
            text(i18n::t(locale, TextKey::LabelQuickFolders))
                .size(12)
                .color(theme::TEXT_SECONDARY)
        ]
        .spacing(6)
        .align_y(Alignment::Center);
        for (label, folder) in &state.quick_folders {
            quick_row = quick_row.push(
                button(text(label.resolve(locale)).size(11))
                    .padding([4, 8])
                    .style(theme::tool_button_style)
                    .on_press(map_msg(AddDialogMessage::QuickFolderSelected(
                        folder.clone(),
                    ))),
            );
        }
        col = col.push(
            container(quick_row)
                .width(Length::Fill)
                .padding(8)
                .style(theme::info_banner_style),
        );
    }

    if state.show_profiles_panel {
        let save_row = row![
            text_input(
                i18n::t(locale, TextKey::LabelProfileName),
                &state.profile_name_input
            )
            .on_input(move |v| map_msg(AddDialogMessage::ProfileNameChanged(v)))
            .size(12)
            .padding([5, 8])
            .width(Length::Fill),
            button(text(i18n::t(locale, TextKey::BtnSaveProfile)).size(12))
                .padding([5, 10])
                .style(theme::primary_button_style)
                .on_press(map_msg(AddDialogMessage::SaveProfile)),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        let mut prof_list = row![].spacing(6).align_y(Alignment::Center);
        for (idx, prof) in state.profiles.iter().enumerate() {
            let name = prof.name.clone();
            prof_list = prof_list.push(
                button(text(format!("{} ({})", prof.name, prof.format.display_name())).size(11))
                    .padding([4, 8])
                    .style(theme::tool_button_style)
                    .on_press(map_msg(AddDialogMessage::LoadProfile(idx))),
            );
            if state.profiles.len() > 1 {
                prof_list = prof_list.push(
                    button(text("X").size(11))
                        .padding([4, 6])
                        .style(theme::tool_button_style)
                        .on_press(map_msg(AddDialogMessage::DeleteProfile(name))),
                );
            }
        }

        col = col.push(
            container(
                column![
                    text(i18n::t(locale, TextKey::LabelSavedProfiles))
                        .size(12)
                        .color(theme::TEXT_SECONDARY),
                    prof_list,
                    save_row,
                ]
                .spacing(6),
            )
            .width(Length::Fill)
            .padding(8)
            .style(theme::group_box_style),
        );
    }

    col.into()
}

fn view_files_tab<'a, Message: Clone + 'a>(
    state: &'a AddDialogState,
    locale: Locale,
    map_msg: fn(AddDialogMessage) -> Message,
) -> Element<'a, Message> {
    column![
        text(i18n::t(locale, TextKey::LabelExcludePatterns))
            .size(13)
            .color(theme::TEXT_PRIMARY),
        text_input(
            i18n::t(locale, TextKey::HintExcludePatterns),
            &state.exclude_patterns
        )
        .on_input(move |v| map_msg(AddDialogMessage::ExcludePatternsChanged(v)))
        .size(13)
        .padding([8, 10])
        .width(Length::Fill),
        checkbox(
            i18n::t(locale, TextKey::OptStoreFullPaths),
            state.store_full_paths
        )
        .on_toggle(move |v| map_msg(AddDialogMessage::ToggleStoreFullPaths(v)))
        .size(15)
        .text_size(13),
    ]
    .spacing(10)
    .width(Length::Fill)
    .padding([8, 4])
    .into()
}

fn view_backup_tab<'a, Message: Clone + 'a>(
    state: &'a AddDialogState,
    locale: Locale,
    map_msg: fn(AddDialogMessage) -> Message,
) -> Element<'a, Message> {
    column![
        checkbox(
            i18n::t(locale, TextKey::OptGenerateBackupName),
            state.generate_backup_name
        )
        .on_toggle(move |v| map_msg(AddDialogMessage::ToggleGenerateBackupName(v)))
        .size(15)
        .text_size(13),
        text(i18n::t(locale, TextKey::HintBackupName))
            .size(12)
            .color(theme::TEXT_MUTED),
    ]
    .spacing(10)
    .width(Length::Fill)
    .padding([8, 4])
    .into()
}

fn view_time_tab<'a, Message: Clone + 'a>(
    state: &'a AddDialogState,
    locale: Locale,
    map_msg: fn(AddDialogMessage) -> Message,
) -> Element<'a, Message> {
    column![
        checkbox(
            i18n::t(locale, TextKey::OptPreserveMtime),
            state.preserve_mtime
        )
        .on_toggle(move |v| map_msg(AddDialogMessage::TogglePreserveMtime(v)))
        .size(15)
        .text_size(13),
        checkbox(
            i18n::t(locale, TextKey::OptSetArchiveTimeLatest),
            state.set_archive_time_to_latest
        )
        .on_toggle(move |v| map_msg(AddDialogMessage::ToggleSetArchiveTimeLatest(v)))
        .size(15)
        .text_size(13),
        text(i18n::t(locale, TextKey::HintTimeTab))
            .size(12)
            .color(theme::TEXT_MUTED),
    ]
    .spacing(10)
    .width(Length::Fill)
    .padding([8, 4])
    .into()
}

fn default_quick_folders(base_dir: &Path) -> Vec<(QuickFolderLabel, PathBuf)> {
    let mut folders = vec![(
        QuickFolderLabel::Localized(TextKey::QuickFolderCurrent),
        base_dir.to_path_buf(),
    )];
    if let Some(parent) = base_dir.parent() {
        folders.push((
            QuickFolderLabel::Localized(TextKey::QuickFolderParent),
            parent.to_path_buf(),
        ));
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        folders.push((
            QuickFolderLabel::Localized(TextKey::QuickFolderHome),
            PathBuf::from(home),
        ));
    }
    folders
}

fn apply_backup_timestamp(path: &Path, format: FormatId) -> PathBuf {
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S").to_string();
    let ext = format.extension();
    let suffix = format!(".{ext}");
    let full = path.to_string_lossy();
    if let Some(stripped) = full.strip_suffix(&suffix) {
        PathBuf::from(format!("{stripped}-{stamp}{suffix}"))
    } else {
        PathBuf::from(format!("{full}-{stamp}"))
    }
}

fn view_comment_tab<'a, Message: Clone + 'a>(
    state: &'a AddDialogState,
    locale: Locale,
    map_msg: fn(AddDialogMessage) -> Message,
) -> Element<'a, Message> {
    let input = text_input("", &state.comment)
        .on_input(move |v| map_msg(AddDialogMessage::CommentChanged(v)))
        .size(13)
        .padding([8, 10])
        .width(Length::Fill);

    column![
        text(i18n::t(locale, TextKey::LabelArchiveComment))
            .size(13)
            .color(theme::TEXT_PRIMARY),
        input,
        text(i18n::t(locale, TextKey::HintArchiveComment))
            .size(12)
            .color(theme::TEXT_MUTED),
    ]
    .spacing(10)
    .width(Length::Fill)
    .padding([8, 4])
    .into()
}

fn view_advanced_tab<'a, Message: Clone + 'a>(
    state: &'a AddDialogState,
    locale: Locale,
    map_msg: fn(AddDialogMessage) -> Message,
) -> Element<'a, Message> {
    let dict_block = column![
        text(i18n::t(locale, TextKey::LabelDictionarySize))
            .size(13)
            .color(theme::TEXT_PRIMARY),
        pick_list(
            DictionarySize::ALL,
            Some(state.dictionary_size),
            move |size| map_msg(AddDialogMessage::DictionarySelected(size)),
        )
        .width(Length::Fill)
        .padding([6, 9])
        .text_size(13),
    ]
    .spacing(4)
    .width(Length::FillPortion(1));

    let codec_choices: Vec<LocalizedCodec> = CodecChoice::ALL
        .iter()
        .map(|choice| LocalizedCodec {
            value: choice.value,
            label: i18n::t(locale, choice.key),
        })
        .collect();
    let selected_codec = CodecChoice::ALL
        .iter()
        .find(|c| c.value == state.sevenz_codec)
        .map(|c| LocalizedCodec {
            value: c.value,
            label: i18n::t(locale, c.key),
        })
        .unwrap_or(LocalizedCodec {
            value: SevenZCodec::Lzma2,
            label: i18n::t(locale, TextKey::CodecLzma2),
        });
    let codec_block = column![
        text(i18n::t(locale, TextKey::LabelSevenZCodec))
            .size(13)
            .color(theme::TEXT_PRIMARY),
        pick_list(codec_choices, Some(selected_codec), move |choice| {
            map_msg(AddDialogMessage::CodecSelected(choice))
        })
        .width(Length::Fill)
        .padding([6, 9])
        .text_size(13),
    ]
    .spacing(4)
    .width(Length::FillPortion(1));

    column![
        row![dict_block, codec_block]
            .spacing(12)
            .width(Length::Fill),
        checkbox(i18n::t(locale, TextKey::OptCreateSolid), state.create_solid,)
            .on_toggle(move |v| map_msg(AddDialogMessage::ToggleCreateSolid(v)))
            .size(15)
            .text_size(13),
        text(i18n::t(locale, TextKey::HintAdvancedTab))
            .size(12)
            .color(theme::TEXT_MUTED),
    ]
    .spacing(12)
    .width(Length::Fill)
    .padding([8, 4])
    .into()
}

fn view_options_tab<'a, Message: Clone + 'a>(
    state: &'a AddDialogState,
    locale: Locale,
    map_msg: fn(AddDialogMessage) -> Message,
) -> Element<'a, Message> {
    let recovery_block = column![
        text(i18n::t(locale, TextKey::LabelRecoveryPercent))
            .size(13)
            .color(theme::TEXT_PRIMARY),
        pick_list(
            RecoveryPercent::ALL,
            Some(state.recovery_percent),
            move |percent| map_msg(AddDialogMessage::RecoverySelected(percent)),
        )
        .width(Length::Fill)
        .padding([6, 9])
        .text_size(13),
    ]
    .spacing(4)
    .width(Length::Fill);

    column![
        recovery_block,
        checkbox(
            i18n::t(locale, TextKey::OptTestArchived),
            state.test_after_archive,
        )
        .on_toggle(move |v| map_msg(AddDialogMessage::ToggleTestAfter(v)))
        .size(15)
        .text_size(13),
        checkbox(i18n::t(locale, TextKey::OptLockArchive), state.lock_archive,)
            .on_toggle(move |v| map_msg(AddDialogMessage::ToggleLockArchive(v)))
            .size(15)
            .text_size(13),
        text(i18n::t(locale, TextKey::HintOptionsTab))
            .size(12)
            .color(theme::TEXT_MUTED),
    ]
    .spacing(10)
    .width(Length::Fill)
    .padding([8, 4])
    .into()
}

fn suggest_archive_path(base_dir: &Path, sources: &[PathBuf], format: FormatId) -> PathBuf {
    let stem = if sources.len() == 1 {
        let src = &sources[0];
        if src.is_dir() {
            src.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| "archive".to_string())
        } else {
            src.file_stem()
                .map(|n| n.to_string_lossy().into_owned())
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| "archive".to_string())
        }
    } else {
        base_dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| "archive".to_string())
    };

    base_dir.join(format!("{stem}.{}", format.extension()))
}

fn replace_archive_extension(raw_path: &str, new_format: FormatId) -> String {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return format!("archive.{}", new_format.extension());
    }

    let lower = trimmed.to_ascii_lowercase();
    for fmt in FormatId::all() {
        let ext = format!(".{}", fmt.extension());
        if lower.ends_with(&ext) {
            let prefix_len = trimmed.len().saturating_sub(ext.len());
            let prefix = &trimmed[..prefix_len];
            return format!("{prefix}.{}", new_format.extension());
        }
    }

    for alias in [".tgz", ".txz", ".tzst", ".tbz2"] {
        if lower.ends_with(alias) {
            let prefix_len = trimmed.len().saturating_sub(alias.len());
            let prefix = &trimmed[..prefix_len];
            return format!("{prefix}.{}", new_format.extension());
        }
    }

    format!("{trimmed}.{}", new_format.extension())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn single_file_offers_single_stream_formats_and_syncs_extension() {
        let dir = tempdir().expect("tempdir");
        let file = dir.path().join("report.txt");
        fs::write(&file, b"hello").expect("write");

        let mut dlg = AddDialogState::new(dir.path().to_path_buf(), vec![file], Locale::En);
        assert!(dlg.available_formats.contains(&FormatId::Gz));
        assert!(dlg.archive_path.ends_with("report.zip"));

        dlg.set_format(FormatId::TarGz, Locale::En);
        assert!(dlg.archive_path.ends_with("report.tar.gz"));

        dlg.set_format(FormatId::Xz, Locale::En);
        assert!(dlg.archive_path.ends_with("report.xz"));

        dlg.set_format(FormatId::TarXz, Locale::En);
        assert!(dlg.archive_path.ends_with("report.tar.xz"));
    }

    #[test]
    fn multi_source_uses_folder_name_and_excludes_single_stream_formats() {
        let dir = tempdir().expect("tempdir");
        let a = dir.path().join("a.txt");
        let b = dir.path().join("b.txt");
        fs::write(&a, b"a").expect("write a");
        fs::write(&b, b"b").expect("write b");

        let dlg = AddDialogState::new(dir.path().to_path_buf(), vec![a, b], Locale::Es);
        assert!(!dlg.available_formats.contains(&FormatId::Gz));
        assert!(dlg.archive_path.ends_with(".zip"));
    }

    #[test]
    fn tabs_and_advanced_options_update_state_and_notices() {
        let dir = tempdir().expect("tempdir");
        let file = dir.path().join("data.txt");
        fs::write(&file, b"data").expect("write");

        let mut dlg = AddDialogState::new(dir.path().to_path_buf(), vec![file], Locale::Es);
        assert_eq!(dlg.active_tab, AddDialogTab::General);

        dlg.set_tab(AddDialogTab::Advanced);
        assert_eq!(dlg.active_tab, AddDialogTab::Advanced);

        dlg.set_tab(AddDialogTab::General);
        dlg.set_update_mode(UpdateMode::AddAndUpdate);
        assert_eq!(dlg.info_notice, None);

        dlg.set_split_preset(SplitVolumePreset::Cd700);
        assert_eq!(
            dlg.split_volume_preset.bytes(dlg.split_volume_unit),
            Some(700 * 1024 * 1024)
        );

        dlg.set_create_solid(true);
        assert_eq!(dlg.info_notice, Some(TextKey::NoticeSolidEnabled));
        dlg.set_tab(AddDialogTab::Advanced);
        assert_eq!(dlg.active_tab, AddDialogTab::Advanced);
        dlg.set_sevenz_codec(SevenZCodec::Lzma);
        assert_eq!(dlg.sevenz_codec, SevenZCodec::Lzma);

        dlg.set_tab(AddDialogTab::Options);
        dlg.set_recovery_percent(RecoveryPercent::Pct10);
        assert!(dlg.add_recovery_record);
        assert_eq!(dlg.recovery_percent.value(), Some(10));

        dlg.set_dictionary_size(DictionarySize::Mb64);
        assert_eq!(dlg.dictionary_size, DictionarySize::Mb64);
        assert_eq!(dlg.dictionary_size.kb(), 64 * 1024);
    }

    #[test]
    fn password_requires_supported_format_and_matching_confirmation() {
        let dir = tempdir().expect("tempdir");
        let file = dir.path().join("secret.txt");
        fs::write(&file, b"secret").expect("write");

        let mut dlg = AddDialogState::new(dir.path().to_path_buf(), vec![file], Locale::En);
        dlg.set_format(FormatId::Tar, Locale::En);
        dlg.set_password("hunter2".to_string());
        dlg.set_password_confirm("hunter2".to_string());
        assert_eq!(
            dlg.validate(Locale::En).err(),
            Some(TextKey::ErrPasswordUnsupportedFormat)
        );

        dlg.set_format(FormatId::Zip, Locale::En);
        let zip_spec = dlg.validate(Locale::En).expect("valid zip encrypted spec");
        assert_eq!(zip_spec.format, FormatId::Zip);
        assert!(zip_spec.options.password.is_some());

        dlg.set_format(FormatId::SevenZ, Locale::En);
        dlg.set_password_confirm("different".to_string());
        assert_eq!(
            dlg.validate(Locale::En).err(),
            Some(TextKey::ErrPasswordMismatch)
        );

        dlg.set_password_confirm("hunter2".to_string());
        let spec = dlg.validate(Locale::En).expect("valid 7z encrypted spec");
        assert_eq!(spec.format, FormatId::SevenZ);
        assert!(spec.options.password.is_some());
        assert_eq!(spec.options.dictionary_size_kb, Some(32 * 1024));

        dlg.set_dictionary_size(DictionarySize::Mb64);
        dlg.set_sevenz_codec(SevenZCodec::BcjX86Lzma2);
        dlg.set_create_solid(true);
        dlg.set_split_preset(SplitVolumePreset::Mb100);
        dlg.set_recovery_percent(RecoveryPercent::Pct10);
        dlg.set_lock_archive(true);
        let spec = dlg.validate(Locale::En).expect("valid advanced 7z spec");
        assert_eq!(spec.options.dictionary_size_kb, Some(64 * 1024));
        assert_eq!(spec.options.sevenz_codec, SevenZCodec::BcjX86Lzma2);
        assert!(spec.options.solid);
        assert_eq!(spec.options.split_volume_size, Some(100 * 1024 * 1024));
        assert_eq!(spec.options.recovery_record_percent, Some(10));
        assert!(spec.options.lock_archive);
        assert!(spec.options.encrypt_filenames);
    }

    #[test]
    fn validate_detects_empty_path_directory_target_and_overwrite_warning() {
        let dir = tempdir().expect("tempdir");
        let file = dir.path().join("notes.txt");
        fs::write(&file, b"notes").expect("write");

        let existing = dir.path().join("notes.zip");
        fs::write(&existing, b"old").expect("write existing");

        let mut dlg = AddDialogState::new(dir.path().to_path_buf(), vec![file], Locale::En);
        assert!(dlg.overwrite_warning.is_some());

        dlg.set_archive_path(String::new(), Locale::En);
        assert_eq!(
            dlg.validate(Locale::En).err(),
            Some(TextKey::ErrEmptyArchivePath)
        );

        dlg.set_archive_path(dir.path().display().to_string(), Locale::En);
        assert_eq!(
            dlg.validate(Locale::En).err(),
            Some(TextKey::ErrTargetIsDir)
        );

        dlg.set_archive_path(existing.display().to_string(), Locale::En);
        dlg.set_comment("Release v1.0".to_string());
        let spec = dlg.validate(Locale::En).expect("valid spec");
        assert_eq!(spec.output_path, existing);
        assert_eq!(spec.options.compression_level, 6);
        assert_eq!(spec.options.comment.as_deref(), Some("Release v1.0"));
    }
}
