use diriangen_core::{DiriangenError, EntryKind, FileEntry, format_size_with_commas};

/// Supported UI languages for `diriangen-gui`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Locale {
    En,
    Es,
}

impl Locale {
    /// Detects the initial UI locale from standard POSIX environment variables.
    pub fn detect_system() -> Self {
        for var in ["LC_ALL", "LC_MESSAGES", "LANG"] {
            if let Ok(value) = std::env::var(var)
                && !value.trim().is_empty()
            {
                return Self::from_lang_tag(&value);
            }
        }
        Self::En
    }

    /// Parses a locale tag such as `"es_NI.UTF-8"` or `"en_US.UTF-8"`.
    pub fn from_lang_tag(tag: &str) -> Self {
        let lower = tag.trim().to_ascii_lowercase();
        if lower.starts_with("es") {
            Self::Es
        } else {
            Self::En
        }
    }

    /// Toggles between English and Spanish.
    pub fn toggle(self) -> Self {
        match self {
            Self::En => Self::Es,
            Self::Es => Self::En,
        }
    }

    /// Short uppercase code shown in the menubar language switcher.
    pub fn code(self) -> &'static str {
        match self {
            Self::En => "EN",
            Self::Es => "ES",
        }
    }
}

/// All localizable static UI strings in `diriangen-gui`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextKey {
    // Menubar
    MenuFile,
    MenuCommands,
    MenuTools,
    MenuFavorites,
    MenuOptions,
    MenuHelp,

    // Toolbar actions
    ActionAdd,
    ActionExtractTo,
    ActionTest,
    ActionView,
    ActionDelete,
    ActionFind,
    ActionWizard,
    ActionInfo,
    ActionRepair,

    // Table columns
    ColName,
    ColSize,
    ColType,
    ColModified,

    // About banner
    AboutTitle,
    AboutSubtitle,
    BtnClose,

    // Progress dialog
    ProgressPreparing,
    ProgressCancelling,
    ProgressWorking,
    ProgressEntries,
    ProgressSpeed,
    ProgressElapsed,
    ProgressEta,
    BtnCancel,
    BtnCancelling,

    // Add dialog title & tabs
    AddDialogTitle,
    TabGeneral,
    TabAdvanced,
    TabOptions,
    TabFiles,
    TabBackup,
    TabTime,
    TabComment,

    // Add dialog General tab
    LabelArchiveName,
    BtnBrowse,
    LabelDefaultProfile,
    BtnProfiles,
    LabelUpdateMode,
    LabelArchiveFormat,
    LabelCompressionMethod,
    LabelDictionarySize,
    LabelSplitVolumes,
    LabelArchivingOptions,
    OptDeleteAfter,
    OptCreateSolid,
    OptAddRecovery,
    OptTestArchived,
    OptLockArchive,
    BtnSetPassword,
    BtnOk,
    BtnHelp,

    // Update modes
    UpdateAddAndReplace,
    UpdateAddAndUpdate,
    UpdateFreshenExisting,
    UpdateUpdateExisting,

    // Compression levels
    LevelStore,
    LevelFastest,
    LevelFast,
    LevelNormal,
    LevelGood,
    LevelBest,

    // Split preset
    SplitNone,

    // Validation & notices
    ErrNoSelection,
    ErrEmptyArchivePath,
    ErrTargetIsDir,
    ErrParentReadOnly,
    ErrMissingSource,
    NoticeSplitEnabled,
    NoticeSolidEnabled,
    NoticeRecoveryEnabled,
    NoticeLockEnabled,
    NoticeHelpAdd,
    // Phase 13: advanced formats, encryption, volumes, recovery & repair
    PasswordDialogTitle,
    LabelPassword,
    LabelConfirmPassword,
    BtnClearPassword,
    OptEncryptFilenames,
    NoticePasswordSet,
    ErrPasswordMismatch,
    ErrPasswordEmpty,
    ErrPasswordUnsupportedFormat,
    LabelRecoveryPercent,
    LabelSevenZCodec,
    CodecLzma2,
    CodecLzma,
    CodecDeltaLzma2,
    CodecBcjX86Lzma2,
    CodecDeflate,
    CodecStore,
    HintAdvancedTab,
    HintOptionsTab,
    PhaseRepairingArchive,
    RepairDialogTitle,
    ErrSelectArchiveToRepair,
    PasswordPromptOpen,
    PasswordPromptExtract,
    PasswordPromptTest,
    LabelArchiveComment,
    HintArchiveComment,

    // Status notes
    StatusCancelled,
    StatusSelectItemsFirst,

    // Worker phases
    PhaseCreatingArchive,
    PhaseExtractingArchive,
    PhaseTestingArchive,
    PhaseTestingArchives,
    PhaseDeletingSources,

    // Test report modal
    TestReportTitle,
    TestStatusOk,
    TestStatusFailed,
    TestLabelFormat,
    TestLabelEntries,
    TestLabelBytes,
    TestLabelDuration,
    TestLabelIssues,
    TestNoIssues,
    TestCopiedNotice,
    BtnCopyLog,
    ErrSelectArchiveToTest,

    // Extract dialog
    ExtractDialogTitle,
    LabelDestPath,
    LabelRecentPaths,
    LabelOverwriteMode,
    OverwriteAskOrAll,
    OverwriteSkipExisting,
    OverwriteRenameAuto,
    OverwriteUpdateNewer,
    OverwriteFailOnConflict,
    OptExtractToSubdir,
    OptPreserveMtime,
    OptPreservePermissions,
    OptKeepBrokenFiles,
    ErrEmptyDestPath,
    ErrDestIsFile,
    ErrSelectArchiveFirst,
    NoticeBrokenFilesWarning,

    // File table type labels
    TypeSystemFolder,
    TypeFileFolder,
    TypeRarArchive,
    TypeZipArchive,
    TypeSevenZArchive,
    TypeCompressedArchive,
    TypeConfigFile,
    TypeGenericFile,

    // Phase 7: Virtual archive exploration & integrated viewer
    ColPacked,
    ColCrc32,
    PhaseLoadingPreview,
    ViewTitle,
    ViewModeText,
    ViewModeHex,
    ViewSearchPlaceholder,
    FindNamePlaceholder,
    ViewNoMatches,
    ViewPrev,
    ViewNext,
    ViewCopy,
    ViewClose,
    ViewEmptyFile,
    ViewCopiedNotice,
    ErrSelectFileToView,

    // Phase 8: Safe Delete & Archive Modification
    DeleteDialogTitle,
    DeleteArchiveDialogTitle,
    OptDeletePermanent,
    NoticeDeleteTrash,
    NoticeDeletePermanentWarning,
    NoticeDeleteArchiveWarning,
    PhaseDeletingItems,
    BtnDeleteConfirm,
    ErrSelectItemsToDelete,
    ErrArchiveReadOnly,

    // Phase 9: Unified Search & Find
    ColLocation,
    FindDialogTitle,
    LabelFindRoot,
    LabelFindNamePattern,
    LabelFindMatchMode,
    FindModeGlob,
    FindModeSubstring,
    FindModeRegex,
    OptFindCaseSensitive,
    OptFindInArchives,
    LabelFindContent,
    LabelFindMinBytes,
    LabelFindMaxBytes,
    ErrFindEmptyRoot,
    ErrFindRootNotDir,
    ErrFindInvalidSize,
    ErrFindSizeRange,
    BtnFindStart,

    // Phase 10: Metadata Telemetry, Checksums & Info Modal
    InfoDialogTitle,
    TabInfoGeneral,
    TabInfoChecksums,
    TabInfoAbout,
    LabelPath,
    LabelPermissions,
    LabelCreated,
    LabelCompressionRatio,
    LabelMethods,
    LabelAnomalies,
    LabelNoAnomalies,
    LabelComment,
    BtnComputeChecksums,
    ChecksumsHint,
    ChecksumsNotForDir,
    ChecksumsCopiedNotice,
    AboutLicense,
    PhaseInspecting,
    PhaseComputingChecksums,
    LabelExcludePatterns,
    HintExcludePatterns,
    OptStoreFullPaths,
    OptGenerateBackupName,
    HintBackupName,
    OptSetArchiveTimeLatest,
    HintTimeTab,
    LabelProfileName,
    BtnSaveProfile,
    LabelSavedProfiles,
    LabelQuickFolders,
    QuickFolderCurrent,
    QuickFolderParent,
    QuickFolderHome,
    MenuOpenArchive,
    MenuChangeFolder,
    MenuCopyPaths,
    MenuExit,
    MenuConvertArchive,
    MenuBenchmark,
    MenuGenerateReport,
    MenuAddFavorite,
    MenuOrganizeFavorites,
    MenuNoFavorites,
    MenuSettings,
    MenuShowToolbarLabels,
    MenuShowFolderTree,
    MenuKeyboardShortcuts,
    MenuAbout,
    CtxAddToArchive,
    CtxCompressAndEmail,
    CtxExtractFiles,
    CtxExtractHere,
    SettingsDialogTitle,
    LabelLanguage,
    LabelDefaultFormat,
    LabelDefaultLevel,
    LabelSecurityLimits,
    LabelMaxEntryMb,
    LabelMaxTotalMb,
    LabelMaxRatio,
    BtnSaveSettings,
    SettingsSavedNotice,
    WizardTitle,
    WizardStep1Prompt,
    WizardUnpack,
    WizardCreate,
    WizardAddExisting,
    BtnBack,
    BtnNext,
    BtnFinish,
    ShortcutsDialogTitle,
    BenchmarkTitle,
    ReportTitle,
    DropOverlayTitle,
    DropHintDisk,
    DropHintArchive,
    AddressPlaceholder,
    AddressHistoryEmpty,
    ErrPathNotFound,
    FolderTreeTitle,
    FolderTreeLoading,
}

impl TextKey {
    /// Complete list of keys checked by unit tests for 100% coverage in every locale.
    #[cfg(test)]
    pub const ALL: &'static [Self] = &[
        Self::MenuFile,
        Self::MenuCommands,
        Self::MenuTools,
        Self::MenuFavorites,
        Self::MenuOptions,
        Self::MenuHelp,
        Self::ActionAdd,
        Self::ActionExtractTo,
        Self::ActionTest,
        Self::ActionView,
        Self::ActionDelete,
        Self::ActionFind,
        Self::ActionWizard,
        Self::ActionInfo,
        Self::ActionRepair,
        Self::ColName,
        Self::ColSize,
        Self::ColType,
        Self::ColModified,
        Self::AboutTitle,
        Self::AboutSubtitle,
        Self::BtnClose,
        Self::ProgressPreparing,
        Self::ProgressCancelling,
        Self::ProgressWorking,
        Self::ProgressEntries,
        Self::ProgressSpeed,
        Self::ProgressElapsed,
        Self::ProgressEta,
        Self::BtnCancel,
        Self::BtnCancelling,
        Self::AddDialogTitle,
        Self::TabGeneral,
        Self::TabAdvanced,
        Self::TabOptions,
        Self::TabFiles,
        Self::TabBackup,
        Self::TabTime,
        Self::TabComment,
        Self::LabelArchiveName,
        Self::BtnBrowse,
        Self::LabelDefaultProfile,
        Self::BtnProfiles,
        Self::LabelUpdateMode,
        Self::LabelArchiveFormat,
        Self::LabelCompressionMethod,
        Self::LabelDictionarySize,
        Self::LabelSplitVolumes,
        Self::LabelArchivingOptions,
        Self::OptDeleteAfter,
        Self::OptCreateSolid,
        Self::OptAddRecovery,
        Self::OptTestArchived,
        Self::OptLockArchive,
        Self::BtnSetPassword,
        Self::BtnOk,
        Self::BtnHelp,
        Self::UpdateAddAndReplace,
        Self::UpdateAddAndUpdate,
        Self::UpdateFreshenExisting,
        Self::UpdateUpdateExisting,
        Self::LevelStore,
        Self::LevelFastest,
        Self::LevelFast,
        Self::LevelNormal,
        Self::LevelGood,
        Self::LevelBest,
        Self::SplitNone,
        Self::ErrNoSelection,
        Self::ErrEmptyArchivePath,
        Self::ErrTargetIsDir,
        Self::ErrParentReadOnly,
        Self::ErrMissingSource,
        Self::NoticeSplitEnabled,
        Self::NoticeSolidEnabled,
        Self::NoticeRecoveryEnabled,
        Self::NoticeLockEnabled,
        Self::NoticeHelpAdd,
        Self::PasswordDialogTitle,
        Self::LabelPassword,
        Self::LabelConfirmPassword,
        Self::BtnClearPassword,
        Self::OptEncryptFilenames,
        Self::NoticePasswordSet,
        Self::ErrPasswordMismatch,
        Self::ErrPasswordEmpty,
        Self::ErrPasswordUnsupportedFormat,
        Self::LabelRecoveryPercent,
        Self::LabelSevenZCodec,
        Self::CodecLzma2,
        Self::CodecLzma,
        Self::CodecDeltaLzma2,
        Self::CodecBcjX86Lzma2,
        Self::CodecDeflate,
        Self::CodecStore,
        Self::HintAdvancedTab,
        Self::HintOptionsTab,
        Self::PhaseRepairingArchive,
        Self::RepairDialogTitle,
        Self::ErrSelectArchiveToRepair,
        Self::PasswordPromptOpen,
        Self::PasswordPromptExtract,
        Self::PasswordPromptTest,
        Self::LabelArchiveComment,
        Self::HintArchiveComment,
        Self::StatusCancelled,
        Self::StatusSelectItemsFirst,
        Self::PhaseCreatingArchive,
        Self::PhaseExtractingArchive,
        Self::PhaseTestingArchive,
        Self::PhaseTestingArchives,
        Self::PhaseDeletingSources,
        Self::TestReportTitle,
        Self::TestStatusOk,
        Self::TestStatusFailed,
        Self::TestLabelFormat,
        Self::TestLabelEntries,
        Self::TestLabelBytes,
        Self::TestLabelDuration,
        Self::TestLabelIssues,
        Self::TestNoIssues,
        Self::TestCopiedNotice,
        Self::BtnCopyLog,
        Self::ErrSelectArchiveToTest,
        Self::ExtractDialogTitle,
        Self::LabelDestPath,
        Self::LabelRecentPaths,
        Self::LabelOverwriteMode,
        Self::OverwriteAskOrAll,
        Self::OverwriteSkipExisting,
        Self::OverwriteRenameAuto,
        Self::OverwriteUpdateNewer,
        Self::OverwriteFailOnConflict,
        Self::OptExtractToSubdir,
        Self::OptPreserveMtime,
        Self::OptPreservePermissions,
        Self::OptKeepBrokenFiles,
        Self::ErrEmptyDestPath,
        Self::ErrDestIsFile,
        Self::ErrSelectArchiveFirst,
        Self::NoticeBrokenFilesWarning,
        Self::TypeSystemFolder,
        Self::TypeFileFolder,
        Self::TypeRarArchive,
        Self::TypeZipArchive,
        Self::TypeSevenZArchive,
        Self::TypeCompressedArchive,
        Self::TypeConfigFile,
        Self::TypeGenericFile,
        Self::ColPacked,
        Self::ColCrc32,
        Self::PhaseLoadingPreview,
        Self::ViewTitle,
        Self::ViewModeText,
        Self::ViewModeHex,
        Self::ViewSearchPlaceholder,
        Self::FindNamePlaceholder,
        Self::ViewNoMatches,
        Self::ViewPrev,
        Self::ViewNext,
        Self::ViewCopy,
        Self::ViewClose,
        Self::ViewEmptyFile,
        Self::ViewCopiedNotice,
        Self::ErrSelectFileToView,
        Self::DeleteDialogTitle,
        Self::DeleteArchiveDialogTitle,
        Self::OptDeletePermanent,
        Self::NoticeDeleteTrash,
        Self::NoticeDeletePermanentWarning,
        Self::NoticeDeleteArchiveWarning,
        Self::PhaseDeletingItems,
        Self::BtnDeleteConfirm,
        Self::ErrSelectItemsToDelete,
        Self::ErrArchiveReadOnly,
        Self::ColLocation,
        Self::FindDialogTitle,
        Self::LabelFindRoot,
        Self::LabelFindNamePattern,
        Self::LabelFindMatchMode,
        Self::FindModeGlob,
        Self::FindModeSubstring,
        Self::FindModeRegex,
        Self::OptFindCaseSensitive,
        Self::OptFindInArchives,
        Self::LabelFindContent,
        Self::LabelFindMinBytes,
        Self::LabelFindMaxBytes,
        Self::ErrFindEmptyRoot,
        Self::ErrFindRootNotDir,
        Self::ErrFindInvalidSize,
        Self::ErrFindSizeRange,
        Self::BtnFindStart,
        Self::InfoDialogTitle,
        Self::TabInfoGeneral,
        Self::TabInfoChecksums,
        Self::TabInfoAbout,
        Self::LabelPath,
        Self::LabelPermissions,
        Self::LabelCreated,
        Self::LabelCompressionRatio,
        Self::LabelMethods,
        Self::LabelAnomalies,
        Self::LabelNoAnomalies,
        Self::LabelComment,
        Self::BtnComputeChecksums,
        Self::ChecksumsHint,
        Self::ChecksumsNotForDir,
        Self::ChecksumsCopiedNotice,
        Self::AboutLicense,
        Self::PhaseInspecting,
        Self::PhaseComputingChecksums,
        Self::LabelExcludePatterns,
        Self::HintExcludePatterns,
        Self::OptStoreFullPaths,
        Self::OptGenerateBackupName,
        Self::HintBackupName,
        Self::OptSetArchiveTimeLatest,
        Self::HintTimeTab,
        Self::LabelProfileName,
        Self::BtnSaveProfile,
        Self::LabelSavedProfiles,
        Self::LabelQuickFolders,
        Self::QuickFolderCurrent,
        Self::QuickFolderParent,
        Self::QuickFolderHome,
        Self::MenuOpenArchive,
        Self::MenuChangeFolder,
        Self::MenuCopyPaths,
        Self::MenuExit,
        Self::MenuConvertArchive,
        Self::MenuBenchmark,
        Self::MenuGenerateReport,
        Self::MenuAddFavorite,
        Self::MenuOrganizeFavorites,
        Self::MenuNoFavorites,
        Self::MenuSettings,
        Self::MenuShowToolbarLabels,
        Self::MenuShowFolderTree,
        Self::MenuKeyboardShortcuts,
        Self::MenuAbout,
        Self::CtxAddToArchive,
        Self::CtxCompressAndEmail,
        Self::CtxExtractFiles,
        Self::CtxExtractHere,
        Self::SettingsDialogTitle,
        Self::LabelLanguage,
        Self::LabelDefaultFormat,
        Self::LabelDefaultLevel,
        Self::LabelSecurityLimits,
        Self::LabelMaxEntryMb,
        Self::LabelMaxTotalMb,
        Self::LabelMaxRatio,
        Self::BtnSaveSettings,
        Self::SettingsSavedNotice,
        Self::WizardTitle,
        Self::WizardStep1Prompt,
        Self::WizardUnpack,
        Self::WizardCreate,
        Self::WizardAddExisting,
        Self::BtnBack,
        Self::BtnNext,
        Self::BtnFinish,
        Self::ShortcutsDialogTitle,
        Self::BenchmarkTitle,
        Self::ReportTitle,
        Self::DropOverlayTitle,
        Self::DropHintDisk,
        Self::DropHintArchive,
        Self::AddressPlaceholder,
        Self::AddressHistoryEmpty,
        Self::ErrPathNotFound,
        Self::FolderTreeTitle,
        Self::FolderTreeLoading,
    ];
}

/// Resolves a `TextKey` for `locale`, falling back to English if an entry is empty.
pub fn t(locale: Locale, key: TextKey) -> &'static str {
    let translated = match locale {
        Locale::En => en(key),
        Locale::Es => es(key),
    };
    if translated.is_empty() {
        en(key)
    } else {
        translated
    }
}

fn en(key: TextKey) -> &'static str {
    match key {
        TextKey::MenuFile => "File",
        TextKey::MenuCommands => "Commands",
        TextKey::MenuTools => "Tools",
        TextKey::MenuFavorites => "Favorites",
        TextKey::MenuOptions => "Options",
        TextKey::MenuHelp => "Help",
        TextKey::ActionAdd => "Add",
        TextKey::ActionExtractTo => "Extract To",
        TextKey::ActionTest => "Test",
        TextKey::ActionView => "View",
        TextKey::ActionDelete => "Delete",
        TextKey::ActionFind => "Find",
        TextKey::ActionWizard => "Wizard",
        TextKey::ActionInfo => "Info",
        TextKey::ActionRepair => "Repair",
        TextKey::ColName => "Name",
        TextKey::ColSize => "Size",
        TextKey::ColType => "Type",
        TextKey::ColModified => "Modified",
        TextKey::AboutTitle => "Diriangen Archiver — OpenSource Archive Manager",
        TextKey::AboutSubtitle => "v0.1.0 — Written in pure Rust",
        TextKey::BtnClose => "Close",
        TextKey::ProgressPreparing => "Preparing...",
        TextKey::ProgressCancelling => "Cancelling operation...",
        TextKey::ProgressWorking => "Working...",
        TextKey::ProgressEntries => "Entries",
        TextKey::ProgressSpeed => "Speed",
        TextKey::ProgressElapsed => "Elapsed",
        TextKey::ProgressEta => "ETA",
        TextKey::BtnCancel => "Cancel",
        TextKey::BtnCancelling => "Cancelling...",
        TextKey::AddDialogTitle => "Archive name and parameters",
        TextKey::TabGeneral => "General",
        TextKey::TabAdvanced => "Advanced",
        TextKey::TabOptions => "Options",
        TextKey::TabFiles => "Files",
        TextKey::TabBackup => "Backup",
        TextKey::TabTime => "Time",
        TextKey::TabComment => "Comment",
        TextKey::LabelArchiveName => "Archive name",
        TextKey::BtnBrowse => "Browse...",
        TextKey::LabelDefaultProfile => "Default Profile",
        TextKey::BtnProfiles => "Profiles...",
        TextKey::LabelUpdateMode => "Update mode",
        TextKey::LabelArchiveFormat => "Archive format",
        TextKey::LabelCompressionMethod => "Compression method",
        TextKey::LabelDictionarySize => "Dictionary size",
        TextKey::LabelSplitVolumes => "Split to volumes, size",
        TextKey::LabelArchivingOptions => "Archiving options",
        TextKey::OptDeleteAfter => "Delete files after archiving",
        TextKey::OptCreateSolid => "Create solid archive",
        TextKey::OptAddRecovery => "Add recovery record",
        TextKey::OptTestArchived => "Test archived files",
        TextKey::OptLockArchive => "Lock archive",
        TextKey::BtnSetPassword => "Set password...",
        TextKey::BtnOk => "OK",
        TextKey::BtnHelp => "Help",
        TextKey::UpdateAddAndReplace => "Add and replace files",
        TextKey::UpdateAddAndUpdate => "Add and update files",
        TextKey::UpdateFreshenExisting => "Freshen existing files only",
        TextKey::UpdateUpdateExisting => "Update existing files only",
        TextKey::LevelStore => "Store (0)",
        TextKey::LevelFastest => "Fastest (1)",
        TextKey::LevelFast => "Fast (3)",
        TextKey::LevelNormal => "Normal (6)",
        TextKey::LevelGood => "Good (7)",
        TextKey::LevelBest => "Best (9)",
        TextKey::SplitNone => "None (single file)",
        TextKey::ErrNoSelection => "Select at least one file or folder to archive.",
        TextKey::ErrEmptyArchivePath => "Archive path cannot be empty.",
        TextKey::ErrTargetIsDir => "Destination points to a folder. Specify an archive file name.",
        TextKey::ErrParentReadOnly => "Destination folder is read-only.",
        TextKey::ErrMissingSource => "One or more selected source items no longer exist.",
        TextKey::NoticeSplitEnabled => {
            "The archive will be split into volumes of the selected size."
        }
        TextKey::NoticeSolidEnabled => "Solid block compression enabled (7z).",
        TextKey::NoticeRecoveryEnabled => {
            "A Reed-Solomon recovery record will be generated beside the archive."
        }
        TextKey::NoticeLockEnabled => "The archive will be locked against modification.",
        TextKey::NoticeHelpAdd => {
            "Configure the archive name, format and compression level in General.\nAdvanced tunes 7z codecs, dictionary size and solid blocks; Options controls verification, recovery and locking; Files, Backup, Time and Comment refine the rest."
        }
        TextKey::PasswordDialogTitle => "Archive password",
        TextKey::LabelPassword => "Password",
        TextKey::LabelConfirmPassword => "Confirm password",
        TextKey::BtnClearPassword => "Clear password",
        TextKey::OptEncryptFilenames => "Encrypt file names (headers)",
        TextKey::NoticePasswordSet => {
            "Password set: AES-256 encryption will be applied (7z / ZIP)."
        }
        TextKey::ErrPasswordMismatch => "Passwords do not match.",
        TextKey::ErrPasswordEmpty => "Password cannot be empty.",
        TextKey::ErrPasswordUnsupportedFormat => {
            "Password encryption is only supported for 7z and ZIP archives."
        }
        TextKey::LabelRecoveryPercent => "Recovery record (% parity)",
        TextKey::LabelSevenZCodec => "7z compression method",
        TextKey::CodecLzma2 => "LZMA2",
        TextKey::CodecLzma => "LZMA",
        TextKey::CodecDeltaLzma2 => "Delta + LZMA2",
        TextKey::CodecBcjX86Lzma2 => "BCJ x86 + LZMA2",
        TextKey::CodecDeflate => "Deflate",
        TextKey::CodecStore => "Store (no compression)",
        TextKey::HintAdvancedTab => {
            "Dictionary size and codec apply to 7z archives; solid blocks improve compression on many small files."
        }
        TextKey::HintOptionsTab => {
            "Recovery records store Reed-Solomon parity in a sibling .diriangen-recovery file and enable Repair."
        }
        TextKey::PhaseRepairingArchive => "Repairing archive...",
        TextKey::RepairDialogTitle => "Repair archive",
        TextKey::ErrSelectArchiveToRepair => "Select an archive to repair first.",
        TextKey::PasswordPromptOpen => "This archive is encrypted. Enter its password to open it.",
        TextKey::PasswordPromptExtract => {
            "This archive is encrypted. Enter its password to extract its contents."
        }
        TextKey::PasswordPromptTest => {
            "This archive is encrypted. Enter its password to test its integrity."
        }
        TextKey::LabelArchiveComment => "Archive comment (embedded in ZIP central directory)",
        TextKey::HintArchiveComment => {
            "Optional text stored inside supported archives and visible in the Info inspector."
        }
        TextKey::StatusCancelled => "Operation cancelled",
        TextKey::StatusSelectItemsFirst => "Select at least one file or folder to archive",
        TextKey::PhaseCreatingArchive => "Creating archive...",
        TextKey::PhaseExtractingArchive => "Extracting archive...",
        TextKey::PhaseTestingArchive => "Testing archive...",
        TextKey::PhaseTestingArchives => "Testing archives...",
        TextKey::PhaseDeletingSources => "Deleting source files...",
        TextKey::TestReportTitle => "Archive integrity test report",
        TextKey::TestStatusOk => "OK",
        TextKey::TestStatusFailed => "FAILED",
        TextKey::TestLabelFormat => "Format",
        TextKey::TestLabelEntries => "Entries",
        TextKey::TestLabelBytes => "Verified",
        TextKey::TestLabelDuration => "Duration",
        TextKey::TestLabelIssues => "Issues detected",
        TextKey::TestNoIssues => "All tested entries passed integrity and security checks.",
        TextKey::TestCopiedNotice => "Audit log copied to clipboard.",
        TextKey::BtnCopyLog => "Copy log",
        TextKey::ErrSelectArchiveToTest => "Select one or more archives to test.",
        TextKey::ExtractDialogTitle => "Extraction path and options",
        TextKey::LabelDestPath => "Destination path",
        TextKey::LabelRecentPaths => "Recent destination paths",
        TextKey::LabelOverwriteMode => "Overwrite mode",
        TextKey::OverwriteAskOrAll => "Overwrite without prompt",
        TextKey::OverwriteSkipExisting => "Skip existing files",
        TextKey::OverwriteRenameAuto => "Rename automatically",
        TextKey::OverwriteUpdateNewer => "Extract and update newer files",
        TextKey::OverwriteFailOnConflict => "Abort on existing file",
        TextKey::OptExtractToSubdir => "Extract into archive subfolder",
        TextKey::OptPreserveMtime => "Preserve modification time",
        TextKey::OptPreservePermissions => "Preserve safe permissions",
        TextKey::OptKeepBrokenFiles => "Keep broken files (unsafe)",
        TextKey::ErrEmptyDestPath => "Destination path cannot be empty.",
        TextKey::ErrDestIsFile => "Destination path points to an existing file, not a folder.",
        TextKey::ErrSelectArchiveFirst => "Select a supported archive file to extract.",
        TextKey::NoticeBrokenFilesWarning => {
            "Warning: keeping broken files may leave partially extracted corrupt data on disk."
        }
        TextKey::TypeSystemFolder => "System Folder",
        TextKey::TypeFileFolder => "File Folder",
        TextKey::TypeRarArchive => "WinRAR archive",
        TextKey::TypeZipArchive => "ZIP archive",
        TextKey::TypeSevenZArchive => "7z archive",
        TextKey::TypeCompressedArchive => "Compressed archive",
        TextKey::TypeConfigFile => "Configuration settings",
        TextKey::TypeGenericFile => "File",
        TextKey::ColPacked => "Packed",
        TextKey::ColCrc32 => "CRC32",
        TextKey::PhaseLoadingPreview => "Loading file preview...",
        TextKey::ViewTitle => "File Viewer",
        TextKey::ViewModeText => "Text (UTF-8)",
        TextKey::ViewModeHex => "Hex",
        TextKey::ViewSearchPlaceholder => "Search text...",
        TextKey::FindNamePlaceholder => "*.txt, report*, ...",
        TextKey::ViewNoMatches => "No matches",
        TextKey::ViewPrev => "Prev",
        TextKey::ViewNext => "Next",
        TextKey::ViewCopy => "Copy",
        TextKey::ViewClose => "Close",
        TextKey::ViewEmptyFile => "(Empty file — 0 bytes)",
        TextKey::ViewCopiedNotice => "Viewer content copied to clipboard.",
        TextKey::ErrSelectFileToView => "Select a regular file to view.",
        TextKey::DeleteDialogTitle => "Confirm delete",
        TextKey::DeleteArchiveDialogTitle => "Delete entries from archive",
        TextKey::OptDeletePermanent => "Delete permanently (bypass Trash)",
        TextKey::NoticeDeleteTrash => "Selected items will be moved to the system Trash.",
        TextKey::NoticeDeletePermanentWarning => {
            "Warning: permanent deletion cannot be undone! Symlinks will not be followed."
        }
        TextKey::NoticeDeleteArchiveWarning => {
            "Warning: this will rewrite the archive to remove the selected entries."
        }
        TextKey::PhaseDeletingItems => "Deleting selected items...",
        TextKey::BtnDeleteConfirm => "Delete",
        TextKey::ErrSelectItemsToDelete => "Select at least one file or folder to delete.",
        TextKey::ErrArchiveReadOnly => "Deleting entries is not supported for this archive format.",
        TextKey::ColLocation => "Location",
        TextKey::FindDialogTitle => "Find files",
        TextKey::LabelFindRoot => "Where to look",
        TextKey::LabelFindNamePattern => "File names to find",
        TextKey::LabelFindMatchMode => "Match mode",
        TextKey::FindModeGlob => "Wildcards (*, ?)",
        TextKey::FindModeSubstring => "Contains text",
        TextKey::FindModeRegex => "Regular expression",
        TextKey::OptFindCaseSensitive => "Case sensitive",
        TextKey::OptFindInArchives => "Search inside archives",
        TextKey::LabelFindContent => "Text inside files (optional)",
        TextKey::LabelFindMinBytes => "Min size (bytes)",
        TextKey::LabelFindMaxBytes => "Max size (bytes)",
        TextKey::ErrFindEmptyRoot => "Search folder cannot be empty.",
        TextKey::ErrFindRootNotDir => "Search path must be an existing folder.",
        TextKey::ErrFindInvalidSize => "Size filter must be a valid non-negative integer.",
        TextKey::ErrFindSizeRange => "Minimum size cannot exceed maximum size.",
        TextKey::BtnFindStart => "Find",
        TextKey::InfoDialogTitle => "Properties & Info",
        TextKey::TabInfoGeneral => "General",
        TextKey::TabInfoChecksums => "Checksums",
        TextKey::TabInfoAbout => "About Diriangen Archiver",
        TextKey::LabelPath => "Path",
        TextKey::LabelPermissions => "Permissions",
        TextKey::LabelCreated => "Created",
        TextKey::LabelCompressionRatio => "Ratio (packed / unpacked)",
        TextKey::LabelMethods => "Compression methods",
        TextKey::LabelAnomalies => "Anomalies detected",
        TextKey::LabelNoAnomalies => "No structural or portability anomalies detected.",
        TextKey::LabelComment => "Comment",
        TextKey::BtnComputeChecksums => "Compute checksums",
        TextKey::ChecksumsHint => {
            "Compute CRC32, SHA-256, and BLAKE2b digests on demand in streaming pure Rust."
        }
        TextKey::ChecksumsNotForDir => {
            "Checksums can only be computed for individual files, not folders."
        }
        TextKey::ChecksumsCopiedNotice => "Checksums copied to clipboard.",
        TextKey::AboutLicense => "License: MIT OR Apache-2.0 — 100% Pure Rust, Zero FFI",
        TextKey::PhaseInspecting => "Inspecting properties...",
        TextKey::PhaseComputingChecksums => "Computing CRC32 / SHA-256 / BLAKE2b...",
        TextKey::LabelExcludePatterns => "Files to exclude (semicolon-separated globs):",
        TextKey::HintExcludePatterns => "Example: *.tmp;*.log;node_modules/*",
        TextKey::OptStoreFullPaths => "Store full paths",
        TextKey::OptGenerateBackupName => "Generate archive name by mask (YYYYMMDD-HHMMSS)",
        TextKey::HintBackupName => "Appends the current timestamp before the archive extension.",
        TextKey::OptSetArchiveTimeLatest => "Set archive time to latest file",
        TextKey::HintTimeTab => {
            "Controls modification timestamps stored in and applied to the archive."
        }
        TextKey::LabelProfileName => "Profile name",
        TextKey::BtnSaveProfile => "Save profile",
        TextKey::LabelSavedProfiles => "Saved profiles",
        TextKey::LabelQuickFolders => "Quick destination folders:",
        TextKey::QuickFolderCurrent => "Current",
        TextKey::QuickFolderParent => "Parent",
        TextKey::QuickFolderHome => "Home",
        TextKey::MenuOpenArchive => "Open archive",
        TextKey::MenuChangeFolder => "Go to parent folder",
        TextKey::MenuCopyPaths => "Copy selected paths",
        TextKey::MenuExit => "Exit",
        TextKey::MenuConvertArchive => "Convert archive to ZIP/TAR.GZ...",
        TextKey::MenuBenchmark => "Benchmark (pure Rust)",
        TextKey::MenuGenerateReport => "Generate report",
        TextKey::MenuAddFavorite => "Add current folder to Favorites",
        TextKey::MenuOrganizeFavorites => "Clear all Favorites",
        TextKey::MenuNoFavorites => "(No favorites yet)",
        TextKey::MenuSettings => "Settings...",
        TextKey::MenuShowToolbarLabels => "Show/Hide toolbar labels",
        TextKey::MenuShowFolderTree => "Show/Hide folder tree",
        TextKey::MenuKeyboardShortcuts => "Keyboard shortcuts",
        TextKey::MenuAbout => "About Diriangen Archiver",
        TextKey::CtxAddToArchive => "Add to archive...",
        TextKey::CtxCompressAndEmail => "Compress and email...",
        TextKey::CtxExtractFiles => "Extract files...",
        TextKey::CtxExtractHere => "Extract here",
        TextKey::SettingsDialogTitle => "Settings",
        TextKey::LabelLanguage => "Interface language",
        TextKey::LabelDefaultFormat => "Default archive format",
        TextKey::LabelDefaultLevel => "Default compression level",
        TextKey::LabelSecurityLimits => "Security limits (anti Zip-Bomb)",
        TextKey::LabelMaxEntryMb => "Max entry size (MiB)",
        TextKey::LabelMaxTotalMb => "Max total size (MiB)",
        TextKey::LabelMaxRatio => "Max compression ratio",
        TextKey::BtnSaveSettings => "Save",
        TextKey::SettingsSavedNotice => "Settings saved to config.toml.",
        TextKey::WizardTitle => "Diriangen Wizard",
        TextKey::WizardStep1Prompt => "What do you want to do?",
        TextKey::WizardUnpack => "Unpack an archive",
        TextKey::WizardCreate => "Create a new archive",
        TextKey::WizardAddExisting => "Add files to an existing archive",
        TextKey::BtnBack => "< Back",
        TextKey::BtnNext => "Next >",
        TextKey::BtnFinish => "Finish",
        TextKey::ShortcutsDialogTitle => "Keyboard Shortcuts",
        TextKey::BenchmarkTitle => "Compression Benchmark (Pure Rust)",
        TextKey::ReportTitle => "Archive / Directory Report",
        TextKey::DropOverlayTitle => "Drop files here",
        TextKey::DropHintDisk => "Archives open in the browser; other items open the Add dialog",
        TextKey::DropHintArchive => "Dropped items will be added to the current archive",
        TextKey::AddressPlaceholder => "Type a path and press Enter",
        TextKey::AddressHistoryEmpty => "No history yet",
        TextKey::ErrPathNotFound => "Path not found or not accessible",
        TextKey::FolderTreeTitle => "Folders",
        TextKey::FolderTreeLoading => "Loading…",
    }
}

fn es(key: TextKey) -> &'static str {
    match key {
        TextKey::MenuFile => "Archivo",
        TextKey::MenuCommands => "Órdenes",
        TextKey::MenuTools => "Herramientas",
        TextKey::MenuFavorites => "Favoritos",
        TextKey::MenuOptions => "Opciones",
        TextKey::MenuHelp => "Ayuda",
        TextKey::ActionAdd => "Añadir",
        TextKey::ActionExtractTo => "Extraer en",
        TextKey::ActionTest => "Comprobar",
        TextKey::ActionView => "Ver",
        TextKey::ActionDelete => "Eliminar",
        TextKey::ActionFind => "Buscar",
        TextKey::ActionWizard => "Asistente",
        TextKey::ActionInfo => "Info",
        TextKey::ActionRepair => "Reparar",
        TextKey::ColName => "Nombre",
        TextKey::ColSize => "Tamaño",
        TextKey::ColType => "Tipo",
        TextKey::ColModified => "Modificado",
        TextKey::AboutTitle => "Diriangen Archiver — Archivador OpenSource",
        TextKey::AboutSubtitle => "v0.1.0 — Escrito 100% en Rust puro",
        TextKey::BtnClose => "Cerrar",
        TextKey::ProgressPreparing => "Preparando...",
        TextKey::ProgressCancelling => "Cancelando operación...",
        TextKey::ProgressWorking => "Procesando...",
        TextKey::ProgressEntries => "Entradas",
        TextKey::ProgressSpeed => "Velocidad",
        TextKey::ProgressElapsed => "Transcurrido",
        TextKey::ProgressEta => "Restante",
        TextKey::BtnCancel => "Cancelar",
        TextKey::BtnCancelling => "Cancelando...",
        TextKey::AddDialogTitle => "Nombre de archivo y parámetros",
        TextKey::TabGeneral => "General",
        TextKey::TabAdvanced => "Avanzado",
        TextKey::TabOptions => "Opciones",
        TextKey::TabFiles => "Ficheros",
        TextKey::TabBackup => "Copia seguridad",
        TextKey::TabTime => "Fecha/Hora",
        TextKey::TabComment => "Comentario",
        TextKey::LabelArchiveName => "Nombre del archivo",
        TextKey::BtnBrowse => "Examinar...",
        TextKey::LabelDefaultProfile => "Perfil predeterminado",
        TextKey::BtnProfiles => "Perfiles...",
        TextKey::LabelUpdateMode => "Modo de actualización",
        TextKey::LabelArchiveFormat => "Formato de archivo",
        TextKey::LabelCompressionMethod => "Método de compresión",
        TextKey::LabelDictionarySize => "Tamaño del diccionario",
        TextKey::LabelSplitVolumes => "Partir en volúmenes, tamaño",
        TextKey::LabelArchivingOptions => "Opciones de compresión",
        TextKey::OptDeleteAfter => "Eliminar ficheros tras comprimir",
        TextKey::OptCreateSolid => "Crear archivo sólido",
        TextKey::OptAddRecovery => "Añadir registro de recuperación",
        TextKey::OptTestArchived => "Comprobar ficheros comprimidos",
        TextKey::OptLockArchive => "Bloquear el archivo",
        TextKey::BtnSetPassword => "Establecer contraseña...",
        TextKey::BtnOk => "Aceptar",
        TextKey::BtnHelp => "Ayuda",
        TextKey::UpdateAddAndReplace => "Añadir y reemplazar ficheros",
        TextKey::UpdateAddAndUpdate => "Añadir y actualizar ficheros",
        TextKey::UpdateFreshenExisting => "Refrescar solo ficheros existentes",
        TextKey::UpdateUpdateExisting => "Actualizar solo ficheros existentes",
        TextKey::LevelStore => "No comprimir (0)",
        TextKey::LevelFastest => "Más rápida (1)",
        TextKey::LevelFast => "Rápida (3)",
        TextKey::LevelNormal => "Normal (6)",
        TextKey::LevelGood => "Buena (7)",
        TextKey::LevelBest => "La mejor (9)",
        TextKey::SplitNone => "Sin dividir (archivo único)",
        TextKey::ErrNoSelection => "Selecciona al menos un archivo o carpeta para comprimir.",
        TextKey::ErrEmptyArchivePath => "La ruta del archivo destino no puede estar vacía.",
        TextKey::ErrTargetIsDir => "El destino apunta a una carpeta. Indica un nombre de archivo.",
        TextKey::ErrParentReadOnly => "La carpeta destino es de solo lectura.",
        TextKey::ErrMissingSource => "Uno o más elementos seleccionados ya no existen.",
        TextKey::NoticeSplitEnabled => {
            "El archivo se dividirá en volúmenes del tamaño seleccionado."
        }
        TextKey::NoticeSolidEnabled => "Compresión en bloque sólido activada (7z).",
        TextKey::NoticeRecoveryEnabled => {
            "Se generará un registro de recuperación Reed-Solomon junto al archivo."
        }
        TextKey::NoticeLockEnabled => "El archivo quedará bloqueado contra modificaciones.",
        TextKey::NoticeHelpAdd => {
            "Configure el nombre, formato y nivel de compresión en General.\nAvanzado ajusta códecs 7z, diccionario y bloques sólidos; Opciones controla verificación, recuperación y bloqueo; Archivos, Respaldo, Hora y Comentario completan el resto."
        }
        TextKey::PasswordDialogTitle => "Contraseña del archivo",
        TextKey::LabelPassword => "Contraseña",
        TextKey::LabelConfirmPassword => "Confirmar contraseña",
        TextKey::BtnClearPassword => "Borrar contraseña",
        TextKey::OptEncryptFilenames => "Cifrar nombres de archivo (cabeceras)",
        TextKey::NoticePasswordSet => {
            "Contraseña establecida: se aplicará cifrado AES-256 (7z / ZIP)."
        }
        TextKey::ErrPasswordMismatch => "Las contraseñas no coinciden.",
        TextKey::ErrPasswordEmpty => "La contraseña no puede estar vacía.",
        TextKey::ErrPasswordUnsupportedFormat => {
            "El cifrado con contraseña solo es compatible con archivos 7z y ZIP."
        }
        TextKey::LabelRecoveryPercent => "Registro de recuperación (% paridad)",
        TextKey::LabelSevenZCodec => "Método de compresión 7z",
        TextKey::CodecLzma2 => "LZMA2",
        TextKey::CodecLzma => "LZMA",
        TextKey::CodecDeltaLzma2 => "Delta + LZMA2",
        TextKey::CodecBcjX86Lzma2 => "BCJ x86 + LZMA2",
        TextKey::CodecDeflate => "Deflate",
        TextKey::CodecStore => "Sin compresión (Store)",
        TextKey::HintAdvancedTab => {
            "El diccionario y el códec aplican a archivos 7z; los bloques sólidos comprimen mejor muchos archivos pequeños."
        }
        TextKey::HintOptionsTab => {
            "Los registros de recuperación guardan paridad Reed-Solomon en un archivo .diriangen-recovery y habilitan Reparar."
        }
        TextKey::PhaseRepairingArchive => "Reparando archivo...",
        TextKey::RepairDialogTitle => "Reparar archivo",
        TextKey::ErrSelectArchiveToRepair => "Seleccione primero un archivo para reparar.",
        TextKey::PasswordPromptOpen => {
            "Este archivo está cifrado. Introduzca su contraseña para abrirlo."
        }
        TextKey::PasswordPromptExtract => {
            "Este archivo está cifrado. Introduzca su contraseña para extraer su contenido."
        }
        TextKey::PasswordPromptTest => {
            "Este archivo está cifrado. Introduzca su contraseña para comprobar su integridad."
        }
        TextKey::LabelArchiveComment => "Comentario del archivo (incrustado en cabecera ZIP)",
        TextKey::HintArchiveComment => {
            "Texto opcional almacenado dentro de archivos compatibles y visible en el inspector Info."
        }
        TextKey::StatusCancelled => "Operación cancelada",
        TextKey::StatusSelectItemsFirst => {
            "Selecciona al menos un archivo o carpeta para comprimir"
        }
        TextKey::PhaseCreatingArchive => "Creando archivo...",
        TextKey::PhaseExtractingArchive => "Extrayendo archivo...",
        TextKey::PhaseTestingArchive => "Comprobando archivo...",
        TextKey::PhaseTestingArchives => "Comprobando archivos...",
        TextKey::PhaseDeletingSources => "Eliminando ficheros origen...",
        TextKey::TestReportTitle => "Informe de comprobación de integridad",
        TextKey::TestStatusOk => "CORRECTO",
        TextKey::TestStatusFailed => "CON ERRORES",
        TextKey::TestLabelFormat => "Formato",
        TextKey::TestLabelEntries => "Entradas",
        TextKey::TestLabelBytes => "Verificados",
        TextKey::TestLabelDuration => "Duración",
        TextKey::TestLabelIssues => "Incidencias detectadas",
        TextKey::TestNoIssues => {
            "Todas las entradas superaron las comprobaciones de integridad y seguridad."
        }
        TextKey::TestCopiedNotice => "Registro copiado al portapapeles.",
        TextKey::BtnCopyLog => "Copiar registro",
        TextKey::ErrSelectArchiveToTest => {
            "Selecciona uno o más archivos comprimidos para comprobar."
        }
        TextKey::ExtractDialogTitle => "Ruta de extracción y opciones",
        TextKey::LabelDestPath => "Ruta de destino",
        TextKey::LabelRecentPaths => "Rutas recientes",
        TextKey::LabelOverwriteMode => "Modo de sobrescritura",
        TextKey::OverwriteAskOrAll => "Sobrescribir todos sin preguntar",
        TextKey::OverwriteSkipExisting => "Omitir ficheros existentes",
        TextKey::OverwriteRenameAuto => "Renombrar automáticamente",
        TextKey::OverwriteUpdateNewer => "Extraer y actualizar solo más nuevos",
        TextKey::OverwriteFailOnConflict => "Abortar si el destino ya existe",
        TextKey::OptExtractToSubdir => "Extraer en subcarpeta con el nombre del archivo",
        TextKey::OptPreserveMtime => "Conservar fecha de modificación",
        TextKey::OptPreservePermissions => "Conservar permisos seguros",
        TextKey::OptKeepBrokenFiles => "Mantener ficheros dañados",
        TextKey::ErrEmptyDestPath => "La ruta de destino no puede estar vacía.",
        TextKey::ErrDestIsFile => {
            "La ruta de destino apunta a un archivo existente, no a una carpeta."
        }
        TextKey::ErrSelectArchiveFirst => {
            "Selecciona un archivo comprimido compatible para extraer."
        }
        TextKey::NoticeBrokenFilesWarning => {
            "Aviso: mantener ficheros dañados puede dejar datos incompletos o corruptos en disco."
        }
        TextKey::TypeSystemFolder => "Carpeta del sistema",
        TextKey::TypeFileFolder => "Carpeta de archivos",
        TextKey::TypeRarArchive => "Archivo WinRAR",
        TextKey::TypeZipArchive => "Archivo ZIP",
        TextKey::TypeSevenZArchive => "Archivo 7z",
        TextKey::TypeCompressedArchive => "Archivo comprimido",
        TextKey::TypeConfigFile => "Configuración",
        TextKey::TypeGenericFile => "Archivo",
        TextKey::ColPacked => "Comprimido",
        TextKey::ColCrc32 => "CRC32",
        TextKey::PhaseLoadingPreview => "Cargando vista previa...",
        TextKey::ViewTitle => "Visor de archivos",
        TextKey::ViewModeText => "Texto (UTF-8)",
        TextKey::ViewModeHex => "Hexadecimal",
        TextKey::ViewSearchPlaceholder => "Buscar texto...",
        TextKey::FindNamePlaceholder => "*.txt, informe*, ...",
        TextKey::ViewNoMatches => "Sin coincidencias",
        TextKey::ViewPrev => "Anterior",
        TextKey::ViewNext => "Siguiente",
        TextKey::ViewCopy => "Copiar",
        TextKey::ViewClose => "Cerrar",
        TextKey::ViewEmptyFile => "(Archivo vacío — 0 bytes)",
        TextKey::ViewCopiedNotice => "Contenido copiado al portapapeles.",
        TextKey::ErrSelectFileToView => "Selecciona un archivo regular para ver.",
        TextKey::DeleteDialogTitle => "Confirmar eliminación",
        TextKey::DeleteArchiveDialogTitle => "Eliminar entradas del archivo",
        TextKey::OptDeletePermanent => "Eliminar permanentemente (sin pasar por la Papelera)",
        TextKey::NoticeDeleteTrash => "Los elementos seleccionados se enviarán a la Papelera.",
        TextKey::NoticeDeletePermanentWarning => {
            "Aviso: ¡el borrado permanente no se puede deshacer! No se seguirán enlaces simbólicos."
        }
        TextKey::NoticeDeleteArchiveWarning => {
            "Aviso: esta operación reescribirá el archivo comprimido omitiendo las entradas seleccionadas."
        }
        TextKey::PhaseDeletingItems => "Eliminando elementos...",
        TextKey::BtnDeleteConfirm => "Eliminar",
        TextKey::ErrSelectItemsToDelete => {
            "Selecciona al menos un archivo o carpeta para eliminar."
        }
        TextKey::ErrArchiveReadOnly => {
            "Este formato de archivo no admite eliminar entradas internas."
        }
        TextKey::ColLocation => "Ubicación",
        TextKey::FindDialogTitle => "Buscar archivos",
        TextKey::LabelFindRoot => "Dónde buscar",
        TextKey::LabelFindNamePattern => "Nombres de archivo a buscar",
        TextKey::LabelFindMatchMode => "Modo de coincidencia",
        TextKey::FindModeGlob => "Comodines (*, ?)",
        TextKey::FindModeSubstring => "Contiene texto",
        TextKey::FindModeRegex => "Expresión regular",
        TextKey::OptFindCaseSensitive => "Distinguir mayúsculas/minúsculas",
        TextKey::OptFindInArchives => "Buscar dentro de archivos comprimidos",
        TextKey::LabelFindContent => "Texto dentro de los archivos (opcional)",
        TextKey::LabelFindMinBytes => "Tamaño mínimo (bytes)",
        TextKey::LabelFindMaxBytes => "Tamaño máximo (bytes)",
        TextKey::ErrFindEmptyRoot => "La carpeta de búsqueda no puede estar vacía.",
        TextKey::ErrFindRootNotDir => "La ruta de búsqueda debe ser una carpeta existente.",
        TextKey::ErrFindInvalidSize => "El filtro de tamaño debe ser un entero positivo válido.",
        TextKey::ErrFindSizeRange => "El tamaño mínimo no puede ser mayor que el máximo.",
        TextKey::BtnFindStart => "Buscar",
        TextKey::InfoDialogTitle => "Propiedades e Información",
        TextKey::TabInfoGeneral => "General",
        TextKey::TabInfoChecksums => "Sumas de verificación",
        TextKey::TabInfoAbout => "Acerca de Diriangen Archiver",
        TextKey::LabelPath => "Ruta",
        TextKey::LabelPermissions => "Permisos",
        TextKey::LabelCreated => "Creado",
        TextKey::LabelCompressionRatio => "Tasa (comprimido / original)",
        TextKey::LabelMethods => "Métodos de compresión",
        TextKey::LabelAnomalies => "Anomalías detectadas",
        TextKey::LabelNoAnomalies => "Sin anomalías estructurales ni de portabilidad.",
        TextKey::LabelComment => "Comentario",
        TextKey::BtnComputeChecksums => "Calcular hashes",
        TextKey::ChecksumsHint => {
            "Calcula CRC32, SHA-256 y BLAKE2b bajo demanda en streaming 100% Rust puro."
        }
        TextKey::ChecksumsNotForDir => {
            "Las sumas de verificación solo pueden calcularse sobre archivos individuales, no carpetas."
        }
        TextKey::ChecksumsCopiedNotice => "Hashes copiados al portapapeles.",
        TextKey::AboutLicense => "Licencia: MIT OR Apache-2.0 — 100% Rust puro, cero FFI",
        TextKey::PhaseInspecting => "Inspeccionando propiedades...",
        TextKey::PhaseComputingChecksums => "Calculando CRC32 / SHA-256 / BLAKE2b...",
        TextKey::LabelExcludePatterns => {
            "Archivos a excluir (patrones separados por punto y coma):"
        }
        TextKey::HintExcludePatterns => "Ejemplo: *.tmp;*.log;node_modules/*",
        TextKey::OptStoreFullPaths => "Guardar rutas completas",
        TextKey::OptGenerateBackupName => "Generar nombre con marca de tiempo (YYYYMMDD-HHMMSS)",
        TextKey::HintBackupName => {
            "Añade la fecha y hora actual antes de la extensión del archivo."
        }
        TextKey::OptSetArchiveTimeLatest => "Ajustar fecha del archivo al fichero más reciente",
        TextKey::HintTimeTab => {
            "Controla las fechas de modificación guardadas y aplicadas al archivo."
        }
        TextKey::LabelProfileName => "Nombre del perfil",
        TextKey::BtnSaveProfile => "Guardar perfil",
        TextKey::LabelSavedProfiles => "Perfiles guardados",
        TextKey::LabelQuickFolders => "Carpetas destino rápidas:",
        TextKey::QuickFolderCurrent => "Actual",
        TextKey::QuickFolderParent => "Superior",
        TextKey::QuickFolderHome => "Inicio",
        TextKey::MenuOpenArchive => "Abrir archivo comprimido",
        TextKey::MenuChangeFolder => "Subir a carpeta superior",
        TextKey::MenuCopyPaths => "Copiar rutas seleccionadas",
        TextKey::MenuExit => "Salir",
        TextKey::MenuConvertArchive => "Convertir archivo a ZIP/TAR.GZ...",
        TextKey::MenuBenchmark => "Prueba de velocidad (Rust puro)",
        TextKey::MenuGenerateReport => "Generar informe",
        TextKey::MenuAddFavorite => "Añadir carpeta actual a Favoritos",
        TextKey::MenuOrganizeFavorites => "Limpiar Favoritos",
        TextKey::MenuNoFavorites => "(Sin favoritos aún)",
        TextKey::MenuSettings => "Configuración...",
        TextKey::MenuShowToolbarLabels => "Mostrar/Ocultar etiquetas de barra",
        TextKey::MenuShowFolderTree => "Mostrar/Ocultar árbol de carpetas",
        TextKey::MenuKeyboardShortcuts => "Atajos de teclado",
        TextKey::MenuAbout => "Acerca de Diriangen Archiver",
        TextKey::CtxAddToArchive => "Añadir al archivo...",
        TextKey::CtxCompressAndEmail => "Comprimir y enviar por correo...",
        TextKey::CtxExtractFiles => "Extraer ficheros...",
        TextKey::CtxExtractHere => "Extraer aquí",
        TextKey::SettingsDialogTitle => "Configuración",
        TextKey::LabelLanguage => "Idioma de la interfaz",
        TextKey::LabelDefaultFormat => "Formato de archivo por defecto",
        TextKey::LabelDefaultLevel => "Nivel de compresión por defecto",
        TextKey::LabelSecurityLimits => "Límites de seguridad (anti Zip-Bomb)",
        TextKey::LabelMaxEntryMb => "Tamaño máx. por entrada (MiB)",
        TextKey::LabelMaxTotalMb => "Tamaño total máx. (MiB)",
        TextKey::LabelMaxRatio => "Ratio máximo de compresión",
        TextKey::BtnSaveSettings => "Guardar",
        TextKey::SettingsSavedNotice => "Configuración guardada en config.toml.",
        TextKey::WizardTitle => "Asistente de Diriangen",
        TextKey::WizardStep1Prompt => "¿Qué deseas hacer?",
        TextKey::WizardUnpack => "Extraer un archivo comprimido",
        TextKey::WizardCreate => "Crear un nuevo archivo comprimido",
        TextKey::WizardAddExisting => "Añadir archivos a un archivo existente",
        TextKey::BtnBack => "< Atrás",
        TextKey::BtnNext => "Siguiente >",
        TextKey::BtnFinish => "Finalizar",
        TextKey::ShortcutsDialogTitle => "Atajos de teclado",
        TextKey::BenchmarkTitle => "Prueba de velocidad (Rust puro)",
        TextKey::ReportTitle => "Informe de archivo / carpeta",
        TextKey::DropOverlayTitle => "Suelte los archivos aquí",
        TextKey::DropHintDisk => {
            "Los archivos comprimidos se abren en el explorador; los demás elementos abren el diálogo Añadir"
        }
        TextKey::DropHintArchive => {
            "Los elementos soltados se añadirán al archivo comprimido actual"
        }
        TextKey::AddressPlaceholder => "Escriba una ruta y pulse Intro",
        TextKey::AddressHistoryEmpty => "Sin historial todavía",
        TextKey::ErrPathNotFound => "Ruta no encontrada o inaccesible",
        TextKey::FolderTreeTitle => "Carpetas",
        TextKey::FolderTreeLoading => "Cargando…",
    }
}

pub fn status_total(locale: Locale, total_bytes: u64, total_files: usize) -> String {
    let bytes = format_size_with_commas(total_bytes);
    match locale {
        Locale::En => format!("Total {bytes} bytes in {total_files} files"),
        Locale::Es => format!("Total {bytes} bytes en {total_files} ficheros"),
    }
}

pub fn status_selected_and_total(
    locale: Locale,
    sel_bytes: u64,
    sel_count: usize,
    total_bytes: u64,
    total_files: usize,
) -> String {
    let sel_b = format_size_with_commas(sel_bytes);
    let tot_b = format_size_with_commas(total_bytes);
    match locale {
        Locale::En => format!(
            "Selected {sel_b} bytes in {sel_count} items | Total {tot_b} bytes in {total_files} files"
        ),
        Locale::Es => format!(
            "Seleccionados {sel_b} bytes en {sel_count} elementos | Total {tot_b} bytes en {total_files} ficheros"
        ),
    }
}

pub fn overwrite_warning(locale: Locale, file_name: &str) -> String {
    match locale {
        Locale::En => format!("Warning: '{file_name}' already exists and will be overwritten."),
        Locale::Es => format!("Aviso: '{file_name}' ya existe y será sobrescrito."),
    }
}

pub fn creating_title(locale: Locale, format_name: &str) -> String {
    match locale {
        Locale::En => format!("Creating {format_name}"),
        Locale::Es => format!("Creando {format_name}"),
    }
}

pub fn created_note(
    locale: Locale,
    archive_name: &str,
    verified_entries: Option<usize>,
    deleted_sources: usize,
) -> String {
    match locale {
        Locale::En => {
            let mut note = format!("Created '{archive_name}'");
            if let Some(count) = verified_entries {
                note.push_str(&format!(" (verified {count} entries)"));
            }
            if deleted_sources > 0 {
                note.push_str(&format!(", deleted {deleted_sources} source(s)"));
            }
            note
        }
        Locale::Es => {
            let mut note = format!("Creado '{archive_name}'");
            if let Some(count) = verified_entries {
                note.push_str(&format!(" ({count} entradas verificadas)"));
            }
            if deleted_sources > 0 {
                note.push_str(&format!(", {deleted_sources} origen(es) eliminado(s)"));
            }
            note
        }
    }
}

pub fn extracting_title(locale: Locale, archive_name: &str) -> String {
    match locale {
        Locale::En => format!("Extracting {archive_name}"),
        Locale::Es => format!("Extrayendo {archive_name}"),
    }
}

pub fn extracted_note(
    locale: Locale,
    archive_name: &str,
    files: usize,
    skipped: usize,
    renamed: usize,
) -> String {
    match locale {
        Locale::En => {
            let mut note = format!("Extracted '{archive_name}' ({files} files");
            if skipped > 0 {
                note.push_str(&format!(", {skipped} skipped"));
            }
            if renamed > 0 {
                note.push_str(&format!(", {renamed} renamed"));
            }
            note.push(')');
            note
        }
        Locale::Es => {
            let mut note = format!("Extraído '{archive_name}' ({files} ficheros");
            if skipped > 0 {
                note.push_str(&format!(", {skipped} omitidos"));
            }
            if renamed > 0 {
                note.push_str(&format!(", {renamed} renombrados"));
            }
            note.push(')');
            note
        }
    }
}

pub fn extract_failed_note(locale: Locale, err: &DiriangenError) -> String {
    let msg = format_core_error(locale, err);
    match locale {
        Locale::En => format!("Extraction failed: {msg}"),
        Locale::Es => format!("Error al extraer: {msg}"),
    }
}

pub fn testing_title(locale: Locale, count: usize) -> String {
    match locale {
        Locale::En => {
            if count == 1 {
                "Testing archive".to_string()
            } else {
                format!("Testing {count} archives")
            }
        }
        Locale::Es => {
            if count == 1 {
                "Comprobando archivo".to_string()
            } else {
                format!("Comprobando {count} archivos")
            }
        }
    }
}

pub fn test_summary_note(
    locale: Locale,
    ok_count: usize,
    failed_count: usize,
    entries: usize,
) -> String {
    match locale {
        Locale::En => {
            if failed_count == 0 {
                format!("Test OK: {ok_count} archive(s), {entries} entries verified")
            } else {
                format!(
                    "Test finished: {ok_count} OK, {failed_count} failed ({entries} entries checked)"
                )
            }
        }
        Locale::Es => {
            if failed_count == 0 {
                format!(
                    "Comprobación correcta: {ok_count} archivo(s), {entries} entradas verificadas"
                )
            } else {
                format!(
                    "Comprobación finalizada: {ok_count} correctos, {failed_count} con errores ({entries} entradas)"
                )
            }
        }
    }
}

pub fn test_failed_note(locale: Locale, err: &DiriangenError) -> String {
    let msg = format_core_error(locale, err);
    match locale {
        Locale::En => format!("Test failed: {msg}"),
        Locale::Es => format!("Error al comprobar: {msg}"),
    }
}

pub fn repair_success_note(locale: Locale, report: &diriangen_core::RepairReport) -> String {
    let rebuilt = report
        .rebuilt_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| report.rebuilt_path.display().to_string());
    match locale {
        Locale::En => format!(
            "Repaired '{}' -> '{rebuilt}' ({} block(s), {} shard(s) rebuilt, {} bytes, checksum verified: {})",
            report
                .source_archive
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| report.source_archive.display().to_string()),
            report.repaired_blocks,
            report.repaired_shards,
            format_size_with_commas(report.original_len),
            report.checksum_verified
        ),
        Locale::Es => format!(
            "Reparado '{}' -> '{rebuilt}' ({} bloque(s), {} fragmento(s) reconstruido(s), {} bytes, suma verificada: {})",
            report
                .source_archive
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| report.source_archive.display().to_string()),
            report.repaired_blocks,
            report.repaired_shards,
            format_size_with_commas(report.original_len),
            report.checksum_verified
        ),
    }
}

pub fn repair_failed_note(locale: Locale, err: &DiriangenError) -> String {
    let msg = format_core_error(locale, err);
    match locale {
        Locale::En => format!("Repair failed: {msg}"),
        Locale::Es => format!("Error al reparar: {msg}"),
    }
}

pub fn archive_failed_note_core(locale: Locale, err: &DiriangenError) -> String {
    let msg = format_core_error(locale, err);
    match locale {
        Locale::En => format!("Archive failed: {msg}"),
        Locale::Es => format!("Error al archivar: {msg}"),
    }
}

/// Exhaustively formats every `DiriangenError` variant in the active UI language.
pub fn format_core_error(locale: Locale, err: &DiriangenError) -> String {
    match err {
        DiriangenError::Io { path, source } => match locale {
            Locale::En => format!("I/O error accessing '{}': {source}", path.display()),
            Locale::Es => format!("Error de E/S al acceder a '{}': {source}", path.display()),
        },
        DiriangenError::NotFound(path) => match locale {
            Locale::En => format!("Path does not exist: '{}'", path.display()),
            Locale::Es => format!("La ruta no existe: '{}'", path.display()),
        },
        DiriangenError::NotADirectory(path) => match locale {
            Locale::En => format!("Path is not a folder: '{}'", path.display()),
            Locale::Es => format!("La ruta no es una carpeta: '{}'", path.display()),
        },
        DiriangenError::UnsupportedFormat(path) => match locale {
            Locale::En => format!("Unsupported archive format: '{}'", path.display()),
            Locale::Es => format!("Formato de archivo no soportado: '{}'", path.display()),
        },
        DiriangenError::WriteUnsupportedFormat(fmt) => match locale {
            Locale::En => format!("Creating archives is not supported for format: {fmt}"),
            Locale::Es => format!("No se soporta crear archivos en formato: {fmt}"),
        },
        DiriangenError::SingleFileFormatRequiresOneFile(fmt) => match locale {
            Locale::En => format!("Format {fmt} only supports compressing a single regular file"),
            Locale::Es => {
                format!("El formato {fmt} solo admite comprimir un único archivo regular")
            }
        },
        DiriangenError::PathTraversal(entry) => match locale {
            Locale::En => format!("Unsafe path traversal blocked in entry: '{entry}'"),
            Locale::Es => format!("Ruta maliciosa (path traversal) bloqueada en: '{entry}'"),
        },
        DiriangenError::SymlinkEscape(entry) => match locale {
            Locale::En => format!("Unsafe symlink entry rejected: '{entry}'"),
            Locale::Es => format!("Enlace simbólico inseguro rechazado: '{entry}'"),
        },
        DiriangenError::ZipBombLimitExceeded { limit, actual } => match locale {
            Locale::En => format!(
                "Decompression exceeded safety limit ({} > {} bytes)",
                format_size_with_commas(*actual),
                format_size_with_commas(*limit)
            ),
            Locale::Es => format!(
                "La descompresión superó el límite de seguridad ({} > {} bytes)",
                format_size_with_commas(*actual),
                format_size_with_commas(*limit)
            ),
        },
        DiriangenError::CompressionRatioExceeded {
            max_ratio,
            actual_ratio,
        } => match locale {
            Locale::En => format!(
                "Compression ratio exceeded safety limit ({actual_ratio}:1 > {max_ratio}:1)"
            ),
            Locale::Es => format!(
                "La tasa de compresión superó el límite de seguridad ({actual_ratio}:1 > {max_ratio}:1)"
            ),
        },
        DiriangenError::Cancelled => t(locale, TextKey::StatusCancelled).to_string(),
        DiriangenError::ConflictExists(path) => match locale {
            Locale::En => format!("Destination file already exists: '{}'", path.display()),
            Locale::Es => format!("El archivo de destino ya existe: '{}'", path.display()),
        },
        DiriangenError::CorruptArchive(detail) => match locale {
            Locale::En => format!("Corrupt or invalid archive: {detail}"),
            Locale::Es => format!("Archivo comprimido corrupto o inválido: {detail}"),
        },
        DiriangenError::PasswordRequired(path) => match locale {
            Locale::En => format!(
                "Password required for encrypted archive: '{}'",
                path.display()
            ),
            Locale::Es => format!(
                "Se requiere contraseña para el archivo cifrado: '{}'",
                path.display()
            ),
        },
        DiriangenError::InvalidPassword(path) => match locale {
            Locale::En => format!("Invalid password for archive: '{}'", path.display()),
            Locale::Es => format!(
                "Contraseña incorrecta para el archivo: '{}'",
                path.display()
            ),
        },
        DiriangenError::LockedArchive(path) => match locale {
            Locale::En => format!(
                "Archive is locked and cannot be modified: '{}'",
                path.display()
            ),
            Locale::Es => format!(
                "El archivo está bloqueado y no puede modificarse: '{}'",
                path.display()
            ),
        },
        DiriangenError::EncryptionUnsupportedFormat(fmt) => match locale {
            Locale::En => format!("Encryption is not supported for format: {fmt}"),
            Locale::Es => format!("No se soporta cifrado para el formato: {fmt}"),
        },
        DiriangenError::Crypto(detail) => match locale {
            Locale::En => format!("Cryptographic operation failed: {detail}"),
            Locale::Es => format!("Falló la operación criptográfica: {detail}"),
        },
        DiriangenError::Recovery(detail) => match locale {
            Locale::En => format!("Recovery/repair failed: {detail}"),
            Locale::Es => format!("Falló la recuperación/reparación: {detail}"),
        },
    }
}

pub fn source_single(locale: Locale, name: &str) -> String {
    match locale {
        Locale::En => format!("Source: {name}"),
        Locale::Es => format!("Origen: {name}"),
    }
}

pub fn source_multiple(locale: Locale, count: usize) -> String {
    match locale {
        Locale::En => format!("Sources: {count} selected items"),
        Locale::Es => format!("Orígenes: {count} elementos seleccionados"),
    }
}

pub fn view_truncated_banner(
    locale: Locale,
    shown_bytes: usize,
    total_bytes: Option<u64>,
) -> String {
    let shown = format_size_with_commas(shown_bytes as u64);
    match (locale, total_bytes) {
        (Locale::En, Some(tot)) => format!(
            "Showing first {shown} bytes of {} bytes (bounded preview).",
            format_size_with_commas(tot)
        ),
        (Locale::En, None) => format!("Showing first {shown} bytes (bounded preview)."),
        (Locale::Es, Some(tot)) => format!(
            "Mostrando los primeros {shown} bytes de {} bytes (vista previa acotada).",
            format_size_with_commas(tot)
        ),
        (Locale::Es, None) => {
            format!("Mostrando los primeros {shown} bytes (vista previa acotada).")
        }
    }
}

pub fn view_match_status(locale: Locale, current: usize, total: usize) -> String {
    if total == 0 {
        return t(locale, TextKey::ViewNoMatches).to_string();
    }
    match locale {
        Locale::En => format!("Match {} of {total}", current.saturating_add(1)),
        Locale::Es => format!("Coincidencia {} de {total}", current.saturating_add(1)),
    }
}

pub fn view_hex_page_status(locale: Locale, page: usize, total_pages: usize) -> String {
    let cur = page.saturating_add(1);
    let tot = total_pages.max(1);
    match locale {
        Locale::En => format!("Page {cur} / {tot}"),
        Locale::Es => format!("Página {cur} / {tot}"),
    }
}

pub fn archive_opened_note(
    locale: Locale,
    archive_name: &str,
    format_name: &str,
    total_files: usize,
) -> String {
    match locale {
        Locale::En => format!("Opened '{archive_name}' ({format_name}, {total_files} files)"),
        Locale::Es => format!("Abierto '{archive_name}' ({format_name}, {total_files} ficheros)"),
    }
}

pub fn delete_summary_line(locale: Locale, files: usize, dirs: usize, total_bytes: u64) -> String {
    let bytes = format_size_with_commas(total_bytes);
    format!(
        "{} — {bytes} bytes",
        format_files_folders_count(locale, files, dirs)
    )
}

pub fn format_files_folders_count(locale: Locale, files: usize, dirs: usize) -> String {
    match locale {
        Locale::En => format!("{files} file(s), {dirs} folder(s)"),
        Locale::Es => format!("{files} fichero(s), {dirs} carpeta(s)"),
    }
}

pub fn format_archive_anomaly(locale: Locale, anomaly: &diriangen_core::ArchiveAnomaly) -> String {
    match (locale, anomaly) {
        (Locale::En, diriangen_core::ArchiveAnomaly::DuplicateEntry(p)) => {
            format!("Duplicate: {p}")
        }
        (Locale::Es, diriangen_core::ArchiveAnomaly::DuplicateEntry(p)) => {
            format!("Duplicado: {p}")
        }
        (Locale::En, diriangen_core::ArchiveAnomaly::NonPortableName(p)) => {
            format!("Non-portable: {p}")
        }
        (Locale::Es, diriangen_core::ArchiveAnomaly::NonPortableName(p)) => {
            format!("No portable: {p}")
        }
        (Locale::En, diriangen_core::ArchiveAnomaly::SymlinkEntry(p)) => format!("Symlink: {p}"),
        (Locale::Es, diriangen_core::ArchiveAnomaly::SymlinkEntry(p)) => {
            format!("Enlace simbólico: {p}")
        }
    }
}

pub fn shortcuts_dialog_body(locale: Locale) -> String {
    match locale {
        Locale::En => concat!(
            "Alt+A : Add\n",
            "Alt+E : Extract To\n",
            "Alt+T : Test\n",
            "Alt+V : View\n",
            "Alt+I : Info\n",
            "Alt+W : Wizard\n",
            "Alt+R : Repair\n",
            "F3    : Find\n",
            "F5    : Refresh\n",
            "Del   : Move to Trash\n",
            "Shift+Del : Permanent Delete\n",
            "Backspace : Parent Folder\n",
            "Enter : Open selected item\n",
            "Up / Down : Navigate table\n",
            "Ctrl+A : Select all",
        )
        .to_string(),
        Locale::Es => concat!(
            "Alt+A : Añadir\n",
            "Alt+E : Extraer en\n",
            "Alt+T : Comprobar\n",
            "Alt+V : Ver\n",
            "Alt+I : Información\n",
            "Alt+W : Asistente\n",
            "Alt+R : Reparar\n",
            "F3    : Buscar\n",
            "F5    : Actualizar\n",
            "Supr  : Enviar a la Papelera\n",
            "Shift+Supr : Borrado permanente\n",
            "Retroceso : Carpeta superior\n",
            "Enter : Abrir elemento seleccionado\n",
            "Arriba / Abajo : Navegar tabla\n",
            "Ctrl+A : Seleccionar todo",
        )
        .to_string(),
    }
}

pub fn delete_disk_result_note(
    locale: Locale,
    deleted_files: usize,
    deleted_dirs: usize,
    failures: usize,
    permanent: bool,
) -> String {
    match locale {
        Locale::En => {
            let mode = if permanent {
                "permanently deleted"
            } else {
                "moved to Trash"
            };
            if failures == 0 {
                format!("Deleted ({mode}): {deleted_files} file(s), {deleted_dirs} folder(s)")
            } else {
                format!(
                    "Deleted ({mode}): {deleted_files} file(s), {deleted_dirs} folder(s), {failures} failure(s)"
                )
            }
        }
        Locale::Es => {
            let mode = if permanent {
                "borrado permanente"
            } else {
                "enviados a Papelera"
            };
            if failures == 0 {
                format!(
                    "Eliminados ({mode}): {deleted_files} fichero(s), {deleted_dirs} carpeta(s)"
                )
            } else {
                format!(
                    "Eliminados ({mode}): {deleted_files} fichero(s), {deleted_dirs} carpeta(s), {failures} error(es)"
                )
            }
        }
    }
}

pub fn delete_archive_result_note(locale: Locale, archive_name: &str, removed: usize) -> String {
    match locale {
        Locale::En => format!("Removed {removed} entry(ies) from '{archive_name}'"),
        Locale::Es => format!("Eliminadas {removed} entrada(s) de '{archive_name}'"),
    }
}

pub fn delete_failed_note(locale: Locale, err: &DiriangenError) -> String {
    let msg = format_core_error(locale, err);
    match locale {
        Locale::En => format!("Delete failed: {msg}"),
        Locale::Es => format!("Error al eliminar: {msg}"),
    }
}

pub fn find_running_banner(locale: Locale, hits_count: usize) -> String {
    match locale {
        Locale::En => format!("Searching... ({hits_count} match(es) so far)"),
        Locale::Es => format!("Buscando... ({hits_count} coincidencia(s) hasta ahora)"),
    }
}

pub fn find_finished_note(
    locale: Locale,
    hits: usize,
    scanned_files: usize,
    scanned_archives: usize,
    warnings: usize,
) -> String {
    match locale {
        Locale::En => {
            if warnings == 0 {
                format!(
                    "Found {hits} match(es) (scanned {scanned_files} files, {scanned_archives} archives)"
                )
            } else {
                format!(
                    "Found {hits} match(es) ({scanned_files} files, {scanned_archives} archives, {warnings} warning(s))"
                )
            }
        }
        Locale::Es => {
            if warnings == 0 {
                format!(
                    "Encontradas {hits} coincidencia(s) ({scanned_files} ficheros, {scanned_archives} archivos)"
                )
            } else {
                format!(
                    "Encontradas {hits} coincidencia(s) ({scanned_files} ficheros, {scanned_archives} archivos, {warnings} aviso(s))"
                )
            }
        }
    }
}

pub fn find_failed_note(locale: Locale, err: &DiriangenError) -> String {
    let msg = format_core_error(locale, err);
    match locale {
        Locale::En => format!("Search failed: {msg}"),
        Locale::Es => format!("Error en la búsqueda: {msg}"),
    }
}

/// Returns the localized file type description for a `FileEntry` row.
pub fn entry_type_label(locale: Locale, entry: &FileEntry) -> String {
    match entry.kind {
        EntryKind::ParentDir => t(locale, TextKey::TypeSystemFolder).to_string(),
        EntryKind::Directory => t(locale, TextKey::TypeFileFolder).to_string(),
        EntryKind::Config => t(locale, TextKey::TypeConfigFile).to_string(),
        EntryKind::Archive => {
            let ext = entry
                .path
                .extension()
                .and_then(|e| e.to_str())
                .map(str::to_ascii_lowercase);
            match ext.as_deref() {
                Some("rar") => t(locale, TextKey::TypeRarArchive).to_string(),
                Some("zip") => t(locale, TextKey::TypeZipArchive).to_string(),
                Some("7z") => t(locale, TextKey::TypeSevenZArchive).to_string(),
                _ => t(locale, TextKey::TypeCompressedArchive).to_string(),
            }
        }
        EntryKind::File => {
            let ext = entry
                .path
                .extension()
                .and_then(|e| e.to_str())
                .map(str::to_ascii_uppercase)
                .filter(|s| !s.is_empty());
            match ext {
                Some(ext) => match locale {
                    Locale::En => format!("{ext} File"),
                    Locale::Es => format!("Archivo {ext}"),
                },
                None => t(locale, TextKey::TypeGenericFile).to_string(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn all_keys_have_non_empty_en_and_es_translations() {
        for &key in TextKey::ALL {
            assert!(!en(key).is_empty(), "missing EN text for {key:?}");
            assert!(!es(key).is_empty(), "missing ES text for {key:?}");
            assert!(!t(Locale::En, key).is_empty());
            assert!(!t(Locale::Es, key).is_empty());
        }
    }

    #[test]
    fn parses_system_language_tags_with_english_fallback() {
        assert_eq!(Locale::from_lang_tag("es_NI.UTF-8"), Locale::Es);
        assert_eq!(Locale::from_lang_tag("ES"), Locale::Es);
        assert_eq!(Locale::from_lang_tag("en_US.UTF-8"), Locale::En);
        assert_eq!(Locale::from_lang_tag("fr_FR.UTF-8"), Locale::En);
        assert_eq!(Locale::from_lang_tag(""), Locale::En);
    }

    #[test]
    fn entry_type_labels_are_localized_in_en_and_es() {
        let dir_entry = FileEntry {
            name: "docs".to_string(),
            path: PathBuf::from("docs"),
            kind: EntryKind::Directory,
            size: None,
            type_label: String::new(),
            modified: String::new(),
        };
        assert_eq!(entry_type_label(Locale::En, &dir_entry), "File Folder");
        assert_eq!(
            entry_type_label(Locale::Es, &dir_entry),
            "Carpeta de archivos"
        );

        let txt_entry = FileEntry {
            name: "readme.txt".to_string(),
            path: PathBuf::from("readme.txt"),
            kind: EntryKind::File,
            size: Some(10),
            type_label: String::new(),
            modified: String::new(),
        };
        assert_eq!(entry_type_label(Locale::En, &txt_entry), "TXT File");
        assert_eq!(entry_type_label(Locale::Es, &txt_entry), "Archivo TXT");

        let zip_entry = FileEntry {
            name: "backup.zip".to_string(),
            path: PathBuf::from("backup.zip"),
            kind: EntryKind::Archive,
            size: Some(10),
            type_label: String::new(),
            modified: String::new(),
        };
        assert_eq!(entry_type_label(Locale::En, &zip_entry), "ZIP archive");
        assert_eq!(entry_type_label(Locale::Es, &zip_entry), "Archivo ZIP");
    }

    #[test]
    fn formats_every_core_error_variant_in_en_and_es() {
        let samples = [
            DiriangenError::Io {
                path: PathBuf::from("a.txt"),
                source: std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied"),
            },
            DiriangenError::NotFound(PathBuf::from("missing")),
            DiriangenError::NotADirectory(PathBuf::from("file.txt")),
            DiriangenError::UnsupportedFormat(PathBuf::from("x.bin")),
            DiriangenError::WriteUnsupportedFormat("RAR".to_string()),
            DiriangenError::SingleFileFormatRequiresOneFile("GZ".to_string()),
            DiriangenError::PathTraversal("../evil".to_string()),
            DiriangenError::SymlinkEscape("link".to_string()),
            DiriangenError::ZipBombLimitExceeded {
                limit: 100,
                actual: 200,
            },
            DiriangenError::CompressionRatioExceeded {
                max_ratio: 1000,
                actual_ratio: 5000,
            },
            DiriangenError::Cancelled,
            DiriangenError::ConflictExists(PathBuf::from("dup.txt")),
            DiriangenError::CorruptArchive("bad crc".to_string()),
            DiriangenError::PasswordRequired(PathBuf::from("secret.7z")),
            DiriangenError::InvalidPassword(PathBuf::from("secret.7z")),
            DiriangenError::LockedArchive(PathBuf::from("locked.zip")),
            DiriangenError::EncryptionUnsupportedFormat("ZIP".to_string()),
            DiriangenError::Crypto("tampered".to_string()),
            DiriangenError::Recovery("damaged".to_string()),
        ];

        for err in &samples {
            let en_msg = format_core_error(Locale::En, err);
            let es_msg = format_core_error(Locale::Es, err);
            assert!(!en_msg.is_empty());
            assert!(!es_msg.is_empty());
            assert_ne!(en_msg, es_msg, "expected distinct EN/ES text for {err:?}");
        }
    }

    #[test]
    fn info_and_shortcuts_helpers_are_localized_in_en_and_es() {
        assert_eq!(
            format_files_folders_count(Locale::En, 3, 2),
            "3 file(s), 2 folder(s)"
        );
        assert_eq!(
            format_files_folders_count(Locale::Es, 3, 2),
            "3 fichero(s), 2 carpeta(s)"
        );

        let anomalies = [
            diriangen_core::ArchiveAnomaly::DuplicateEntry("a.txt".to_string()),
            diriangen_core::ArchiveAnomaly::NonPortableName("CON".to_string()),
            diriangen_core::ArchiveAnomaly::SymlinkEntry("link".to_string()),
        ];
        for anomaly in &anomalies {
            let en = format_archive_anomaly(Locale::En, anomaly);
            let es = format_archive_anomaly(Locale::Es, anomaly);
            assert!(!en.is_empty());
            assert!(!es.is_empty());
            assert_ne!(en, es);
        }

        let en_shortcuts = shortcuts_dialog_body(Locale::En);
        let es_shortcuts = shortcuts_dialog_body(Locale::Es);
        assert!(!en_shortcuts.is_empty());
        assert!(!es_shortcuts.is_empty());
        assert_ne!(en_shortcuts, es_shortcuts);
    }
}
