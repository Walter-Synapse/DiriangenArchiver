use std::path::PathBuf;

use diriangen_core::{EntryFilter, ExtractOptions, OverwritePolicy, PathMode, archive_stem_name};
use iced::widget::{
    Space, button, checkbox, column, container, pick_list, radio, row, text, text_input,
};
use iced::{Alignment, Element, Length};

use crate::i18n::{self, Locale, TextKey};
use crate::theme;
use crate::ui::modal::modal_overlay;
use crate::worker::ExtractJobSpec;

/// Pure state machine for the *Extraction path and options* (`Extract To`) dialog.
#[derive(Debug, Clone)]
pub struct ExtractDialogState {
    pub archive_path: PathBuf,
    pub dest_dir: String,
    pub recent_paths: Vec<String>,
    pub extract_to_subdir: bool,
    pub overwrite_policy: OverwritePolicy,
    pub preserve_mtime: bool,
    pub preserve_permissions: bool,
    pub keep_broken_files: bool,
    pub filter: Option<EntryFilter>,
    pub validation_error: Option<TextKey>,
}

impl ExtractDialogState {
    /// Initializes an `Extract To` dialog for `archive_path` defaulting to `current_dir`.
    pub fn new(archive_path: PathBuf, current_dir: PathBuf, recent_paths: Vec<String>) -> Self {
        Self {
            archive_path,
            dest_dir: current_dir.display().to_string(),
            recent_paths,
            extract_to_subdir: true,
            overwrite_policy: OverwritePolicy::OverwriteAll,
            preserve_mtime: true,
            preserve_permissions: true,
            keep_broken_files: false,
            filter: None,
            validation_error: None,
        }
    }

    /// Attaches an optional selective `EntryFilter` (used when extracting from inside an archive).
    pub fn with_filter(mut self, filter: Option<EntryFilter>) -> Self {
        self.filter = filter;
        self
    }

    pub fn set_dest_dir(&mut self, dest: String) {
        self.dest_dir = dest;
        self.validation_error = None;
    }

    pub fn set_extract_to_subdir(&mut self, enabled: bool) {
        self.extract_to_subdir = enabled;
    }

    pub fn set_overwrite_policy(&mut self, policy: OverwritePolicy) {
        self.overwrite_policy = policy;
    }

    pub fn set_preserve_mtime(&mut self, enabled: bool) {
        self.preserve_mtime = enabled;
    }

    pub fn set_preserve_permissions(&mut self, enabled: bool) {
        self.preserve_permissions = enabled;
    }

    pub fn set_keep_broken_files(&mut self, enabled: bool) {
        self.keep_broken_files = enabled;
    }

    /// Validates destination path and builds an `ExtractJobSpec`.
    pub fn validate(&mut self) -> Result<ExtractJobSpec, TextKey> {
        self.validation_error = None;

        if !self.archive_path.is_file() {
            self.validation_error = Some(TextKey::ErrSelectArchiveFirst);
            return Err(TextKey::ErrSelectArchiveFirst);
        }

        let trimmed = self.dest_dir.trim();
        if trimmed.is_empty() {
            self.validation_error = Some(TextKey::ErrEmptyDestPath);
            return Err(TextKey::ErrEmptyDestPath);
        }

        let dest = PathBuf::from(trimmed);
        if dest.is_file() {
            self.validation_error = Some(TextKey::ErrDestIsFile);
            return Err(TextKey::ErrDestIsFile);
        }

        let path_mode = if self.extract_to_subdir {
            PathMode::SubdirFromArchive
        } else {
            PathMode::PreservePaths
        };

        Ok(ExtractJobSpec {
            archive_path: self.archive_path.clone(),
            dest_dir: dest,
            options: ExtractOptions {
                overwrite: self.overwrite_policy,
                path_mode,
                filter: self.filter.clone(),
                preserve_mtime: self.preserve_mtime,
                preserve_permissions: self.preserve_permissions,
                keep_broken_files: self.keep_broken_files,
                password: None,
            },
        })
    }
}

/// Messages produced by `view_extract_dialog`.
#[derive(Debug, Clone)]
pub enum ExtractDialogMessage {
    DestChanged(String),
    RecentSelected(String),
    ToggleSubdir(bool),
    PolicySelected(OverwritePolicy),
    TogglePreserveMtime(bool),
    TogglePreservePermissions(bool),
    ToggleKeepBroken(bool),
    Confirm,
    Cancel,
}

const OVERWRITE_POLICIES: &[(OverwritePolicy, TextKey)] = &[
    (OverwritePolicy::OverwriteAll, TextKey::OverwriteAskOrAll),
    (
        OverwritePolicy::SkipExisting,
        TextKey::OverwriteSkipExisting,
    ),
    (OverwritePolicy::RenameAuto, TextKey::OverwriteRenameAuto),
    (OverwritePolicy::UpdateNewer, TextKey::OverwriteUpdateNewer),
    (
        OverwritePolicy::FailOnConflict,
        TextKey::OverwriteFailOnConflict,
    ),
];

/// Renders the *Extraction path and options* dialog inside `modal_overlay`.
pub fn view_extract_dialog<'a, Message: Clone + 'a>(
    base: Element<'a, Message>,
    state: &'a ExtractDialogState,
    locale: Locale,
    map_msg: fn(ExtractDialogMessage) -> Message,
) -> Element<'a, Message> {
    let archive_name = state
        .archive_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| state.archive_path.display().to_string());
    let stem = archive_stem_name(&state.archive_path);
    let subdir_label = format!("{} ({stem}/)", i18n::t(locale, TextKey::OptExtractToSubdir));

    let mut path_col = column![
        text(i18n::t(locale, TextKey::LabelDestPath))
            .size(12)
            .color(theme::TEXT_PRIMARY),
        text_input("", &state.dest_dir)
            .on_input(move |v| map_msg(ExtractDialogMessage::DestChanged(v)))
            .on_submit(map_msg(ExtractDialogMessage::Confirm))
            .padding([6, 8])
            .size(13)
            .width(Length::Fill),
    ]
    .spacing(5)
    .width(Length::Fill);

    if !state.recent_paths.is_empty() {
        let selected_recent = state
            .recent_paths
            .iter()
            .find(|p| *p == &state.dest_dir)
            .cloned();
        path_col = path_col.push(
            column![
                text(i18n::t(locale, TextKey::LabelRecentPaths))
                    .size(11)
                    .color(theme::TEXT_MUTED),
                pick_list(
                    state.recent_paths.as_slice(),
                    selected_recent,
                    move |chosen| map_msg(ExtractDialogMessage::RecentSelected(chosen)),
                )
                .width(Length::Fill)
                .padding([5, 8])
                .text_size(12),
            ]
            .spacing(3)
            .width(Length::Fill),
        );
    }

    let mut policy_col = column![
        text(i18n::t(locale, TextKey::LabelOverwriteMode))
            .size(12)
            .color(theme::TEXT_PRIMARY),
    ]
    .spacing(6);

    for &(policy, key) in OVERWRITE_POLICIES {
        policy_col = policy_col.push(
            radio(
                i18n::t(locale, key),
                policy,
                Some(state.overwrite_policy),
                move |chosen| map_msg(ExtractDialogMessage::PolicySelected(chosen)),
            )
            .size(15)
            .text_size(12),
        );
    }

    let policy_box = container(policy_col)
        .width(Length::FillPortion(1))
        .padding(10)
        .style(theme::group_box_style);

    let options_box = container(
        column![
            checkbox(subdir_label, state.extract_to_subdir)
                .on_toggle(move |v| map_msg(ExtractDialogMessage::ToggleSubdir(v)))
                .size(15)
                .text_size(12),
            checkbox(
                i18n::t(locale, TextKey::OptPreserveMtime),
                state.preserve_mtime,
            )
            .on_toggle(move |v| map_msg(ExtractDialogMessage::TogglePreserveMtime(v)))
            .size(15)
            .text_size(12),
            checkbox(
                i18n::t(locale, TextKey::OptPreservePermissions),
                state.preserve_permissions,
            )
            .on_toggle(move |v| map_msg(ExtractDialogMessage::TogglePreservePermissions(v)))
            .size(15)
            .text_size(12),
            checkbox(
                i18n::t(locale, TextKey::OptKeepBrokenFiles),
                state.keep_broken_files,
            )
            .on_toggle(move |v| map_msg(ExtractDialogMessage::ToggleKeepBroken(v)))
            .size(15)
            .text_size(12),
        ]
        .spacing(8),
    )
    .width(Length::FillPortion(1))
    .padding(10)
    .style(theme::group_box_style);

    let mut content = column![
        text(archive_name).size(12).color(theme::TEXT_MUTED),
        path_col,
        row![policy_box, options_box]
            .spacing(12)
            .width(Length::Fill),
    ]
    .spacing(12)
    .width(Length::Fill);

    if state.keep_broken_files {
        content = content.push(
            container(
                text(i18n::t(locale, TextKey::NoticeBrokenFilesWarning))
                    .size(12)
                    .color(theme::WARNING_TEXT),
            )
            .width(Length::Fill)
            .padding([7, 10])
            .style(theme::warning_banner_style),
        );
    }

    let ok_btn = button(text(i18n::t(locale, TextKey::BtnOk)).size(13))
        .padding([6, 20])
        .style(theme::primary_button_style)
        .on_press(map_msg(ExtractDialogMessage::Confirm));

    let cancel_btn = button(text(i18n::t(locale, TextKey::BtnCancel)).size(13))
        .padding([6, 16])
        .style(theme::tool_button_style)
        .on_press(map_msg(ExtractDialogMessage::Cancel));

    let footer =
        row![ok_btn, Space::with_width(Length::Fixed(8.0)), cancel_btn].align_y(Alignment::Center);

    let err_str = state.validation_error.map(|k| i18n::t(locale, k));

    modal_overlay(
        base,
        i18n::t(locale, TextKey::ExtractDialogTitle),
        560.0,
        content.into(),
        err_str,
        footer.into(),
        Some(map_msg(ExtractDialogMessage::Cancel)),
    )
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn validate_checks_archive_and_dest_and_maps_options() {
        let dir = tempdir().expect("tempdir");
        let archive = dir.path().join("demo.tar.gz");
        fs::write(&archive, b"stub").expect("write stub");
        let existing_file = dir.path().join("not_a_dir.txt");
        fs::write(&existing_file, b"x").expect("write file");

        let mut dlg = ExtractDialogState::new(
            archive.clone(),
            dir.path().to_path_buf(),
            vec![dir.path().display().to_string()],
        );
        dlg.set_overwrite_policy(OverwritePolicy::RenameAuto);
        dlg.set_extract_to_subdir(true);

        dlg.set_dest_dir(String::new());
        assert_eq!(dlg.validate().err(), Some(TextKey::ErrEmptyDestPath));

        dlg.set_dest_dir(existing_file.display().to_string());
        assert_eq!(dlg.validate().err(), Some(TextKey::ErrDestIsFile));

        let out_dir = dir.path().join("out");
        dlg.set_dest_dir(out_dir.display().to_string());
        let spec = dlg.validate().expect("valid extract spec");
        assert_eq!(spec.archive_path, archive);
        assert_eq!(spec.dest_dir, out_dir);
        assert_eq!(spec.options.overwrite, OverwritePolicy::RenameAuto);
        assert_eq!(spec.options.path_mode, PathMode::SubdirFromArchive);
    }
}
