use diriangen_core::{ArchiveDigests, InspectReport, format_size_with_commas};
use iced::widget::{Space, button, column, container, image, progress_bar, row, scrollable, text};
use iced::{Alignment, Element, Font, Length};

use crate::i18n::{self, Locale, TextKey};
use crate::icons;
use crate::theme;
use crate::ui::modal::modal_overlay;
use crate::ui::progress::format_bytes_human;

/// Tabs inside the `Info` (`Alt+I`) properties and telemetry modal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InfoTab {
    General,
    Checksums,
    About,
}

impl InfoTab {
    pub const ALL: &'static [Self] = &[Self::General, Self::Checksums, Self::About];

    pub fn label_key(self) -> TextKey {
        match self {
            Self::General => TextKey::TabInfoGeneral,
            Self::Checksums => TextKey::TabInfoChecksums,
            Self::About => TextKey::TabInfoAbout,
        }
    }
}

/// State backing the tabbed `Info` modal dialog.
#[derive(Debug, Clone)]
pub struct InfoDialogState {
    pub active_tab: InfoTab,
    pub report: InspectReport,
    pub digests: Option<ArchiveDigests>,
    pub copied_notice: bool,
}

impl InfoDialogState {
    pub fn new(report: InspectReport) -> Self {
        Self {
            active_tab: InfoTab::General,
            report,
            digests: None,
            copied_notice: false,
        }
    }

    pub fn set_tab(&mut self, tab: InfoTab) {
        self.active_tab = tab;
        self.copied_notice = false;
    }

    pub fn set_digests(&mut self, digests: ArchiveDigests) {
        self.digests = Some(digests);
        self.active_tab = InfoTab::Checksums;
        self.copied_notice = false;
    }

    pub fn format_checksums_clipboard(&self) -> String {
        let Some(d) = &self.digests else {
            return String::new();
        };
        format!(
            "File: {}\nCRC32:   {:08x}\nSHA-256: {}\nBLAKE2b: {}",
            self.report.disk.path.display(),
            d.crc32,
            d.sha256,
            d.blake2b
        )
    }
}

/// Messages emitted by `view_info_dialog`.
#[derive(Debug, Clone, Copy)]
pub enum InfoDialogMessage {
    SelectTab(InfoTab),
    ComputeChecksums,
    CopyChecksums,
    Close,
}

/// Renders the tabbed `Info` (`Alt+I`) modal inside `modal_overlay`.
pub fn view_info_dialog<'a, Message: Clone + 'a>(
    base: Element<'a, Message>,
    state: &'a InfoDialogState,
    locale: Locale,
    map_msg: fn(InfoDialogMessage) -> Message,
) -> Element<'a, Message> {
    let mut tab_bar = row![].spacing(4).align_y(Alignment::End);
    for &tab in InfoTab::ALL {
        let active = state.active_tab == tab;
        tab_bar = tab_bar.push(
            button(text(i18n::t(locale, tab.label_key())).size(12))
                .padding([5, 10])
                .style(theme::tab_button_style(active))
                .on_press(map_msg(InfoDialogMessage::SelectTab(tab))),
        );
    }

    let tab_body = match state.active_tab {
        InfoTab::General => view_general_tab(state, locale),
        InfoTab::Checksums => view_checksums_tab(state, locale, map_msg),
        InfoTab::About => view_about_tab(locale),
    };

    let content = column![
        text(&state.report.disk.name)
            .size(14)
            .color(theme::TEXT_PRIMARY),
        tab_bar,
        container(tab_body)
            .width(Length::Fill)
            .padding(12)
            .style(theme::group_box_style),
    ]
    .spacing(8)
    .width(Length::Fill);

    let close_btn = button(text(i18n::t(locale, TextKey::BtnClose)).size(13))
        .padding([6, 16])
        .style(theme::primary_button_style)
        .on_press(map_msg(InfoDialogMessage::Close));

    let footer = row![Space::with_width(Length::Fill), close_btn].into();

    modal_overlay(
        base,
        i18n::t(locale, TextKey::InfoDialogTitle),
        620.0,
        content.into(),
        None,
        footer,
        Some(map_msg(InfoDialogMessage::Close)),
    )
}

fn view_general_tab<'a, Message: 'a>(
    state: &'a InfoDialogState,
    locale: Locale,
) -> Element<'a, Message> {
    let disk = &state.report.disk;
    let size_line = format!(
        "{} ({} bytes)",
        format_bytes_human(disk.size_bytes),
        format_size_with_commas(disk.size_bytes)
    );

    let mut col = column![
        prop_row(
            i18n::t(locale, TextKey::LabelPath),
            disk.path.display().to_string(),
        ),
        prop_row(i18n::t(locale, TextKey::ColType), disk.kind_label.clone()),
        prop_row(i18n::t(locale, TextKey::ColSize), size_line),
        prop_row(
            i18n::t(locale, TextKey::LabelPermissions),
            disk.permissions.clone(),
        ),
    ]
    .spacing(6)
    .width(Length::Fill);

    if disk.is_dir {
        col = col.push(prop_row(
            i18n::t(locale, TextKey::TestLabelEntries),
            i18n::format_files_folders_count(locale, disk.file_count, disk.dir_count),
        ));
    }

    if let Some(modified) = &disk.modified {
        col = col.push(prop_row(
            i18n::t(locale, TextKey::ColModified),
            modified.clone(),
        ));
    }
    if let Some(created) = &disk.created {
        col = col.push(prop_row(
            i18n::t(locale, TextKey::LabelCreated),
            created.clone(),
        ));
    }

    if let Some(arch) = &state.report.archive {
        let ratio_clamped = (arch.compression_ratio_pct as f32).clamp(0.0, 100.0);
        let ratio_label = format!(
            "{:.1}%  ({} / {})",
            arch.compression_ratio_pct,
            format_bytes_human(arch.compressed_bytes),
            format_bytes_human(arch.uncompressed_bytes)
        );
        let methods_label = arch.methods.join(", ");

        let mut arch_col = column![
            prop_row(
                i18n::t(locale, TextKey::TestLabelFormat),
                arch.format.display_name().to_string(),
            ),
            prop_row(
                i18n::t(locale, TextKey::TestLabelEntries),
                i18n::format_files_folders_count(locale, arch.file_count, arch.dir_count),
            ),
            prop_row(i18n::t(locale, TextKey::LabelMethods), methods_label),
            prop_row(i18n::t(locale, TextKey::LabelCompressionRatio), ratio_label),
            progress_bar(0.0..=100.0, ratio_clamped).height(Length::Fixed(10.0)),
        ]
        .spacing(6)
        .width(Length::Fill);

        if let Some(comment) = &arch.comment {
            arch_col = arch_col.push(prop_row(
                i18n::t(locale, TextKey::LabelComment),
                comment.clone(),
            ));
        }

        if arch.anomalies.is_empty() {
            arch_col = arch_col.push(
                text(i18n::t(locale, TextKey::LabelNoAnomalies))
                    .size(12)
                    .color(theme::TEXT_MUTED),
            );
        } else {
            arch_col = arch_col.push(
                text(format!(
                    "{} ({}):",
                    i18n::t(locale, TextKey::LabelAnomalies),
                    arch.anomalies.len()
                ))
                .size(12)
                .color(theme::WARNING_TEXT),
            );
            for anomaly in arch.anomalies.iter().take(6) {
                let desc = i18n::format_archive_anomaly(locale, anomaly);
                arch_col =
                    arch_col.push(text(format!("• {desc}")).size(11).color(theme::ERROR_TEXT));
            }
        }

        col = col.push(
            container(arch_col)
                .width(Length::Fill)
                .padding(10)
                .style(theme::info_banner_style),
        );
    }

    scrollable(col)
        .width(Length::Fill)
        .height(Length::Fixed(300.0))
        .into()
}

fn view_checksums_tab<'a, Message: Clone + 'a>(
    state: &'a InfoDialogState,
    locale: Locale,
    map_msg: fn(InfoDialogMessage) -> Message,
) -> Element<'a, Message> {
    if state.report.disk.is_dir {
        return container(
            text(i18n::t(locale, TextKey::ChecksumsNotForDir))
                .size(13)
                .color(theme::TEXT_MUTED),
        )
        .padding([12, 4])
        .into();
    }

    let mut col = column![
        text(i18n::t(locale, TextKey::ChecksumsHint))
            .size(12)
            .color(theme::TEXT_MUTED),
    ]
    .spacing(10)
    .width(Length::Fill);

    let mut action_row = row![
        button(text(i18n::t(locale, TextKey::BtnComputeChecksums)).size(13))
            .padding([6, 14])
            .style(theme::primary_button_style)
            .on_press(map_msg(InfoDialogMessage::ComputeChecksums)),
    ]
    .spacing(8);

    if let Some(digests) = &state.digests {
        action_row = action_row.push(
            button(text(i18n::t(locale, TextKey::ViewCopy)).size(13))
                .padding([6, 14])
                .style(theme::tool_button_style)
                .on_press(map_msg(InfoDialogMessage::CopyChecksums)),
        );
        col = col.push(action_row);

        let digest_box = column![
            digest_line("CRC32", format!("{:08x}", digests.crc32)),
            digest_line("SHA-256", digests.sha256.clone()),
            digest_line("BLAKE2b", digests.blake2b.clone()),
        ]
        .spacing(6)
        .width(Length::Fill);

        col = col.push(
            container(digest_box)
                .width(Length::Fill)
                .padding(10)
                .style(theme::info_banner_style),
        );

        if state.copied_notice {
            col = col.push(
                text(i18n::t(locale, TextKey::ChecksumsCopiedNotice))
                    .size(12)
                    .color(theme::TEXT_SECONDARY),
            );
        }
    } else {
        col = col.push(action_row);
    }

    col.padding([6, 4]).into()
}

fn view_about_tab<'a, Message: 'a>(locale: Locale) -> Element<'a, Message> {
    column![
        row![
            image(icons::logo_handle())
                .height(Length::Fixed(64.0))
                .width(Length::Shrink),
            Space::with_width(Length::Fixed(16.0)),
            column![
                text(i18n::t(locale, TextKey::AboutTitle))
                    .size(15)
                    .color(theme::TEXT_PRIMARY),
                text(i18n::t(locale, TextKey::AboutSubtitle))
                    .size(13)
                    .color(theme::TEXT_SECONDARY),
                text(i18n::t(locale, TextKey::AboutLicense))
                    .size(12)
                    .color(theme::TEXT_MUTED),
            ]
            .spacing(4),
        ]
        .align_y(Alignment::Center),
    ]
    .spacing(12)
    .padding([16, 8])
    .width(Length::Fill)
    .into()
}

fn prop_row<'a, Message: 'a>(label: &'a str, value: String) -> Element<'a, Message> {
    row![
        container(text(format!("{label}:")).size(12).color(theme::TEXT_MUTED))
            .width(Length::Fixed(170.0)),
        text(value).size(12).color(theme::TEXT_PRIMARY),
    ]
    .spacing(8)
    .align_y(Alignment::Center)
    .into()
}

fn digest_line<'a, Message: 'a>(algo: &'a str, hex: String) -> Element<'a, Message> {
    row![
        container(
            text(algo)
                .size(12)
                .font(Font::MONOSPACE)
                .color(theme::TEXT_MUTED)
        )
        .width(Length::Fixed(78.0)),
        text(hex)
            .size(11)
            .font(Font::MONOSPACE)
            .color(theme::TEXT_PRIMARY),
    ]
    .spacing(8)
    .align_y(Alignment::Center)
    .into()
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use diriangen_core::DiskItemInfo;

    use super::*;

    fn sample_report() -> InspectReport {
        InspectReport {
            disk: DiskItemInfo {
                path: PathBuf::from("sample.zip"),
                name: "sample.zip".to_string(),
                is_dir: false,
                size_bytes: 120,
                file_count: 1,
                dir_count: 0,
                permissions: "0644".to_string(),
                created: None,
                modified: None,
                kind_label: "ZIP Archive".to_string(),
            },
            archive: None,
        }
    }

    #[test]
    fn info_dialog_tracks_tabs_and_formats_checksums() {
        let mut state = InfoDialogState::new(sample_report());
        assert_eq!(state.active_tab, InfoTab::General);
        assert_eq!(state.format_checksums_clipboard(), "");

        state.set_digests(ArchiveDigests {
            crc32: 0x3524_41c2,
            sha256: "abc".to_string(),
            blake2b: "def".to_string(),
        });
        assert_eq!(state.active_tab, InfoTab::Checksums);
        let clip = state.format_checksums_clipboard();
        assert!(clip.contains("352441c2"));
        assert!(clip.contains("SHA-256: abc"));
        assert!(clip.contains("BLAKE2b: def"));

        state.set_tab(InfoTab::About);
        assert_eq!(state.active_tab, InfoTab::About);
    }
}
