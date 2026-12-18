use diriangen_core::{BatchTestReport, FormatId, format_size_with_commas};
use iced::widget::{Space, button, column, container, row, scrollable, text};
use iced::{Alignment, Element, Length};

use crate::i18n::{self, Locale, TextKey};
use crate::theme;
use crate::ui::modal::modal_overlay;
use crate::ui::progress::format_bytes_human;

/// State backing the `Test` audit results modal dialog.
#[derive(Debug, Clone)]
pub struct TestReportDialogState {
    pub report: BatchTestReport,
    pub copied_notice: bool,
}

impl TestReportDialogState {
    pub fn new(report: BatchTestReport) -> Self {
        Self {
            report,
            copied_notice: false,
        }
    }
}

/// Messages produced by `view_test_report_dialog`.
#[derive(Debug, Clone, Copy)]
pub enum TestReportDialogMessage {
    CopyLog,
    Close,
}

/// Renders the detailed `Test` audit report inside `modal_overlay`.
pub fn view_test_report_dialog<'a, Message: Clone + 'a>(
    base: Element<'a, Message>,
    state: &'a TestReportDialogState,
    locale: Locale,
    map_msg: fn(TestReportDialogMessage) -> Message,
) -> Element<'a, Message> {
    let report = &state.report;

    let overall_banner = if report.all_ok() {
        container(
            text(i18n::t(locale, TextKey::TestNoIssues))
                .size(12)
                .color(theme::TEXT_PRIMARY),
        )
        .width(Length::Fill)
        .padding([8, 10])
        .style(theme::info_banner_style)
    } else {
        container(
            text(i18n::test_summary_note(
                locale,
                report.ok_count(),
                report.failed_count(),
                report.total_entries(),
            ))
            .size(12)
            .color(theme::ERROR_TEXT),
        )
        .width(Length::Fill)
        .padding([8, 10])
        .style(theme::error_banner_style)
    };

    let mut list_col = column![].spacing(10).width(Length::Fill);

    for res in &report.results {
        let name = res
            .archive_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| res.archive_path.display().to_string());
        let status_label = if res.is_ok() {
            i18n::t(locale, TextKey::TestStatusOk)
        } else {
            i18n::t(locale, TextKey::TestStatusFailed)
        };
        let status_color = if res.is_ok() {
            theme::TEXT_PRIMARY
        } else {
            theme::ERROR_TEXT
        };

        let fmt_label = res.format.map_or("—", FormatId::display_name);
        let bytes_human = format_bytes_human(res.total_bytes_verified);
        let bytes_exact = format_size_with_commas(res.total_bytes_verified);

        let metrics = format!(
            "{}: {}  |  {}: {}  |  {}: {} ({} bytes)  |  {}: {} ms",
            i18n::t(locale, TextKey::TestLabelFormat),
            fmt_label,
            i18n::t(locale, TextKey::TestLabelEntries),
            res.entries_tested,
            i18n::t(locale, TextKey::TestLabelBytes),
            bytes_human,
            bytes_exact,
            i18n::t(locale, TextKey::TestLabelDuration),
            res.duration_ms,
        );

        let mut card = column![
            row![
                text(name).size(13).color(theme::TEXT_PRIMARY),
                Space::with_width(Length::Fill),
                text(status_label).size(12).color(status_color),
            ]
            .align_y(Alignment::Center),
            text(metrics).size(11).color(theme::TEXT_MUTED),
        ]
        .spacing(5)
        .width(Length::Fill);

        if let Some(digests) = &res.digests {
            let sha_short = digests.sha256.get(..16).unwrap_or(&digests.sha256);
            let blake_short = digests.blake2b.get(..16).unwrap_or(&digests.blake2b);
            card = card.push(
                text(format!(
                    "CRC32: {:08x}  |  SHA-256: {sha_short}...  |  BLAKE2b: {blake_short}...",
                    digests.crc32,
                ))
                .size(11)
                .color(theme::TEXT_SECONDARY),
            );
        }

        if !res.issues.is_empty() {
            card = card.push(
                text(format!(
                    "{} ({}):",
                    i18n::t(locale, TextKey::TestLabelIssues),
                    res.issues.len()
                ))
                .size(12)
                .color(theme::ERROR_TEXT),
            );
            for issue in &res.issues {
                card = card.push(
                    text(format!("• [{}] {}", issue.entry_path, issue.detail))
                        .size(11)
                        .color(theme::ERROR_TEXT),
                );
            }
        }

        list_col = list_col.push(
            container(card)
                .width(Length::Fill)
                .padding(10)
                .style(theme::group_box_style),
        );
    }

    let scroll = scrollable(list_col)
        .width(Length::Fill)
        .height(Length::Fixed(280.0));

    let mut content = column![overall_banner, scroll]
        .spacing(10)
        .width(Length::Fill);

    if state.copied_notice {
        content = content.push(
            container(
                text(i18n::t(locale, TextKey::TestCopiedNotice))
                    .size(12)
                    .color(theme::TEXT_SECONDARY),
            )
            .width(Length::Fill)
            .padding([6, 10])
            .style(theme::info_banner_style),
        );
    }

    let copy_btn = button(text(i18n::t(locale, TextKey::BtnCopyLog)).size(13))
        .padding([6, 14])
        .style(theme::tool_button_style)
        .on_press(map_msg(TestReportDialogMessage::CopyLog));

    let close_btn = button(text(i18n::t(locale, TextKey::BtnClose)).size(13))
        .padding([6, 18])
        .style(theme::primary_button_style)
        .on_press(map_msg(TestReportDialogMessage::Close));

    let footer =
        row![copy_btn, Space::with_width(Length::Fixed(8.0)), close_btn].align_y(Alignment::Center);

    modal_overlay(
        base,
        i18n::t(locale, TextKey::TestReportTitle),
        620.0,
        content.into(),
        None,
        footer.into(),
        Some(map_msg(TestReportDialogMessage::Close)),
    )
}
