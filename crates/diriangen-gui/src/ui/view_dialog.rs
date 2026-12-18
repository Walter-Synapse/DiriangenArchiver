use diriangen_core::{EntryPreview, format_size_with_commas};
use iced::widget::{Space, button, column, container, row, scrollable, text, text_input};
use iced::{Alignment, Element, Font, Length};

use crate::i18n::{self, Locale, TextKey};
use crate::theme;
use crate::ui::modal::modal_fill_overlay;
use crate::ui::progress::format_bytes_human;

pub const MAX_PREVIEW_BYTES: usize = 1024 * 1024;
pub const HEX_BYTES_PER_ROW: usize = 16;
pub const HEX_ROWS_PER_PAGE: usize = 16;
pub const HEX_PAGE_BYTES: usize = HEX_BYTES_PER_ROW * HEX_ROWS_PER_PAGE;
const MAX_VISIBLE_TEXT_LINES: usize = 400;

/// Display mode for the integrated file viewer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewMode {
    Text,
    Hex,
}

/// Messages emitted by `view_view_dialog`.
#[derive(Debug, Clone)]
pub enum ViewDialogMessage {
    SetMode(ViewMode),
    SearchChanged(String),
    NextMatch,
    PrevMatch,
    NextHexPage,
    PrevHexPage,
    CopyContent,
    Close,
}

/// State backing the integrated text & hexadecimal viewer (`Alt+V`).
#[derive(Debug, Clone)]
pub struct ViewDialogState {
    pub entry_name: String,
    pub bytes: Vec<u8>,
    pub total_size: Option<u64>,
    pub truncated: bool,
    pub mode: ViewMode,
    pub text_lines: Vec<String>,
    pub search_query: String,
    pub matching_lines: Vec<usize>,
    pub current_match: usize,
    pub hex_page: usize,
    pub copied_notice: bool,
}

impl ViewDialogState {
    /// Constructs viewer state from an `EntryPreview`, auto-detecting UTF-8 text vs binary.
    pub fn from_preview(preview: EntryPreview) -> Self {
        let is_utf8_text = is_plain_utf8_text(&preview.bytes);
        let mode = if is_utf8_text {
            ViewMode::Text
        } else {
            ViewMode::Hex
        };
        let text_lines = split_lossy_lines(&preview.bytes);

        Self {
            entry_name: preview.entry_path,
            bytes: preview.bytes,
            total_size: preview.total_size,
            truncated: preview.truncated,
            mode,
            text_lines,
            search_query: String::new(),
            matching_lines: Vec::new(),
            current_match: 0,
            hex_page: 0,
            copied_notice: false,
        }
    }

    pub fn set_mode(&mut self, mode: ViewMode) {
        self.mode = mode;
        self.copied_notice = false;
    }

    pub fn set_search_query(&mut self, query: String) {
        self.search_query = query;
        self.matching_lines.clear();
        self.current_match = 0;

        let needle = self.search_query.trim().to_ascii_lowercase();
        if needle.is_empty() {
            return;
        }

        for (idx, line) in self.text_lines.iter().enumerate() {
            if line.to_ascii_lowercase().contains(&needle) {
                self.matching_lines.push(idx);
            }
        }
    }

    pub fn next_match(&mut self) {
        if !self.matching_lines.is_empty() {
            self.current_match = (self.current_match + 1) % self.matching_lines.len();
        }
    }

    pub fn prev_match(&mut self) {
        if !self.matching_lines.is_empty() {
            if self.current_match == 0 {
                self.current_match = self.matching_lines.len() - 1;
            } else {
                self.current_match -= 1;
            }
        }
    }

    pub fn hex_total_pages(&self) -> usize {
        if self.bytes.is_empty() {
            1
        } else {
            self.bytes.len().div_ceil(HEX_PAGE_BYTES)
        }
    }

    pub fn next_hex_page(&mut self) {
        let total = self.hex_total_pages();
        if self.hex_page + 1 < total {
            self.hex_page += 1;
        }
    }

    pub fn prev_hex_page(&mut self) {
        if self.hex_page > 0 {
            self.hex_page -= 1;
        }
    }

    /// Formats the current 256-byte page as `OFFSET  HH HH ...  |ASCII|`.
    pub fn format_hex_page_lines(&self) -> Vec<String> {
        if self.bytes.is_empty() {
            return Vec::new();
        }
        let start = self.hex_page.saturating_mul(HEX_PAGE_BYTES);
        let end = (start + HEX_PAGE_BYTES).min(self.bytes.len());
        let slice = self.bytes.get(start..end).unwrap_or(&[]);

        let mut rows = Vec::with_capacity(HEX_ROWS_PER_PAGE);
        for (row_idx, chunk) in slice.chunks(HEX_BYTES_PER_ROW).enumerate() {
            let offset = start.saturating_add(row_idx.saturating_mul(HEX_BYTES_PER_ROW));
            let mut line = format!("{offset:08X}  ");

            for i in 0..HEX_BYTES_PER_ROW {
                if i == 8 {
                    line.push(' ');
                }
                match chunk.get(i) {
                    Some(b) => line.push_str(&format!("{b:02X} ")),
                    None => line.push_str("   "),
                }
            }

            line.push(' ');
            line.push('|');
            for &b in chunk {
                if b.is_ascii_graphic() || b == b' ' {
                    line.push(char::from(b));
                } else {
                    line.push('.');
                }
            }
            line.push('|');
            rows.push(line);
        }
        rows
    }

    /// Builds plain-text content for clipboard copying based on the active mode.
    pub fn clipboard_text(&self) -> String {
        match self.mode {
            ViewMode::Text => self.text_lines.join("\n"),
            ViewMode::Hex => self.format_hex_page_lines().join("\n"),
        }
    }

    fn active_match_line(&self) -> Option<usize> {
        self.matching_lines.get(self.current_match).copied()
    }

    fn visible_text_window(&self) -> (usize, usize) {
        let total = self.text_lines.len();
        if total <= MAX_VISIBLE_TEXT_LINES {
            return (0, total);
        }
        let center = self.active_match_line().unwrap_or(0);
        let half = MAX_VISIBLE_TEXT_LINES / 2;
        let start = center.saturating_sub(half);
        let end = (start + MAX_VISIBLE_TEXT_LINES).min(total);
        let adjusted_start = end.saturating_sub(MAX_VISIBLE_TEXT_LINES);
        (adjusted_start, end)
    }
}

fn is_plain_utf8_text(bytes: &[u8]) -> bool {
    !bytes.contains(&0) && std::str::from_utf8(bytes).is_ok()
}

fn split_lossy_lines(bytes: &[u8]) -> Vec<String> {
    if bytes.is_empty() {
        return Vec::new();
    }
    String::from_utf8_lossy(bytes)
        .lines()
        .map(ToString::to_string)
        .collect()
}

/// Renders the integrated text / hex file viewer inside `modal_overlay`.
pub fn view_view_dialog<'a, Message: Clone + 'a>(
    base: Element<'a, Message>,
    state: &'a ViewDialogState,
    locale: Locale,
    map_msg: fn(ViewDialogMessage) -> Message,
) -> Element<'a, Message> {
    let title = format!(
        "{} — {}",
        i18n::t(locale, TextKey::ViewTitle),
        state.entry_name
    );

    let size_value = state.total_size.unwrap_or(state.bytes.len() as u64);
    let size_summary = format!(
        "{} ({} bytes)",
        format_bytes_human(size_value),
        format_size_with_commas(size_value)
    );

    let text_btn = mode_toggle_button(
        i18n::t(locale, TextKey::ViewModeText),
        state.mode == ViewMode::Text,
        map_msg(ViewDialogMessage::SetMode(ViewMode::Text)),
    );
    let hex_btn = mode_toggle_button(
        i18n::t(locale, TextKey::ViewModeHex),
        state.mode == ViewMode::Hex,
        map_msg(ViewDialogMessage::SetMode(ViewMode::Hex)),
    );

    let top_bar = row![
        text(size_summary).size(12).color(theme::TEXT_MUTED),
        Space::with_width(Length::Fill),
        text_btn,
        hex_btn,
    ]
    .spacing(6)
    .align_y(Alignment::Center);

    let mut content = column![top_bar].spacing(8).width(Length::Fill);

    if state.truncated {
        let banner_text = i18n::view_truncated_banner(locale, state.bytes.len(), state.total_size);
        content = content.push(
            container(text(banner_text).size(12).color(theme::WARNING_TEXT))
                .width(Length::Fill)
                .padding([6, 10])
                .style(theme::info_banner_style),
        );
    }

    match state.mode {
        ViewMode::Text => {
            let search_input = text_input(
                i18n::t(locale, TextKey::ViewSearchPlaceholder),
                &state.search_query,
            )
            .on_input(move |val| map_msg(ViewDialogMessage::SearchChanged(val)))
            .size(13)
            .padding([5, 8])
            .width(Length::Fill);

            let mut prev_btn = button(text(i18n::t(locale, TextKey::ViewPrev)).size(12))
                .padding([5, 10])
                .style(theme::tool_button_style);
            let mut next_btn = button(text(i18n::t(locale, TextKey::ViewNext)).size(12))
                .padding([5, 10])
                .style(theme::tool_button_style);

            if !state.matching_lines.is_empty() {
                prev_btn = prev_btn.on_press(map_msg(ViewDialogMessage::PrevMatch));
                next_btn = next_btn.on_press(map_msg(ViewDialogMessage::NextMatch));
            }

            let mut search_bar = row![search_input, prev_btn, next_btn]
                .spacing(6)
                .align_y(Alignment::Center);

            if !state.search_query.trim().is_empty() {
                let status = i18n::view_match_status(
                    locale,
                    state.current_match,
                    state.matching_lines.len(),
                );
                search_bar = search_bar.push(text(status).size(12).color(theme::TEXT_MUTED));
            }

            content = content.push(search_bar);

            let body: Element<'a, Message> = if state.bytes.is_empty() {
                container(
                    text(i18n::t(locale, TextKey::ViewEmptyFile))
                        .size(13)
                        .color(theme::TEXT_MUTED),
                )
                .padding(12)
                .into()
            } else {
                let (win_start, win_end) = state.visible_text_window();
                let active_line = state.active_match_line();
                let needle = state.search_query.trim().to_ascii_lowercase();

                let mut lines_col = column![].spacing(2).width(Length::Fill);
                for idx in win_start..win_end {
                    let line_text = state.text_lines.get(idx).map(String::as_str).unwrap_or("");
                    let is_active = active_line == Some(idx);
                    let is_match =
                        !needle.is_empty() && line_text.to_ascii_lowercase().contains(&needle);

                    let line_color = if is_active {
                        theme::ERROR_TEXT
                    } else if is_match {
                        theme::WARNING_TEXT
                    } else {
                        theme::TEXT_PRIMARY
                    };

                    lines_col = lines_col.push(
                        row![
                            text(format!("{:>5} | ", idx + 1))
                                .size(12)
                                .font(Font::MONOSPACE)
                                .color(theme::TEXT_MUTED),
                            text(line_text)
                                .size(12)
                                .font(Font::MONOSPACE)
                                .color(line_color),
                        ]
                        .width(Length::Fill),
                    );
                }

                scrollable(lines_col)
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .into()
            };

            content = content.push(
                container(body)
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .padding(8)
                    .style(theme::group_box_style),
            );
        }
        ViewMode::Hex => {
            let total_pages = state.hex_total_pages();
            let mut prev_btn = button(text(i18n::t(locale, TextKey::ViewPrev)).size(12))
                .padding([5, 10])
                .style(theme::tool_button_style);
            let mut next_btn = button(text(i18n::t(locale, TextKey::ViewNext)).size(12))
                .padding([5, 10])
                .style(theme::tool_button_style);

            if state.hex_page > 0 {
                prev_btn = prev_btn.on_press(map_msg(ViewDialogMessage::PrevHexPage));
            }
            if state.hex_page + 1 < total_pages {
                next_btn = next_btn.on_press(map_msg(ViewDialogMessage::NextHexPage));
            }

            let page_label = i18n::view_hex_page_status(locale, state.hex_page, total_pages);
            let pager = row![
                prev_btn,
                next_btn,
                text(page_label).size(12).color(theme::TEXT_SECONDARY),
                Space::with_width(Length::Fill),
            ]
            .spacing(8)
            .align_y(Alignment::Center);

            content = content.push(pager);

            let hex_lines = state.format_hex_page_lines();
            let body: Element<'a, Message> = if hex_lines.is_empty() {
                container(
                    text(i18n::t(locale, TextKey::ViewEmptyFile))
                        .size(13)
                        .color(theme::TEXT_MUTED),
                )
                .padding(12)
                .into()
            } else {
                let mut rows_col = column![].spacing(3).width(Length::Fill);
                for line in hex_lines {
                    rows_col = rows_col.push(
                        text(line)
                            .size(12)
                            .font(Font::MONOSPACE)
                            .color(theme::TEXT_PRIMARY),
                    );
                }
                scrollable(rows_col)
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .into()
            };

            content = content.push(
                container(body)
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .padding(8)
                    .style(theme::group_box_style),
            );
        }
    }

    if state.copied_notice {
        content = content.push(
            container(
                text(i18n::t(locale, TextKey::ViewCopiedNotice))
                    .size(12)
                    .color(theme::TEXT_SECONDARY),
            )
            .width(Length::Fill)
            .padding([6, 10])
            .style(theme::info_banner_style),
        );
    }

    let copy_btn = button(text(i18n::t(locale, TextKey::ViewCopy)).size(13))
        .padding([6, 14])
        .style(theme::tool_button_style)
        .on_press(map_msg(ViewDialogMessage::CopyContent));

    let close_btn = button(text(i18n::t(locale, TextKey::ViewClose)).size(13))
        .padding([6, 16])
        .style(theme::primary_button_style)
        .on_press(map_msg(ViewDialogMessage::Close));

    let footer = row![copy_btn, close_btn].spacing(8).into();

    let _ = (base, title);
    let header_with_name = column![
        text(&state.entry_name).size(13).color(theme::TEXT_PRIMARY),
        content.height(Length::Fill),
    ]
    .spacing(6)
    .width(Length::Fill)
    .height(Length::Fill)
    .into();

    modal_fill_overlay(header_with_name, None, footer)
}

fn mode_toggle_button<'a, Message: Clone + 'a>(
    label: &'a str,
    active: bool,
    on_press: Message,
) -> Element<'a, Message> {
    let style = if active {
        theme::primary_button_style
    } else {
        theme::tool_button_style
    };
    button(text(label).size(12))
        .padding([4, 10])
        .style(style)
        .on_press(on_press)
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn preview(path: &str, bytes: Vec<u8>) -> EntryPreview {
        EntryPreview {
            entry_path: path.to_string(),
            total_size: Some(bytes.len() as u64),
            bytes,
            truncated: false,
        }
    }

    #[test]
    fn auto_detects_utf8_text_vs_binary_and_empty_file() {
        let txt = ViewDialogState::from_preview(preview(
            "notes.txt",
            b"Alpha line\nBeta match\nGamma MATCH".to_vec(),
        ));
        assert_eq!(txt.mode, ViewMode::Text);
        assert_eq!(txt.text_lines.len(), 3);

        let bin = ViewDialogState::from_preview(preview("blob.bin", vec![0x00, 0xFF, 0x41, 0x42]));
        assert_eq!(bin.mode, ViewMode::Hex);

        let empty = ViewDialogState::from_preview(preview("empty.txt", Vec::new()));
        assert_eq!(empty.mode, ViewMode::Text);
        assert!(empty.text_lines.is_empty());
        assert_eq!(empty.hex_total_pages(), 1);
        assert!(empty.format_hex_page_lines().is_empty());
    }

    #[test]
    fn search_matches_case_insensitively_and_cycles() {
        let mut state = ViewDialogState::from_preview(preview(
            "log.txt",
            b"first line\nSecond ERROR\nthird ok\nfourth error".to_vec(),
        ));

        state.set_search_query("error".to_string());
        assert_eq!(state.matching_lines, vec![1, 3]);
        assert_eq!(state.current_match, 0);

        state.next_match();
        assert_eq!(state.current_match, 1);

        state.next_match();
        assert_eq!(state.current_match, 0);

        state.prev_match();
        assert_eq!(state.current_match, 1);

        state.set_search_query(String::new());
        assert!(state.matching_lines.is_empty());
    }

    #[test]
    fn hex_dump_paginates_and_formats_offset_hex_ascii() {
        let mut data = vec![0x41u8; HEX_PAGE_BYTES + 10];
        data[0] = b'H';
        data[1] = 0x00;
        data[HEX_PAGE_BYTES] = b'Z';

        let mut state = ViewDialogState::from_preview(preview("big.bin", data));
        assert_eq!(state.mode, ViewMode::Hex);
        assert_eq!(state.hex_total_pages(), 2);
        assert_eq!(state.hex_page, 0);

        let page0 = state.format_hex_page_lines();
        assert_eq!(page0.len(), HEX_ROWS_PER_PAGE);
        assert!(page0[0].starts_with("00000000  48 00 41 "));
        assert!(page0[0].contains("|H.AAAAAAAAAAAAAA|"));

        state.next_hex_page();
        assert_eq!(state.hex_page, 1);
        let page1 = state.format_hex_page_lines();
        assert_eq!(page1.len(), 1);
        assert!(page1[0].starts_with("00000100  5A 41 "));
        assert!(page1[0].contains("|ZAAAAAAAAA|"));

        state.next_hex_page();
        assert_eq!(state.hex_page, 1);
        state.prev_hex_page();
        assert_eq!(state.hex_page, 0);
    }
}
