use std::path::PathBuf;

use diriangen_core::{DEFAULT_CONTENT_MAX_BYTES, NameMatchMode, SearchQuery};
use iced::widget::{Space, button, checkbox, column, container, radio, row, text, text_input};
use iced::{Alignment, Element, Length};

use crate::i18n::{self, Locale, TextKey};
use crate::ui::modal::modal_overlay;

/// Pure state machine for the `Find` (`F3`) search criteria modal dialog.
#[derive(Debug, Clone)]
pub struct FindDialogState {
    pub root_dir: String,
    pub name_pattern: String,
    pub match_mode: NameMatchMode,
    pub case_sensitive: bool,
    pub search_in_archives: bool,
    pub content_pattern: String,
    pub min_bytes_input: String,
    pub max_bytes_input: String,
    pub validation_error: Option<TextKey>,
}

impl FindDialogState {
    pub fn new(root_dir: PathBuf) -> Self {
        Self {
            root_dir: root_dir.display().to_string(),
            name_pattern: String::new(),
            match_mode: NameMatchMode::Glob,
            case_sensitive: false,
            search_in_archives: true,
            content_pattern: String::new(),
            min_bytes_input: String::new(),
            max_bytes_input: String::new(),
            validation_error: None,
        }
    }

    pub fn set_root_dir(&mut self, root: String) {
        self.root_dir = root;
        self.validation_error = None;
    }

    pub fn set_name_pattern(&mut self, pattern: String) {
        self.name_pattern = pattern;
        self.validation_error = None;
    }

    pub fn set_match_mode(&mut self, mode: NameMatchMode) {
        self.match_mode = mode;
        self.validation_error = None;
    }

    pub fn set_case_sensitive(&mut self, enabled: bool) {
        self.case_sensitive = enabled;
    }

    pub fn set_search_in_archives(&mut self, enabled: bool) {
        self.search_in_archives = enabled;
    }

    pub fn set_content_pattern(&mut self, pattern: String) {
        self.content_pattern = pattern;
    }

    pub fn set_min_bytes(&mut self, val: String) {
        self.min_bytes_input = val;
        self.validation_error = None;
    }

    pub fn set_max_bytes(&mut self, val: String) {
        self.max_bytes_input = val;
        self.validation_error = None;
    }

    /// Validates inputs and builds a `SearchQuery`.
    pub fn validate(&mut self) -> Result<SearchQuery, TextKey> {
        self.validation_error = None;

        let trimmed_root = self.root_dir.trim();
        if trimmed_root.is_empty() {
            self.validation_error = Some(TextKey::ErrFindEmptyRoot);
            return Err(TextKey::ErrFindEmptyRoot);
        }

        let root = PathBuf::from(trimmed_root);
        if !root.is_dir() {
            self.validation_error = Some(TextKey::ErrFindRootNotDir);
            return Err(TextKey::ErrFindRootNotDir);
        }

        let min_bytes = parse_optional_u64(&self.min_bytes_input).inspect_err(|&k| {
            self.validation_error = Some(k);
        })?;
        let max_bytes = parse_optional_u64(&self.max_bytes_input).inspect_err(|&k| {
            self.validation_error = Some(k);
        })?;

        if let (Some(min), Some(max)) = (min_bytes, max_bytes)
            && min > max
        {
            self.validation_error = Some(TextKey::ErrFindSizeRange);
            return Err(TextKey::ErrFindSizeRange);
        }

        let content_trimmed = self.content_pattern.trim();
        let content_pattern = (!content_trimmed.is_empty()).then(|| content_trimmed.to_string());

        Ok(SearchQuery {
            root,
            name_pattern: self.name_pattern.trim().to_string(),
            match_mode: self.match_mode,
            case_sensitive: self.case_sensitive,
            min_bytes,
            max_bytes,
            modified_after: None,
            modified_before: None,
            search_in_archives: self.search_in_archives,
            content_pattern,
            content_max_bytes: DEFAULT_CONTENT_MAX_BYTES,
        })
    }
}

fn parse_optional_u64(raw: &str) -> Result<Option<u64>, TextKey> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    trimmed
        .parse::<u64>()
        .map(Some)
        .map_err(|_| TextKey::ErrFindInvalidSize)
}

/// Messages emitted by `view_find_dialog`.
#[derive(Debug, Clone)]
pub enum FindDialogMessage {
    RootChanged(String),
    NamePatternChanged(String),
    MatchModeSelected(NameMatchMode),
    ToggleCaseSensitive(bool),
    ToggleInArchives(bool),
    ContentChanged(String),
    MinBytesChanged(String),
    MaxBytesChanged(String),
    Confirm,
    Cancel,
}

/// Renders the `Find` (`F3`) criteria dialog inside `modal_overlay`.
pub fn view_find_dialog<'a, Message: Clone + 'a>(
    base: Element<'a, Message>,
    state: &'a FindDialogState,
    locale: Locale,
    map_msg: fn(FindDialogMessage) -> Message,
) -> Element<'a, Message> {
    let root_input = text_input("", &state.root_dir)
        .on_input(move |v| map_msg(FindDialogMessage::RootChanged(v)))
        .size(13)
        .padding([6, 8])
        .width(Length::Fill);

    let name_input = text_input(
        i18n::t(locale, TextKey::FindNamePlaceholder),
        &state.name_pattern,
    )
    .on_input(move |v| map_msg(FindDialogMessage::NamePatternChanged(v)))
    .size(13)
    .padding([6, 8])
    .width(Length::Fill);

    let mode_row = row![
        radio(
            i18n::t(locale, TextKey::FindModeGlob),
            NameMatchMode::Glob,
            Some(state.match_mode),
            move |m| map_msg(FindDialogMessage::MatchModeSelected(m)),
        )
        .size(15)
        .text_size(12),
        radio(
            i18n::t(locale, TextKey::FindModeSubstring),
            NameMatchMode::Substring,
            Some(state.match_mode),
            move |m| map_msg(FindDialogMessage::MatchModeSelected(m)),
        )
        .size(15)
        .text_size(12),
        radio(
            i18n::t(locale, TextKey::FindModeRegex),
            NameMatchMode::Regex,
            Some(state.match_mode),
            move |m| map_msg(FindDialogMessage::MatchModeSelected(m)),
        )
        .size(15)
        .text_size(12),
    ]
    .spacing(16)
    .align_y(Alignment::Center);

    let content_input = text_input("", &state.content_pattern)
        .on_input(move |v| map_msg(FindDialogMessage::ContentChanged(v)))
        .size(13)
        .padding([6, 8])
        .width(Length::Fill);

    let min_input = text_input("0", &state.min_bytes_input)
        .on_input(move |v| map_msg(FindDialogMessage::MinBytesChanged(v)))
        .size(13)
        .padding([6, 8])
        .width(Length::Fill);

    let max_input = text_input("", &state.max_bytes_input)
        .on_input(move |v| map_msg(FindDialogMessage::MaxBytesChanged(v)))
        .size(13)
        .padding([6, 8])
        .width(Length::Fill);

    let size_row = row![
        column![
            text(i18n::t(locale, TextKey::LabelFindMinBytes)).size(12),
            min_input
        ]
        .spacing(4)
        .width(Length::Fill),
        column![
            text(i18n::t(locale, TextKey::LabelFindMaxBytes)).size(12),
            max_input
        ]
        .spacing(4)
        .width(Length::Fill),
    ]
    .spacing(12);

    let options_row = row![
        checkbox(
            i18n::t(locale, TextKey::OptFindInArchives),
            state.search_in_archives
        )
        .on_toggle(move |v| map_msg(FindDialogMessage::ToggleInArchives(v)))
        .size(15)
        .text_size(13),
        checkbox(
            i18n::t(locale, TextKey::OptFindCaseSensitive),
            state.case_sensitive
        )
        .on_toggle(move |v| map_msg(FindDialogMessage::ToggleCaseSensitive(v)))
        .size(15)
        .text_size(13),
    ]
    .spacing(20);

    let content = column![
        column![
            text(i18n::t(locale, TextKey::LabelFindNamePattern)).size(12),
            name_input,
        ]
        .spacing(4),
        column![
            text(i18n::t(locale, TextKey::LabelFindMatchMode)).size(12),
            mode_row,
        ]
        .spacing(4),
        column![
            text(i18n::t(locale, TextKey::LabelFindRoot)).size(12),
            root_input,
        ]
        .spacing(4),
        column![
            text(i18n::t(locale, TextKey::LabelFindContent)).size(12),
            content_input,
        ]
        .spacing(4),
        size_row,
        container(options_row).padding([4, 0]),
    ]
    .spacing(10)
    .width(Length::Fill);

    let error_banner = state.validation_error.map(|k| i18n::t(locale, k));

    let find_btn = button(text(i18n::t(locale, TextKey::BtnFindStart)).size(13))
        .padding([6, 16])
        .style(crate::theme::primary_button_style)
        .on_press(map_msg(FindDialogMessage::Confirm));

    let cancel_btn = button(text(i18n::t(locale, TextKey::BtnCancel)).size(13))
        .padding([6, 14])
        .style(crate::theme::tool_button_style)
        .on_press(map_msg(FindDialogMessage::Cancel));

    let footer = row![Space::with_width(Length::Fill), cancel_btn, find_btn]
        .spacing(8)
        .into();

    modal_overlay(
        base,
        i18n::t(locale, TextKey::FindDialogTitle),
        520.0,
        content.into(),
        error_banner,
        footer,
        Some(map_msg(FindDialogMessage::Cancel)),
    )
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn validates_root_size_bounds_and_builds_search_query() {
        let tmp = TempDir::new().expect("tempdir");
        let mut state = FindDialogState::new(tmp.path().to_path_buf());

        state.set_root_dir(String::new());
        assert_eq!(state.validate().err(), Some(TextKey::ErrFindEmptyRoot));

        state.set_root_dir(tmp.path().join("missing").display().to_string());
        assert_eq!(state.validate().err(), Some(TextKey::ErrFindRootNotDir));

        state.set_root_dir(tmp.path().display().to_string());
        state.set_min_bytes("abc".to_string());
        assert_eq!(state.validate().err(), Some(TextKey::ErrFindInvalidSize));

        state.set_min_bytes("500".to_string());
        state.set_max_bytes("100".to_string());
        assert_eq!(state.validate().err(), Some(TextKey::ErrFindSizeRange));

        state.set_max_bytes("1000".to_string());
        state.set_name_pattern("*.rs".to_string());
        state.set_content_pattern("  fn main  ".to_string());
        state.set_match_mode(NameMatchMode::Regex);
        let query = state.validate().expect("valid query");
        assert_eq!(query.name_pattern, "*.rs");
        assert_eq!(query.match_mode, NameMatchMode::Regex);
        assert_eq!(query.min_bytes, Some(500));
        assert_eq!(query.max_bytes, Some(1000));
        assert_eq!(query.content_pattern.as_deref(), Some("fn main"));
    }
}
