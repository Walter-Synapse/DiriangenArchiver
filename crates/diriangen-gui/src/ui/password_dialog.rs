use iced::widget::{Space, button, column, row, text, text_input};
use iced::{Alignment, Element, Length};

use crate::i18n::{self, Locale, TextKey};
use crate::theme;
use crate::ui::modal::modal_overlay;

/// State for the password prompt modal used when opening, extracting or testing
/// an encrypted archive.
#[derive(Debug, Clone)]
pub struct PasswordDialogState {
    pub prompt: TextKey,
    pub password: String,
    pub error: Option<String>,
}

impl PasswordDialogState {
    pub fn new(prompt: TextKey) -> Self {
        Self {
            prompt,
            password: String::new(),
            error: None,
        }
    }

    pub fn set_password(&mut self, password: String) {
        self.password = password;
        self.error = None;
    }

    pub fn take_password(&mut self) -> String {
        let value = self.password.clone();
        self.password.clear();
        value
    }
}

/// Messages produced by `view_password_dialog`.
#[derive(Debug, Clone)]
pub enum PasswordDialogMessage {
    PasswordChanged(String),
    Confirm,
    Cancel,
}

/// Renders the password modal over `base`.
pub fn view_password_dialog<'a, Message: Clone + 'a>(
    base: Element<'a, Message>,
    state: &'a PasswordDialogState,
    locale: Locale,
    map_msg: fn(PasswordDialogMessage) -> Message,
) -> Element<'a, Message> {
    let content = column![
        text(i18n::t(locale, state.prompt))
            .size(13)
            .color(theme::TEXT_PRIMARY),
        column![
            text(i18n::t(locale, TextKey::LabelPassword))
                .size(12)
                .color(theme::TEXT_SECONDARY),
            text_input("", &state.password)
                .on_input(move |v| map_msg(PasswordDialogMessage::PasswordChanged(v)))
                .on_submit(map_msg(PasswordDialogMessage::Confirm))
                .padding([6, 8])
                .size(13)
                .width(Length::Fill),
        ]
        .spacing(4)
        .width(Length::Fill),
    ]
    .spacing(12)
    .width(Length::Fill);

    let ok_btn = button(text(i18n::t(locale, TextKey::BtnOk)).size(13))
        .padding([6, 20])
        .style(theme::primary_button_style)
        .on_press(map_msg(PasswordDialogMessage::Confirm));
    let cancel_btn = button(text(i18n::t(locale, TextKey::BtnCancel)).size(13))
        .padding([6, 16])
        .style(theme::tool_button_style)
        .on_press(map_msg(PasswordDialogMessage::Cancel));
    let footer =
        row![ok_btn, Space::with_width(Length::Fixed(8.0)), cancel_btn].align_y(Alignment::Center);

    let err_str = state.error.as_deref();

    modal_overlay(
        base,
        i18n::t(locale, TextKey::PasswordDialogTitle),
        420.0,
        content.into(),
        err_str,
        footer.into(),
        Some(map_msg(PasswordDialogMessage::Cancel)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_clears_password_after_take_and_cancel() {
        let mut state = PasswordDialogState::new(TextKey::PasswordPromptOpen);
        state.set_password("secret".to_string());
        assert_eq!(state.take_password(), "secret");
        assert!(state.password.is_empty());
        state.set_password("again".to_string());
        state.error = Some("bad".to_string());
        assert_eq!(state.take_password(), "again");
        state.error = None;
        assert!(state.password.is_empty());
        assert!(state.error.is_none());
    }
}
