use std::path::PathBuf;

use diriangen_core::FormatId;
use iced::widget::{Space, button, column, container, radio, row, text, text_input};
use iced::{Element, Length};

use crate::i18n::{self, Locale, TextKey};
use crate::theme;
use crate::ui::modal::modal_overlay;

/// Goal chosen in Step 1 of the guided `Wizard`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WizardIntent {
    UnpackArchive,
    CreateArchive,
    AddToExisting,
}

/// State machine for the step-by-step `Wizard` modal dialog.
#[derive(Debug, Clone)]
pub struct WizardDialogState {
    pub step: u8,
    pub intent: WizardIntent,
    pub target_path: String,
    pub format: FormatId,
    pub sources: Vec<PathBuf>,
    pub selected_archive: Option<PathBuf>,
    pub base_dir: PathBuf,
}

impl WizardDialogState {
    pub fn new(
        base_dir: PathBuf,
        sources: Vec<PathBuf>,
        selected_archive: Option<PathBuf>,
        default_format: FormatId,
    ) -> Self {
        let intent = if selected_archive.is_some() {
            WizardIntent::UnpackArchive
        } else {
            WizardIntent::CreateArchive
        };
        let target_path = match intent {
            WizardIntent::UnpackArchive => base_dir.display().to_string(),
            WizardIntent::CreateArchive | WizardIntent::AddToExisting => base_dir
                .join(format!("archive.{}", default_format.extension()))
                .display()
                .to_string(),
        };
        Self {
            step: 1,
            intent,
            target_path,
            format: default_format,
            sources,
            selected_archive,
            base_dir,
        }
    }

    pub fn set_intent(&mut self, intent: WizardIntent) {
        self.intent = intent;
        self.target_path = match intent {
            WizardIntent::UnpackArchive => self.base_dir.display().to_string(),
            WizardIntent::CreateArchive | WizardIntent::AddToExisting => self
                .base_dir
                .join(format!("archive.{}", self.format.extension()))
                .display()
                .to_string(),
        };
    }

    pub fn next_step(&mut self) {
        if self.step < 2 {
            self.step = self.step.saturating_add(1);
        }
    }

    pub fn prev_step(&mut self) {
        if self.step > 1 {
            self.step = self.step.saturating_sub(1);
        }
    }
}

#[derive(Debug, Clone)]
pub enum WizardDialogMessage {
    SelectIntent(WizardIntent),
    TargetPathChanged(String),
    FormatSelected(FormatId),
    Back,
    Next,
    Finish,
    Cancel,
}

pub fn view_wizard_dialog<'a, Message: Clone + 'a>(
    base: Element<'a, Message>,
    state: &'a WizardDialogState,
    locale: Locale,
    map_msg: fn(WizardDialogMessage) -> Message,
) -> Element<'a, Message> {
    let body: Element<'a, Message> = if state.step == 1 {
        column![
            text(i18n::t(locale, TextKey::WizardStep1Prompt))
                .size(14)
                .color(theme::TEXT_PRIMARY),
            radio(
                i18n::t(locale, TextKey::WizardUnpack),
                WizardIntent::UnpackArchive,
                Some(state.intent),
                move |v| map_msg(WizardDialogMessage::SelectIntent(v)),
            )
            .size(16)
            .text_size(13),
            radio(
                i18n::t(locale, TextKey::WizardCreate),
                WizardIntent::CreateArchive,
                Some(state.intent),
                move |v| map_msg(WizardDialogMessage::SelectIntent(v)),
            )
            .size(16)
            .text_size(13),
            radio(
                i18n::t(locale, TextKey::WizardAddExisting),
                WizardIntent::AddToExisting,
                Some(state.intent),
                move |v| map_msg(WizardDialogMessage::SelectIntent(v)),
            )
            .size(16)
            .text_size(13),
        ]
        .spacing(10)
        .into()
    } else {
        let label = match state.intent {
            WizardIntent::UnpackArchive => i18n::t(locale, TextKey::LabelDestPath),
            WizardIntent::CreateArchive | WizardIntent::AddToExisting => {
                i18n::t(locale, TextKey::LabelArchiveName)
            }
        };
        let mut step2 = column![
            text(label).size(13).color(theme::TEXT_PRIMARY),
            text_input("", &state.target_path)
                .on_input(move |v| map_msg(WizardDialogMessage::TargetPathChanged(v)))
                .size(13)
                .padding([7, 10])
                .width(Length::Fill),
        ]
        .spacing(10);

        if state.intent != WizardIntent::UnpackArchive {
            let mut fmt_row = row![].spacing(10);
            for &fmt in FormatId::writable() {
                fmt_row = fmt_row.push(
                    radio(fmt.display_name(), fmt, Some(state.format), move |f| {
                        map_msg(WizardDialogMessage::FormatSelected(f))
                    })
                    .size(15)
                    .text_size(12),
                );
            }
            step2 = step2.push(
                container(fmt_row)
                    .width(Length::Fill)
                    .padding(8)
                    .style(theme::group_box_style),
            );
        }

        step2.into()
    };

    let mut footer = row![Space::with_width(Length::Fill)].spacing(8);
    if state.step > 1 {
        footer = footer.push(
            button(text(i18n::t(locale, TextKey::BtnBack)).size(13))
                .padding([7, 14])
                .style(theme::tool_button_style)
                .on_press(map_msg(WizardDialogMessage::Back)),
        );
    }
    if state.step < 2 {
        footer = footer.push(
            button(text(i18n::t(locale, TextKey::BtnNext)).size(13))
                .padding([7, 14])
                .style(theme::primary_button_style)
                .on_press(map_msg(WizardDialogMessage::Next)),
        );
    } else {
        footer = footer.push(
            button(text(i18n::t(locale, TextKey::BtnFinish)).size(13))
                .padding([7, 14])
                .style(theme::primary_button_style)
                .on_press(map_msg(WizardDialogMessage::Finish)),
        );
    }
    footer = footer.push(
        button(text(i18n::t(locale, TextKey::BtnCancel)).size(13))
            .padding([7, 14])
            .style(theme::tool_button_style)
            .on_press(map_msg(WizardDialogMessage::Cancel)),
    );

    modal_overlay(
        base,
        i18n::t(locale, TextKey::WizardTitle),
        480.0,
        body,
        None,
        footer.into(),
        Some(map_msg(WizardDialogMessage::Cancel)),
    )
}
