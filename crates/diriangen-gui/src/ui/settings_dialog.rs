use diriangen_core::{AppConfig, FormatId};
use iced::widget::{Space, button, checkbox, column, container, pick_list, row, text, text_input};
use iced::{Alignment, Element, Length};

use crate::i18n::{self, Locale, TextKey};
use crate::theme;
use crate::ui::add_dialog::{CompressionLevel, LocalizedChoice};
use crate::ui::modal::modal_overlay;

/// Editable state for the `Options -> Settings...` modal dialog.
#[derive(Debug, Clone)]
pub struct SettingsDialogState {
    pub locale: Locale,
    pub default_format: FormatId,
    pub default_level: CompressionLevel,
    pub show_toolbar_labels: bool,
    pub show_folder_tree: bool,
    pub max_entry_mib: String,
    pub max_total_mib: String,
    pub max_ratio: String,
    pub saved_notice: Option<TextKey>,
}

impl SettingsDialogState {
    pub fn from_config(cfg: &AppConfig, active_locale: Locale) -> Self {
        let mib = 1024 * 1024;
        Self {
            locale: active_locale,
            default_format: cfg.default_format,
            default_level: CompressionLevel::from_level(cfg.default_compression_level),
            show_toolbar_labels: cfg.show_toolbar_labels,
            show_folder_tree: cfg.show_folder_tree,
            max_entry_mib: (cfg.security_limits.max_entry_bytes / mib).to_string(),
            max_total_mib: (cfg.security_limits.max_total_bytes / mib).to_string(),
            max_ratio: cfg
                .security_limits
                .max_compression_ratio
                .unwrap_or(0)
                .to_string(),
            saved_notice: None,
        }
    }

    pub fn apply_to_config(&self, cfg: &mut AppConfig) {
        let mib = 1024u64 * 1024;
        cfg.language = match self.locale {
            Locale::En => "en".to_string(),
            Locale::Es => "es".to_string(),
        };
        cfg.default_format = self.default_format;
        cfg.default_compression_level = self.default_level.level();
        cfg.show_toolbar_labels = self.show_toolbar_labels;
        cfg.show_folder_tree = self.show_folder_tree;
        if let Ok(v) = self.max_entry_mib.trim().parse::<u64>()
            && v > 0
        {
            cfg.security_limits.max_entry_bytes = v.saturating_mul(mib);
        }
        if let Ok(v) = self.max_total_mib.trim().parse::<u64>()
            && v > 0
        {
            cfg.security_limits.max_total_bytes = v.saturating_mul(mib);
        }
        if let Ok(v) = self.max_ratio.trim().parse::<u64>() {
            cfg.security_limits.max_compression_ratio = if v == 0 { None } else { Some(v) };
        }
    }
}

#[derive(Debug, Clone)]
pub enum SettingsDialogMessage {
    LocaleSelected(Locale),
    DefaultFormatSelected(FormatId),
    DefaultLevelSelected(LocalizedChoice<CompressionLevel>),
    ToggleToolbarLabels(bool),
    ToggleFolderTree(bool),
    MaxEntryChanged(String),
    MaxTotalChanged(String),
    MaxRatioChanged(String),
    Save,
    Close,
}

pub fn view_settings_dialog<'a, Message: Clone + 'a>(
    base: Element<'a, Message>,
    state: &'a SettingsDialogState,
    locale: Locale,
    map_msg: fn(SettingsDialogMessage) -> Message,
) -> Element<'a, Message> {
    let lang_row = row![
        text(i18n::t(locale, TextKey::LabelLanguage))
            .size(13)
            .width(Length::Fixed(200.0)),
        button(text("English (EN)").size(12))
            .padding([5, 12])
            .style(if state.locale == Locale::En {
                theme::primary_button_style
            } else {
                theme::tool_button_style
            })
            .on_press(map_msg(SettingsDialogMessage::LocaleSelected(Locale::En))),
        button(text("Español (ES)").size(12))
            .padding([5, 12])
            .style(if state.locale == Locale::Es {
                theme::primary_button_style
            } else {
                theme::tool_button_style
            })
            .on_press(map_msg(SettingsDialogMessage::LocaleSelected(Locale::Es))),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let formats: Vec<FormatId> = FormatId::writable().to_vec();
    let format_choices: Vec<String> = formats
        .iter()
        .map(|f| f.display_name().to_string())
        .collect();
    let selected_fmt_label = state.default_format.display_name().to_string();

    let fmt_row = row![
        text(i18n::t(locale, TextKey::LabelDefaultFormat))
            .size(13)
            .width(Length::Fixed(200.0)),
        pick_list(format_choices, Some(selected_fmt_label), move |label| {
            let fmt = FormatId::writable()
                .iter()
                .copied()
                .find(|f| f.display_name() == label)
                .unwrap_or(FormatId::Zip);
            map_msg(SettingsDialogMessage::DefaultFormatSelected(fmt))
        })
        .text_size(12)
        .width(Length::Fixed(180.0)),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let level_choices: Vec<LocalizedChoice<CompressionLevel>> = CompressionLevel::ALL
        .iter()
        .copied()
        .map(|lvl| LocalizedChoice {
            value: lvl,
            label: i18n::t(locale, lvl.label_key()),
        })
        .collect();
    let selected_level = LocalizedChoice {
        value: state.default_level,
        label: i18n::t(locale, state.default_level.label_key()),
    };

    let level_row = row![
        text(i18n::t(locale, TextKey::LabelDefaultLevel))
            .size(13)
            .width(Length::Fixed(200.0)),
        pick_list(level_choices, Some(selected_level), move |choice| {
            map_msg(SettingsDialogMessage::DefaultLevelSelected(choice))
        })
        .text_size(12)
        .width(Length::Fixed(180.0)),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let ui_checks = column![
        checkbox(
            i18n::t(locale, TextKey::MenuShowToolbarLabels),
            state.show_toolbar_labels,
        )
        .on_toggle(move |v| map_msg(SettingsDialogMessage::ToggleToolbarLabels(v)))
        .size(15)
        .text_size(13),
        checkbox(
            i18n::t(locale, TextKey::MenuShowFolderTree),
            state.show_folder_tree,
        )
        .on_toggle(move |v| map_msg(SettingsDialogMessage::ToggleFolderTree(v)))
        .size(15)
        .text_size(13),
    ]
    .spacing(6);

    let sec_box = container(
        column![
            text(i18n::t(locale, TextKey::LabelSecurityLimits))
                .size(12)
                .color(theme::TEXT_SECONDARY),
            row![
                text(i18n::t(locale, TextKey::LabelMaxEntryMb))
                    .size(12)
                    .width(Length::Fixed(200.0)),
                text_input("2048", &state.max_entry_mib)
                    .on_input(move |v| map_msg(SettingsDialogMessage::MaxEntryChanged(v)))
                    .size(12)
                    .padding([5, 8])
                    .width(Length::Fixed(120.0)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            row![
                text(i18n::t(locale, TextKey::LabelMaxTotalMb))
                    .size(12)
                    .width(Length::Fixed(200.0)),
                text_input("8192", &state.max_total_mib)
                    .on_input(move |v| map_msg(SettingsDialogMessage::MaxTotalChanged(v)))
                    .size(12)
                    .padding([5, 8])
                    .width(Length::Fixed(120.0)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            row![
                text(i18n::t(locale, TextKey::LabelMaxRatio))
                    .size(12)
                    .width(Length::Fixed(200.0)),
                text_input("200", &state.max_ratio)
                    .on_input(move |v| map_msg(SettingsDialogMessage::MaxRatioChanged(v)))
                    .size(12)
                    .padding([5, 8])
                    .width(Length::Fixed(120.0)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        ]
        .spacing(8),
    )
    .width(Length::Fill)
    .padding(10)
    .style(theme::group_box_style);

    let mut body = column![lang_row, fmt_row, level_row, ui_checks, sec_box]
        .spacing(10)
        .width(Length::Fill);

    if let Some(notice) = state.saved_notice {
        body = body.push(
            container(
                text(i18n::t(locale, notice))
                    .size(12)
                    .color(theme::TEXT_SECONDARY),
            )
            .width(Length::Fill)
            .padding([6, 10])
            .style(theme::info_banner_style),
        );
    }

    let footer = row![
        Space::with_width(Length::Fill),
        button(text(i18n::t(locale, TextKey::BtnSaveSettings)).size(13))
            .padding([7, 16])
            .style(theme::primary_button_style)
            .on_press(map_msg(SettingsDialogMessage::Save)),
        button(text(i18n::t(locale, TextKey::BtnClose)).size(13))
            .padding([7, 16])
            .style(theme::tool_button_style)
            .on_press(map_msg(SettingsDialogMessage::Close)),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    modal_overlay(
        base,
        i18n::t(locale, TextKey::SettingsDialogTitle),
        520.0,
        body.into(),
        None,
        footer.into(),
        Some(map_msg(SettingsDialogMessage::Close)),
    )
}
