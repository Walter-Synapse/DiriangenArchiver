use diriangen_core::{FormatId, archive_stem_name};
use iced::widget::{button, column, container, mouse_area, opaque, stack, text};
use iced::{Element, Length, Padding};

use crate::i18n::{self, Locale, TextKey};
use crate::theme;

/// Context menu command invoked from `Diriangen Archiver >` on right-click in `FileTable`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContextMenuAction {
    AddToArchive,
    QuickAdd(String),
    CompressAndEmail,
    QuickCompressAndEmail(String),
    ExtractFiles,
    ExtractHere,
    ExtractToSubdir(String),
}

/// A single localized entry in the internal `Diriangen Archiver >` context menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextMenuItem {
    pub label: String,
    pub action: ContextMenuAction,
}

/// Active context menu state positioned near the clicked row.
#[derive(Debug, Clone)]
pub struct ContextMenuState {
    pub items: Vec<ContextMenuItem>,
}

/// Builds the exact `Diriangen Archiver >` context menu items according to whether the
/// selection is an archive or normal files/folders.
pub fn build_context_menu_items(
    is_archive: bool,
    primary_name: &str,
    default_format: FormatId,
    locale: Locale,
) -> Vec<ContextMenuItem> {
    if is_archive {
        let stem = archive_stem_name(std::path::Path::new(primary_name));
        let subdir_label = match locale {
            Locale::En => format!("Extract to \"{stem}\\\""),
            Locale::Es => format!("Extraer en \"{stem}\\\""),
        };
        vec![
            ContextMenuItem {
                label: i18n::t(locale, TextKey::CtxExtractFiles).to_string(),
                action: ContextMenuAction::ExtractFiles,
            },
            ContextMenuItem {
                label: i18n::t(locale, TextKey::CtxExtractHere).to_string(),
                action: ContextMenuAction::ExtractHere,
            },
            ContextMenuItem {
                label: subdir_label,
                action: ContextMenuAction::ExtractToSubdir(stem),
            },
        ]
    } else {
        let stem = std::path::Path::new(primary_name)
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("archive");
        let archive_name = format!("{stem}.{}", default_format.extension());
        let quick_add_label = match locale {
            Locale::En => format!("Add to \"{archive_name}\""),
            Locale::Es => format!("Añadir a \"{archive_name}\""),
        };
        let quick_email_label = match locale {
            Locale::En => format!("Compress to \"{archive_name}\" and email"),
            Locale::Es => format!("Comprimir a \"{archive_name}\" y enviar por correo"),
        };
        vec![
            ContextMenuItem {
                label: i18n::t(locale, TextKey::CtxAddToArchive).to_string(),
                action: ContextMenuAction::AddToArchive,
            },
            ContextMenuItem {
                label: quick_add_label,
                action: ContextMenuAction::QuickAdd(archive_name.clone()),
            },
            ContextMenuItem {
                label: i18n::t(locale, TextKey::CtxCompressAndEmail).to_string(),
                action: ContextMenuAction::CompressAndEmail,
            },
            ContextMenuItem {
                label: quick_email_label,
                action: ContextMenuAction::QuickCompressAndEmail(archive_name),
            },
        ]
    }
}

/// Renders the `Diriangen Archiver >` floating context menu overlay.
pub fn view_context_menu<'a, Message: Clone + 'a>(
    base: Element<'a, Message>,
    state: &'a ContextMenuState,
    on_select: fn(ContextMenuAction) -> Message,
    on_dismiss: Message,
) -> Element<'a, Message> {
    let mut list = column![
        text("Diriangen Archiver >")
            .size(11)
            .color(theme::TEXT_MUTED),
    ]
    .spacing(2);

    for item in &state.items {
        list = list.push(
            button(text(&item.label).size(12).color(theme::TEXT_PRIMARY))
                .width(Length::Fill)
                .padding([6, 10])
                .style(theme::file_row_button_style(false))
                .on_press(on_select(item.action.clone())),
        );
    }

    let menu_card = container(list)
        .width(Length::Fixed(300.0))
        .padding(8)
        .style(theme::modal_card_style);

    let backdrop = mouse_area(
        container(opaque(menu_card))
            .width(Length::Fill)
            .height(Length::Fill)
            .padding(Padding {
                top: 160.0,
                right: 20.0,
                bottom: 20.0,
                left: 160.0,
            }),
    )
    .on_press(on_dismiss);

    stack![base, backdrop].into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_menu_shows_extract_options_for_archives() {
        let items = build_context_menu_items(true, "backup.tar.gz", FormatId::Zip, Locale::En);
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].action, ContextMenuAction::ExtractFiles);
        assert_eq!(items[1].action, ContextMenuAction::ExtractHere);
        assert_eq!(
            items[2].action,
            ContextMenuAction::ExtractToSubdir("backup".to_string())
        );
    }

    #[test]
    fn context_menu_shows_add_and_email_options_for_regular_files() {
        let items = build_context_menu_items(false, "report.pdf", FormatId::Zip, Locale::En);
        assert_eq!(items.len(), 4);
        assert_eq!(items[0].action, ContextMenuAction::AddToArchive);
        assert_eq!(
            items[1].action,
            ContextMenuAction::QuickAdd("report.zip".to_string())
        );
        assert_eq!(items[2].action, ContextMenuAction::CompressAndEmail);
        assert_eq!(
            items[3].action,
            ContextMenuAction::QuickCompressAndEmail("report.zip".to_string())
        );
    }
}
