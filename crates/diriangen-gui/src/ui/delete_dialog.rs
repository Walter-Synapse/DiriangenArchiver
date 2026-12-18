use std::path::PathBuf;

use diriangen_core::{DeleteMode, DeleteSummary};
use iced::widget::{Space, button, checkbox, column, container, row, text};
use iced::{Element, Length};

use crate::i18n::{self, Locale, TextKey};
use crate::theme;
use crate::ui::modal::modal_overlay;
use crate::worker::DeleteTarget;

/// Target scope for the `Delete` confirmation modal.
#[derive(Debug, Clone)]
pub enum DeleteScope {
    Disk {
        paths: Vec<PathBuf>,
        permanent: bool,
    },
    Archive {
        archive_path: PathBuf,
        entries: Vec<String>,
    },
}

/// Pure state machine for the `Delete` confirmation dialog.
#[derive(Debug, Clone)]
pub struct DeleteDialogState {
    pub scope: DeleteScope,
    pub summary: DeleteSummary,
    pub preview_names: Vec<String>,
}

impl DeleteDialogState {
    pub fn new_disk(
        paths: Vec<PathBuf>,
        summary: DeleteSummary,
        preview_names: Vec<String>,
        permanent: bool,
    ) -> Self {
        Self {
            scope: DeleteScope::Disk { paths, permanent },
            summary,
            preview_names,
        }
    }

    pub fn new_archive(
        archive_path: PathBuf,
        entries: Vec<String>,
        summary: DeleteSummary,
        preview_names: Vec<String>,
    ) -> Self {
        Self {
            scope: DeleteScope::Archive {
                archive_path,
                entries,
            },
            summary,
            preview_names,
        }
    }

    pub fn is_archive(&self) -> bool {
        matches!(self.scope, DeleteScope::Archive { .. })
    }

    pub fn is_permanent(&self) -> bool {
        matches!(
            self.scope,
            DeleteScope::Disk {
                permanent: true,
                ..
            }
        )
    }

    pub fn set_permanent(&mut self, permanent: bool) {
        if let DeleteScope::Disk {
            permanent: ref mut p,
            ..
        } = self.scope
        {
            *p = permanent;
        }
    }

    pub fn to_target(&self) -> DeleteTarget {
        match &self.scope {
            DeleteScope::Disk { paths, permanent } => DeleteTarget::Disk {
                paths: paths.clone(),
                mode: if *permanent {
                    DeleteMode::Permanent
                } else {
                    DeleteMode::Trash
                },
            },
            DeleteScope::Archive {
                archive_path,
                entries,
            } => DeleteTarget::Archive {
                archive_path: archive_path.clone(),
                entries: entries.clone(),
            },
        }
    }
}

/// Messages emitted by `view_delete_dialog`.
#[derive(Debug, Clone, Copy)]
pub enum DeleteDialogMessage {
    TogglePermanent(bool),
    Confirm,
    Cancel,
}

/// Renders the `Delete` confirmation dialog over `base` using `modal_overlay`.
pub fn view_delete_dialog<'a, Message: Clone + 'a>(
    base: Element<'a, Message>,
    state: &'a DeleteDialogState,
    locale: Locale,
    map_msg: fn(DeleteDialogMessage) -> Message,
) -> Element<'a, Message> {
    let title = if state.is_archive() {
        i18n::t(locale, TextKey::DeleteArchiveDialogTitle)
    } else {
        i18n::t(locale, TextKey::DeleteDialogTitle)
    };

    let summary_text = i18n::delete_summary_line(
        locale,
        state.summary.files,
        state.summary.dirs,
        state.summary.total_bytes,
    );

    let mut preview_col = column![text(summary_text).size(13).color(theme::TEXT_PRIMARY),]
        .spacing(6)
        .width(Length::Fill);

    for name in state.preview_names.iter().take(5) {
        preview_col = preview_col.push(
            text(format!("• {name}"))
                .size(12)
                .color(theme::TEXT_SECONDARY),
        );
    }
    if state.preview_names.len() > 5 {
        preview_col = preview_col.push(
            text(format!("... (+{})", state.preview_names.len() - 5))
                .size(11)
                .color(theme::TEXT_MUTED),
        );
    }

    let mut content = column![
        container(preview_col)
            .width(Length::Fill)
            .padding(10)
            .style(theme::group_box_style),
    ]
    .spacing(10)
    .width(Length::Fill);

    if let DeleteScope::Disk { permanent, .. } = &state.scope {
        content = content.push(
            checkbox(i18n::t(locale, TextKey::OptDeletePermanent), *permanent)
                .on_toggle(move |v| map_msg(DeleteDialogMessage::TogglePermanent(v)))
                .size(15)
                .text_size(13),
        );
    }

    let (banner_text, is_danger) = if state.is_archive() {
        (i18n::t(locale, TextKey::NoticeDeleteArchiveWarning), true)
    } else if state.is_permanent() {
        (i18n::t(locale, TextKey::NoticeDeletePermanentWarning), true)
    } else {
        (i18n::t(locale, TextKey::NoticeDeleteTrash), false)
    };

    let banner = container(text(banner_text).size(12).color(if is_danger {
        theme::ERROR_TEXT
    } else {
        theme::TEXT_SECONDARY
    }))
    .width(Length::Fill)
    .padding([8, 10])
    .style(if is_danger {
        theme::error_banner_style
    } else {
        theme::info_banner_style
    });

    content = content.push(banner);

    let confirm_btn = button(text(i18n::t(locale, TextKey::BtnDeleteConfirm)).size(13))
        .padding([6, 16])
        .style(theme::primary_button_style)
        .on_press(map_msg(DeleteDialogMessage::Confirm));

    let cancel_btn = button(text(i18n::t(locale, TextKey::BtnCancel)).size(13))
        .padding([6, 14])
        .style(theme::tool_button_style)
        .on_press(map_msg(DeleteDialogMessage::Cancel));

    let footer = row![Space::with_width(Length::Fill), cancel_btn, confirm_btn]
        .spacing(8)
        .into();

    modal_overlay(
        base,
        title,
        460.0,
        content.into(),
        None,
        footer,
        Some(map_msg(DeleteDialogMessage::Cancel)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delete_dialog_toggles_trash_vs_permanent_and_builds_archive_target() {
        let mut disk_state = DeleteDialogState::new_disk(
            vec![PathBuf::from("a.txt")],
            DeleteSummary {
                files: 1,
                dirs: 0,
                total_bytes: 128,
            },
            vec!["a.txt".to_string()],
            false,
        );

        assert!(!disk_state.is_archive());
        assert!(!disk_state.is_permanent());
        assert!(matches!(
            disk_state.to_target(),
            DeleteTarget::Disk {
                mode: DeleteMode::Trash,
                ..
            }
        ));

        disk_state.set_permanent(true);
        assert!(disk_state.is_permanent());
        assert!(matches!(
            disk_state.to_target(),
            DeleteTarget::Disk {
                mode: DeleteMode::Permanent,
                ..
            }
        ));

        let archive_state = DeleteDialogState::new_archive(
            PathBuf::from("pkg.zip"),
            vec!["docs/old.txt".to_string()],
            DeleteSummary {
                files: 1,
                dirs: 0,
                total_bytes: 64,
            },
            vec!["old.txt".to_string()],
        );
        assert!(archive_state.is_archive());
        assert!(matches!(
            archive_state.to_target(),
            DeleteTarget::Archive { .. }
        ));
    }
}
