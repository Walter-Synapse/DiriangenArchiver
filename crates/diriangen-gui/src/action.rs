use iced::keyboard::{self, Key, key::Named};

use crate::i18n::TextKey;

/// Unified application actions shared across toolbar, menus, shortcuts, and wizard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Add,
    ExtractTo,
    Test,
    View,
    Delete,
    DeletePermanent,
    Find,
    Wizard,
    Info,
    Repair,
}

/// Current UI context used to enable or disable `Action` dispatch.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ActionContext {
    pub has_selection: bool,
    pub has_archive_selected: bool,
    pub in_archive: bool,
    pub archive_editable: bool,
    pub in_search: bool,
    pub is_busy: bool,
}

impl Action {
    /// Localized translation key for this action's toolbar/menu label.
    pub fn label_key(self) -> TextKey {
        match self {
            Self::Add => TextKey::ActionAdd,
            Self::ExtractTo => TextKey::ActionExtractTo,
            Self::Test => TextKey::ActionTest,
            Self::View => TextKey::ActionView,
            Self::Delete | Self::DeletePermanent => TextKey::ActionDelete,
            Self::Find => TextKey::ActionFind,
            Self::Wizard => TextKey::ActionWizard,
            Self::Info => TextKey::ActionInfo,
            Self::Repair => TextKey::ActionRepair,
        }
    }

    /// Returns `true` when this action is valid in the given UI context.
    pub fn is_enabled(self, ctx: &ActionContext) -> bool {
        if ctx.is_busy {
            return false;
        }
        if ctx.in_archive {
            return match self {
                Self::ExtractTo
                | Self::Test
                | Self::Repair
                | Self::Find
                | Self::Wizard
                | Self::Info => true,
                Self::View => ctx.has_selection,
                Self::Delete | Self::DeletePermanent => ctx.has_selection && ctx.archive_editable,
                Self::Add => false,
            };
        }
        if ctx.in_search {
            return match self {
                Self::View => ctx.has_selection,
                Self::ExtractTo | Self::Test => ctx.has_archive_selected,
                Self::Find | Self::Wizard | Self::Info => true,
                Self::Add | Self::Delete | Self::DeletePermanent | Self::Repair => false,
            };
        }
        match self {
            Self::Add | Self::View | Self::Delete | Self::DeletePermanent => ctx.has_selection,
            Self::ExtractTo | Self::Test | Self::Repair => ctx.has_archive_selected,
            Self::Find | Self::Wizard | Self::Info => true,
        }
    }

    /// Maps classic keyboard shortcuts to an `Action`.
    pub fn from_shortcut(key: &Key, modifiers: keyboard::Modifiers) -> Option<Self> {
        if modifiers.alt() && !modifiers.control() && !modifiers.logo() {
            if let Key::Character(ch) = key {
                return match ch.to_ascii_lowercase().as_str() {
                    "a" => Some(Self::Add),
                    "e" => Some(Self::ExtractTo),
                    "t" => Some(Self::Test),
                    "v" => Some(Self::View),
                    "i" => Some(Self::Info),
                    "w" => Some(Self::Wizard),
                    "r" => Some(Self::Repair),
                    _ => None,
                };
            }
            return None;
        }

        if modifiers.is_empty()
            && let Key::Named(named) = key
        {
            return match named {
                Named::F3 => Some(Self::Find),
                Named::Delete => Some(Self::Delete),
                _ => None,
            };
        }

        if modifiers == keyboard::Modifiers::SHIFT
            && let Key::Named(Named::Delete) = key
        {
            return Some(Self::DeletePermanent);
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn action_enablement_respects_context() {
        let empty = ActionContext::default();
        assert!(!Action::Add.is_enabled(&empty));
        assert!(!Action::ExtractTo.is_enabled(&empty));
        assert!(!Action::Delete.is_enabled(&empty));
        assert!(Action::Find.is_enabled(&empty));
        assert!(Action::Wizard.is_enabled(&empty));
        assert!(Action::Info.is_enabled(&empty));

        let file_selected = ActionContext {
            has_selection: true,
            has_archive_selected: false,
            in_archive: false,
            archive_editable: false,
            in_search: false,
            is_busy: false,
        };
        assert!(Action::Add.is_enabled(&file_selected));
        assert!(Action::View.is_enabled(&file_selected));
        assert!(Action::Delete.is_enabled(&file_selected));
        assert!(Action::DeletePermanent.is_enabled(&file_selected));
        assert!(!Action::ExtractTo.is_enabled(&file_selected));
        assert!(!Action::Test.is_enabled(&file_selected));

        let archive_selected = ActionContext {
            has_selection: true,
            has_archive_selected: true,
            in_archive: false,
            archive_editable: false,
            in_search: false,
            is_busy: false,
        };
        assert!(Action::ExtractTo.is_enabled(&archive_selected));
        assert!(Action::Test.is_enabled(&archive_selected));
        assert!(Action::Repair.is_enabled(&archive_selected));

        let inside_archive_no_sel = ActionContext {
            has_selection: false,
            has_archive_selected: false,
            in_archive: true,
            archive_editable: true,
            in_search: false,
            is_busy: false,
        };
        assert!(Action::ExtractTo.is_enabled(&inside_archive_no_sel));
        assert!(Action::Test.is_enabled(&inside_archive_no_sel));
        assert!(!Action::Add.is_enabled(&inside_archive_no_sel));
        assert!(!Action::Delete.is_enabled(&inside_archive_no_sel));
        assert!(!Action::View.is_enabled(&inside_archive_no_sel));

        let inside_editable_with_sel = ActionContext {
            has_selection: true,
            has_archive_selected: false,
            in_archive: true,
            archive_editable: true,
            in_search: false,
            is_busy: false,
        };
        assert!(Action::View.is_enabled(&inside_editable_with_sel));
        assert!(Action::Delete.is_enabled(&inside_editable_with_sel));

        let inside_readonly_with_sel = ActionContext {
            has_selection: true,
            has_archive_selected: false,
            in_archive: true,
            archive_editable: false,
            in_search: false,
            is_busy: false,
        };
        assert!(!Action::Delete.is_enabled(&inside_readonly_with_sel));

        let busy = ActionContext {
            has_selection: true,
            has_archive_selected: true,
            in_archive: false,
            archive_editable: false,
            in_search: false,
            is_busy: true,
        };
        assert!(!Action::Add.is_enabled(&busy));
        assert!(!Action::Info.is_enabled(&busy));
    }

    #[test]
    fn shortcut_mapping_matches_winrar_bindings() {
        assert_eq!(
            Action::from_shortcut(&Key::Character("a".into()), keyboard::Modifiers::ALT),
            Some(Action::Add)
        );
        assert_eq!(
            Action::from_shortcut(&Key::Character("E".into()), keyboard::Modifiers::ALT),
            Some(Action::ExtractTo)
        );
        assert_eq!(
            Action::from_shortcut(&Key::Character("t".into()), keyboard::Modifiers::ALT),
            Some(Action::Test)
        );
        assert_eq!(
            Action::from_shortcut(&Key::Character("v".into()), keyboard::Modifiers::ALT),
            Some(Action::View)
        );
        assert_eq!(
            Action::from_shortcut(&Key::Character("i".into()), keyboard::Modifiers::ALT),
            Some(Action::Info)
        );
        assert_eq!(
            Action::from_shortcut(&Key::Character("w".into()), keyboard::Modifiers::ALT),
            Some(Action::Wizard)
        );
        assert_eq!(
            Action::from_shortcut(&Key::Character("r".into()), keyboard::Modifiers::ALT),
            Some(Action::Repair)
        );
        assert_eq!(
            Action::from_shortcut(&Key::Named(Named::F3), keyboard::Modifiers::empty()),
            Some(Action::Find)
        );
        assert_eq!(
            Action::from_shortcut(&Key::Named(Named::Delete), keyboard::Modifiers::empty()),
            Some(Action::Delete)
        );
        assert_eq!(
            Action::from_shortcut(&Key::Named(Named::Delete), keyboard::Modifiers::SHIFT),
            Some(Action::DeletePermanent)
        );
        assert_eq!(
            Action::from_shortcut(&Key::Character("a".into()), keyboard::Modifiers::CTRL),
            None
        );
    }
}
