use std::collections::BTreeSet;

use diriangen_core::{EntryKind, FileEntry};
use iced::keyboard;

/// Summary of the currently selected filesystem entries (excluding `..`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SelectionSummary {
    pub count: usize,
    pub files: usize,
    pub dirs: usize,
    pub bytes: u64,
}

/// Manages single, `Ctrl+Click` toggle, `Shift+Click` range, and `Ctrl+A` multi-selection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SelectionState {
    selected: BTreeSet<usize>,
    anchor: Option<usize>,
    focus: Option<usize>,
}

impl SelectionState {
    /// Creates an empty selection state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Updates selection state for a row click with keyboard modifiers.
    pub fn click(&mut self, idx: usize, modifiers: keyboard::Modifiers, entries_len: usize) {
        if entries_len == 0 || idx >= entries_len {
            return;
        }

        if modifiers.shift() {
            let anchor = self.anchor.unwrap_or(idx).min(entries_len - 1);
            let (start, end) = if anchor <= idx {
                (anchor, idx)
            } else {
                (idx, anchor)
            };
            self.selected.clear();
            for i in start..=end {
                self.selected.insert(i);
            }
            self.anchor = Some(anchor);
            self.focus = Some(idx);
        } else if modifiers.command() {
            if !self.selected.remove(&idx) {
                self.selected.insert(idx);
            }
            self.anchor = Some(idx);
            self.focus = Some(idx);
        } else {
            self.selected.clear();
            self.selected.insert(idx);
            self.anchor = Some(idx);
            self.focus = Some(idx);
        }
    }

    /// Selects all entries except `EntryKind::ParentDir` (`..`).
    pub fn select_all(&mut self, entries: &[FileEntry]) {
        self.selected.clear();
        let mut first = None;
        let mut last = None;

        for (idx, entry) in entries.iter().enumerate() {
            if entry.kind != EntryKind::ParentDir {
                self.selected.insert(idx);
                if first.is_none() {
                    first = Some(idx);
                }
                last = Some(idx);
            }
        }

        self.anchor = first;
        self.focus = last;
    }

    /// Resets selection when navigating to a new directory listing.
    pub fn reset_for_entries(&mut self, entries: &[FileEntry]) {
        self.selected.clear();
        if entries.is_empty() {
            self.anchor = None;
            self.focus = None;
        } else {
            self.selected.insert(0);
            self.anchor = Some(0);
            self.focus = Some(0);
        }
    }

    /// Re-maps selection, anchor and focus after the rows were reordered by a permutation
    /// where `order[new_pos] == old_idx` (see `file_table::sorted_order`).
    pub fn remap(&mut self, order: &[usize]) {
        let mut inverse = vec![usize::MAX; order.len()];
        for (new_pos, &old_idx) in order.iter().enumerate() {
            if let Some(slot) = inverse.get_mut(old_idx) {
                *slot = new_pos;
            }
        }
        let map = |i: usize| inverse.get(i).copied().filter(|&p| p != usize::MAX);
        self.selected = self.selected.iter().filter_map(|&i| map(i)).collect();
        self.anchor = self.anchor.and_then(map);
        self.focus = self.focus.and_then(map);
    }

    /// Returns the currently focused row index (keyboard cursor), if any.
    pub fn focus_index(&self) -> Option<usize> {
        self.focus
    }

    /// Returns `true` if row `idx` is currently selected.
    pub fn is_selected(&self, idx: usize) -> bool {
        self.selected.contains(&idx)
    }

    /// Returns the currently focused row index, if any.
    #[cfg(test)]
    pub fn focus(&self) -> Option<usize> {
        self.focus
    }

    /// Returns the first selected index, if any.
    pub fn first_selected(&self) -> Option<usize> {
        self.selected.iter().next().copied()
    }

    /// Returns all currently selected row indices in ascending order.
    pub fn selected_indices(&self) -> Vec<usize> {
        self.selected.iter().copied().collect()
    }

    /// Restores selection to `prev_idx.min(entries.len() - 1)` when possible,
    /// falling back to `reset_for_entries`.
    pub fn restore_index(&mut self, prev_idx: Option<usize>, entries: &[FileEntry]) {
        if entries.is_empty() {
            self.reset_for_entries(entries);
            return;
        }
        if let Some(prev) = prev_idx {
            let clamped = prev.min(entries.len().saturating_sub(1));
            self.selected.clear();
            self.selected.insert(clamped);
            self.anchor = Some(clamped);
            self.focus = Some(clamped);
        } else {
            self.reset_for_entries(entries);
        }
    }

    /// Returns references to all selected entries excluding `EntryKind::ParentDir`.
    pub fn selected_entries<'a>(&self, entries: &'a [FileEntry]) -> Vec<&'a FileEntry> {
        self.selected
            .iter()
            .filter_map(|&idx| entries.get(idx))
            .filter(|entry| entry.kind != EntryKind::ParentDir)
            .collect()
    }

    /// Computes item counts and byte totals for the current selection (excluding `..`).
    pub fn summary(&self, entries: &[FileEntry]) -> SelectionSummary {
        let mut summary = SelectionSummary::default();

        for entry in self.selected_entries(entries) {
            summary.count = summary.count.saturating_add(1);
            match entry.kind {
                EntryKind::Directory => {
                    summary.dirs = summary.dirs.saturating_add(1);
                }
                EntryKind::ParentDir => {}
                EntryKind::Archive | EntryKind::Config | EntryKind::File => {
                    summary.files = summary.files.saturating_add(1);
                    if let Some(size) = entry.size {
                        summary.bytes = summary.bytes.saturating_add(size);
                    }
                }
            }
        }

        summary
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn make_entry(name: &str, kind: EntryKind, size: Option<u64>) -> FileEntry {
        FileEntry {
            name: name.to_string(),
            path: PathBuf::from(name),
            kind,
            size,
            type_label: String::new(),
            modified: String::new(),
        }
    }

    fn sample_entries() -> Vec<FileEntry> {
        vec![
            make_entry("..", EntryKind::ParentDir, None),
            make_entry("docs", EntryKind::Directory, None),
            make_entry("alpha.txt", EntryKind::File, Some(100)),
            make_entry("beta.zip", EntryKind::Archive, Some(250)),
            make_entry("gamma.cfg", EntryKind::Config, Some(50)),
        ]
    }

    #[test]
    fn single_click_replaces_selection() {
        let entries = sample_entries();
        let mut sel = SelectionState::new();

        sel.click(1, keyboard::Modifiers::default(), entries.len());
        assert!(sel.is_selected(1));
        assert_eq!(sel.focus(), Some(1));

        sel.click(3, keyboard::Modifiers::default(), entries.len());
        assert!(!sel.is_selected(1));
        assert!(sel.is_selected(3));
        assert_eq!(sel.focus(), Some(3));
    }

    #[test]
    fn ctrl_click_toggles_items() {
        let entries = sample_entries();
        let mut sel = SelectionState::new();

        sel.click(2, keyboard::Modifiers::default(), entries.len());
        sel.click(4, keyboard::Modifiers::COMMAND, entries.len());
        assert!(sel.is_selected(2));
        assert!(sel.is_selected(4));

        sel.click(2, keyboard::Modifiers::COMMAND, entries.len());
        assert!(!sel.is_selected(2));
        assert!(sel.is_selected(4));
    }

    #[test]
    fn shift_click_selects_forward_and_backward_range() {
        let entries = sample_entries();
        let mut sel = SelectionState::new();

        sel.click(2, keyboard::Modifiers::default(), entries.len());
        sel.click(4, keyboard::Modifiers::SHIFT, entries.len());
        assert!(!sel.is_selected(1));
        assert!(sel.is_selected(2));
        assert!(sel.is_selected(3));
        assert!(sel.is_selected(4));

        // Backward range from preserved anchor (2) to index 1
        sel.click(1, keyboard::Modifiers::SHIFT, entries.len());
        assert!(sel.is_selected(1));
        assert!(sel.is_selected(2));
        assert!(!sel.is_selected(3));
        assert!(!sel.is_selected(4));
    }

    #[test]
    fn select_all_excludes_parent_dir() {
        let entries = sample_entries();
        let mut sel = SelectionState::new();

        sel.select_all(&entries);
        assert!(!sel.is_selected(0));
        assert!(sel.is_selected(1));
        assert!(sel.is_selected(2));
        assert!(sel.is_selected(3));
        assert!(sel.is_selected(4));

        let summary = sel.summary(&entries);
        assert_eq!(summary.count, 4);
        assert_eq!(summary.dirs, 1);
        assert_eq!(summary.files, 3);
        assert_eq!(summary.bytes, 400);
    }

    #[test]
    fn summary_excludes_parent_dir_even_if_row_zero_is_selected() {
        let entries = sample_entries();
        let mut sel = SelectionState::new();
        sel.reset_for_entries(&entries);

        assert!(sel.is_selected(0));
        assert!(sel.selected_entries(&entries).is_empty());
        assert_eq!(sel.summary(&entries), SelectionSummary::default());
    }

    #[test]
    fn restore_index_clamps_to_remaining_entries() {
        let entries = sample_entries();
        let mut sel = SelectionState::new();
        sel.click(3, keyboard::Modifiers::default(), entries.len());
        assert_eq!(sel.first_selected(), Some(3));

        sel.restore_index(Some(10), &entries);
        assert!(sel.is_selected(4));
        assert_eq!(sel.first_selected(), Some(4));

        sel.restore_index(Some(2), &entries);
        assert!(sel.is_selected(2));
    }
}
