//! Pure state for the interactive `FileTable`: natural sort, multi-column ordering,
//! resizable column widths and row virtualization math.
//!
//! Everything in this module is UI-framework agnostic so it can be unit-tested without
//! spinning up `iced`.

use std::cmp::Ordering;

use chrono::NaiveDateTime;

/// Fixed height (in logical pixels) of every row in the table. Virtualization relies on it.
pub const ROW_HEIGHT: f32 = 30.0;
/// Extra rows rendered above/below the viewport to avoid flicker while scrolling.
pub const OVERSCAN_ROWS: usize = 8;
/// Minimum and maximum widths (px) a resizable column may take.
pub const MIN_COLUMN_WIDTH: f32 = 48.0;
pub const MAX_COLUMN_WIDTH: f32 = 900.0;

/// Sortable table columns. Not every column is visible in every table mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SortColumn {
    Name,
    Size,
    Packed,
    Type,
    Modified,
    Crc,
    Location,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortDirection {
    Ascending,
    Descending,
}

impl SortDirection {
    pub fn toggled(self) -> Self {
        match self {
            Self::Ascending => Self::Descending,
            Self::Descending => Self::Ascending,
        }
    }

    /// Visual indicator appended to the active header.
    pub fn indicator(self) -> &'static str {
        match self {
            Self::Ascending => "^",
            Self::Descending => "v",
        }
    }
}

/// Active ordering of the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SortState {
    pub column: SortColumn,
    pub direction: SortDirection,
}

impl Default for SortState {
    fn default() -> Self {
        Self {
            column: SortColumn::Name,
            direction: SortDirection::Ascending,
        }
    }
}

impl SortState {
    /// Header click semantics: clicking the active column flips direction, clicking a new
    /// column selects it in ascending order.
    pub fn clicked(&mut self, column: SortColumn) {
        if self.column == column {
            self.direction = self.direction.toggled();
        } else {
            self.column = column;
            self.direction = SortDirection::Ascending;
        }
    }

    pub fn indicator_for(&self, column: SortColumn) -> Option<&'static str> {
        (self.column == column).then(|| self.direction.indicator())
    }
}

/// Grouping applied before any column comparison (They keep `..` first, then folders).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RowGroup {
    Parent = 0,
    Folder = 1,
    File = 2,
}

/// Pre-computed comparison keys for one table row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SortKey {
    pub group: RowGroup,
    pub name: String,
    pub size: Option<u64>,
    pub packed: Option<u64>,
    pub type_label: String,
    pub modified: String,
    pub crc: Option<u32>,
    pub location: String,
}

impl SortKey {
    #[cfg(test)]
    pub fn named(group: RowGroup, name: impl Into<String>) -> Self {
        Self {
            group,
            name: name.into(),
            size: None,
            packed: None,
            type_label: String::new(),
            modified: String::new(),
            crc: None,
            location: String::new(),
        }
    }
}

/// Natural ("human") string ordering: case-insensitive, digit runs compared numerically,
/// so `file2` sorts before `file10`. Ties are broken by a plain byte comparison to keep
/// the ordering total and deterministic.
pub fn natural_cmp(a: &str, b: &str) -> Ordering {
    let mut ai = a.chars().peekable();
    let mut bi = b.chars().peekable();
    loop {
        match (ai.peek().copied(), bi.peek().copied()) {
            (None, None) => break,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(ca), Some(cb)) => {
                if ca.is_ascii_digit() && cb.is_ascii_digit() {
                    let da = take_digits(&mut ai);
                    let db = take_digits(&mut bi);
                    let ta = da.trim_start_matches('0');
                    let tb = db.trim_start_matches('0');
                    let ord = ta.len().cmp(&tb.len()).then_with(|| ta.cmp(tb));
                    if ord != Ordering::Equal {
                        return ord;
                    }
                    // Fewer leading zeros first ("1" < "01").
                    let ord = da.len().cmp(&db.len());
                    if ord != Ordering::Equal {
                        return ord;
                    }
                } else {
                    let la = ca.to_lowercase();
                    let lb = cb.to_lowercase();
                    let ord = la.cmp(lb);
                    if ord != Ordering::Equal {
                        return ord;
                    }
                    ai.next();
                    bi.next();
                }
            }
        }
    }
    a.cmp(b)
}

fn take_digits(it: &mut std::iter::Peekable<std::str::Chars<'_>>) -> String {
    let mut out = String::new();
    while let Some(c) = it.peek().copied() {
        if c.is_ascii_digit() {
            out.push(c);
            it.next();
        } else {
            break;
        }
    }
    out
}

/// Parses the display timestamps used across listings into a sortable integer.
pub fn parse_modified(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    const FORMATS: [&str; 5] = [
        "%m/%d/%Y %I:%M %p",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%dT%H:%M:%S",
        "%d/%m/%Y %H:%M",
    ];
    FORMATS
        .iter()
        .find_map(|f| NaiveDateTime::parse_from_str(s, f).ok())
        .map(|dt| dt.and_utc().timestamp())
}

fn cmp_opt<T: Ord>(a: &Option<T>, b: &Option<T>) -> Ordering {
    match (a, b) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (Some(x), Some(y)) => x.cmp(y),
    }
}

fn compare_column(a: &SortKey, b: &SortKey, column: SortColumn) -> Ordering {
    match column {
        SortColumn::Name => natural_cmp(&a.name, &b.name),
        SortColumn::Size => cmp_opt(&a.size, &b.size),
        SortColumn::Packed => cmp_opt(&a.packed, &b.packed),
        SortColumn::Type => natural_cmp(&a.type_label, &b.type_label),
        SortColumn::Modified => match (parse_modified(&a.modified), parse_modified(&b.modified)) {
            (Some(x), Some(y)) => x.cmp(&y),
            (None, Some(_)) => Ordering::Less,
            (Some(_), None) => Ordering::Greater,
            (None, None) => a.modified.cmp(&b.modified),
        },
        SortColumn::Crc => cmp_opt(&a.crc, &b.crc),
        SortColumn::Location => natural_cmp(&a.location, &b.location),
    }
}

/// Multi-criteria comparison: group first (never reversed), then the active column in the
/// requested direction, then natural name ascending as a stable tie-breaker.
pub fn compare_keys(a: &SortKey, b: &SortKey, sort: SortState) -> Ordering {
    a.group.cmp(&b.group).then_with(|| {
        let primary = compare_column(a, b, sort.column);
        let primary = match sort.direction {
            SortDirection::Ascending => primary,
            SortDirection::Descending => primary.reverse(),
        };
        primary.then_with(|| natural_cmp(&a.name, &b.name))
    })
}

/// Returns the permutation `order` such that `keys[order[i]]` is the i-th row once sorted.
pub fn sorted_order(keys: &[SortKey], sort: SortState) -> Vec<usize> {
    let mut order: Vec<usize> = (0..keys.len()).collect();
    order.sort_by(|&x, &y| match (keys.get(x), keys.get(y)) {
        (Some(a), Some(b)) => compare_keys(a, b, sort),
        _ => Ordering::Equal,
    });
    order
}

/// Applies a permutation produced by [`sorted_order`] to a parallel vector. Vectors whose
/// length does not match are left untouched (defensive: never panic on drift).
pub fn apply_order<T>(items: &mut Vec<T>, order: &[usize]) {
    if items.len() != order.len() {
        return;
    }
    let mut slots: Vec<Option<T>> = std::mem::take(items).into_iter().map(Some).collect();
    let mut out = Vec::with_capacity(slots.len());
    for &idx in order {
        if let Some(item) = slots.get_mut(idx).and_then(Option::take) {
            out.push(item);
        }
    }
    *items = out;
}

/// Maps old row indices to their new position after applying `order`.
#[cfg(test)]
pub fn remap_indices(old: &[usize], order: &[usize]) -> Vec<usize> {
    let mut inverse = vec![usize::MAX; order.len()];
    for (new_pos, &old_idx) in order.iter().enumerate() {
        if let Some(slot) = inverse.get_mut(old_idx) {
            *slot = new_pos;
        }
    }
    old.iter()
        .filter_map(|&i| inverse.get(i).copied().filter(|&p| p != usize::MAX))
        .collect()
}

/// Visible row window computed from the scroll viewport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RowWindow {
    pub start: usize,
    pub end: usize,
}

impl RowWindow {
    pub fn top_padding(&self) -> f32 {
        self.start as f32 * ROW_HEIGHT
    }

    pub fn bottom_padding(&self, total: usize) -> f32 {
        total.saturating_sub(self.end) as f32 * ROW_HEIGHT
    }
}

/// Computes which rows intersect the viewport (plus overscan). Only these rows are built
/// as widgets, keeping frame cost `O(visible)` instead of `O(total)`.
pub fn visible_window(total: usize, scroll_offset: f32, viewport_height: f32) -> RowWindow {
    if total == 0 {
        return RowWindow { start: 0, end: 0 };
    }
    let offset = if scroll_offset.is_finite() {
        scroll_offset.max(0.0)
    } else {
        0.0
    };
    let height = if viewport_height.is_finite() && viewport_height > 0.0 {
        viewport_height
    } else {
        // Before the first viewport report, assume a tall window.
        1200.0
    };
    let first = (offset / ROW_HEIGHT).floor() as usize;
    let count = (height / ROW_HEIGHT).ceil() as usize;
    let start = first.saturating_sub(OVERSCAN_ROWS).min(total);
    let end = first
        .saturating_add(count)
        .saturating_add(OVERSCAN_ROWS)
        .min(total);
    RowWindow {
        start,
        end: end.max(start),
    }
}

/// Scroll offset needed so that `row` is fully visible, or `None` if it already is.
pub fn scroll_to_reveal(row: usize, scroll_offset: f32, viewport_height: f32) -> Option<f32> {
    let top = row as f32 * ROW_HEIGHT;
    let bottom = top + ROW_HEIGHT;
    if top < scroll_offset {
        Some(top)
    } else if viewport_height > 0.0 && bottom > scroll_offset + viewport_height {
        Some((bottom - viewport_height).max(0.0))
    } else {
        None
    }
}

/// Column layout for one table mode: first column fills, the rest have pixel widths.
#[derive(Debug, Clone, PartialEq)]
pub struct ColumnLayout {
    pub columns: Vec<SortColumn>,
    /// Width per column; index 0 is ignored (the name column fills remaining space).
    pub widths: Vec<f32>,
}

impl ColumnLayout {
    pub fn new(columns: Vec<SortColumn>, widths: Vec<f32>) -> Self {
        Self { columns, widths }
    }

    pub fn width(&self, idx: usize) -> f32 {
        self.widths.get(idx).copied().unwrap_or(120.0)
    }

    /// Resizes by dragging the divider on the right edge of column `idx` by `delta` px.
    /// Fixed columns grow/shrink directly; the filling name column instead shrinks/grows
    /// its right neighbour so the divider follows the cursor.
    pub fn drag_divider(&mut self, idx: usize, delta: f32) {
        if !delta.is_finite() {
            return;
        }
        let (target, signed) = if idx == 0 { (1, -delta) } else { (idx, delta) };
        if let Some(w) = self.widths.get_mut(target) {
            *w = (*w + signed).clamp(MIN_COLUMN_WIDTH, MAX_COLUMN_WIDTH);
        }
    }
}

/// Resizable layouts for the three table modes.
#[derive(Debug, Clone, PartialEq)]
pub struct TableLayouts {
    pub disk: ColumnLayout,
    pub archive: ColumnLayout,
    pub search: ColumnLayout,
}

impl Default for TableLayouts {
    fn default() -> Self {
        use SortColumn::*;
        Self {
            disk: ColumnLayout::new(
                vec![Name, Size, Type, Modified],
                vec![0.0, 130.0, 200.0, 170.0],
            ),
            archive: ColumnLayout::new(
                vec![Name, Size, Packed, Type, Modified, Crc],
                vec![0.0, 110.0, 110.0, 150.0, 160.0, 100.0],
            ),
            search: ColumnLayout::new(
                vec![Name, Size, Location, Modified],
                vec![0.0, 110.0, 320.0, 160.0],
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names_sorted(mut v: Vec<&str>) -> Vec<&str> {
        v.sort_by(|a, b| natural_cmp(a, b));
        v
    }

    #[test]
    fn natural_sort_orders_digit_runs_numerically() {
        assert_eq!(
            names_sorted(vec!["file10", "file2", "file1", "File3", "file02"]),
            vec!["file1", "file2", "file02", "File3", "file10"]
        );
        assert_eq!(natural_cmp("a", "a"), Ordering::Equal);
        assert_eq!(natural_cmp("a", "ab"), Ordering::Less);
        assert_eq!(natural_cmp("img9.png", "img10.png"), Ordering::Less);
        assert_eq!(natural_cmp("v1.10", "v1.9"), Ordering::Greater);
        // Huge digit runs do not overflow.
        assert_eq!(
            natural_cmp("x99999999999999999999999", "x100000000000000000000000"),
            Ordering::Less
        );
    }

    #[test]
    fn natural_sort_is_case_insensitive_but_total() {
        assert_eq!(natural_cmp("apple", "Banana"), Ordering::Less);
        assert_ne!(natural_cmp("abc", "ABC"), Ordering::Equal);
    }

    fn key(group: RowGroup, name: &str, size: Option<u64>, modified: &str) -> SortKey {
        SortKey {
            size,
            modified: modified.to_string(),
            ..SortKey::named(group, name)
        }
    }

    #[test]
    fn groups_are_never_reversed_and_ties_use_name() {
        let keys = vec![
            key(RowGroup::File, "b10.txt", Some(5), ""),
            key(RowGroup::Parent, "..", None, ""),
            key(RowGroup::File, "b2.txt", Some(5), ""),
            key(RowGroup::Folder, "zeta", None, ""),
            key(RowGroup::File, "a.txt", Some(100), ""),
        ];
        let desc = SortState {
            column: SortColumn::Size,
            direction: SortDirection::Descending,
        };
        let order = sorted_order(&keys, desc);
        let names: Vec<&str> = order.iter().map(|&i| keys[i].name.as_str()).collect();
        assert_eq!(names, vec!["..", "zeta", "a.txt", "b2.txt", "b10.txt"]);

        let asc = SortState {
            column: SortColumn::Size,
            direction: SortDirection::Ascending,
        };
        let order = sorted_order(&keys, asc);
        let names: Vec<&str> = order.iter().map(|&i| keys[i].name.as_str()).collect();
        assert_eq!(names, vec!["..", "zeta", "b2.txt", "b10.txt", "a.txt"]);
    }

    #[test]
    fn modified_column_sorts_chronologically_not_lexically() {
        let keys = vec![
            key(RowGroup::File, "a", None, "12/1/2023 9:00 AM"),
            key(RowGroup::File, "b", None, "2/15/2024 1:30 PM"),
            key(RowGroup::File, "c", None, "2/15/2024 9:30 AM"),
            key(RowGroup::File, "d", None, ""),
        ];
        let order = sorted_order(
            &keys,
            SortState {
                column: SortColumn::Modified,
                direction: SortDirection::Ascending,
            },
        );
        let names: Vec<&str> = order.iter().map(|&i| keys[i].name.as_str()).collect();
        assert_eq!(names, vec!["d", "a", "c", "b"]);
        assert!(parse_modified("2024-02-15 13:30:00").is_some());
    }

    #[test]
    fn header_clicks_toggle_and_switch_columns() {
        let mut s = SortState::default();
        s.clicked(SortColumn::Name);
        assert_eq!(s.direction, SortDirection::Descending);
        assert_eq!(s.indicator_for(SortColumn::Name), Some("v"));
        s.clicked(SortColumn::Size);
        assert_eq!(s.column, SortColumn::Size);
        assert_eq!(s.direction, SortDirection::Ascending);
        assert_eq!(s.indicator_for(SortColumn::Name), None);
    }

    #[test]
    fn apply_order_and_remap_keep_parallel_vectors_in_sync() {
        let order = vec![2, 0, 1];
        let mut a = vec!["x", "y", "z"];
        let mut b = vec![10, 20, 30];
        apply_order(&mut a, &order);
        apply_order(&mut b, &order);
        assert_eq!(a, vec!["z", "x", "y"]);
        assert_eq!(b, vec![30, 10, 20]);
        assert_eq!(remap_indices(&[0, 2], &order), vec![1, 0]);
        // Mismatched length is a no-op rather than a panic.
        let mut c = vec![1];
        apply_order(&mut c, &order);
        assert_eq!(c, vec![1]);
        assert_eq!(remap_indices(&[99], &order), Vec::<usize>::new());
    }

    #[test]
    fn virtual_window_is_bounded_for_huge_directories() {
        let total = 150_000;
        let w = visible_window(total, 30.0 * 50_000.0, 600.0);
        assert_eq!(w.start, 50_000 - OVERSCAN_ROWS);
        assert_eq!(w.end, 50_000 + 20 + OVERSCAN_ROWS);
        assert!(w.end - w.start < 100);
        let pad = w.top_padding() + w.bottom_padding(total) + (w.end - w.start) as f32 * ROW_HEIGHT;
        assert!((pad - total as f32 * ROW_HEIGHT).abs() < 1.0);

        let end = visible_window(10, 10_000.0, 600.0);
        assert!(end.start <= end.end && end.end == 10);
        assert_eq!(
            visible_window(0, 0.0, 600.0),
            RowWindow { start: 0, end: 0 }
        );
        assert_eq!(visible_window(5, f32::NAN, f32::NAN).end, 5);
    }

    #[test]
    fn reveal_scrolls_only_when_needed() {
        assert_eq!(scroll_to_reveal(0, 0.0, 300.0), None);
        assert_eq!(
            scroll_to_reveal(20, 0.0, 300.0),
            Some(21.0 * ROW_HEIGHT - 300.0)
        );
        assert_eq!(scroll_to_reveal(2, 300.0, 300.0), Some(60.0));
    }

    #[test]
    fn column_resize_is_clamped_and_name_divider_moves_neighbour() {
        let mut l = TableLayouts::default().disk;
        l.drag_divider(1, 50.0);
        assert_eq!(l.width(1), 180.0);
        l.drag_divider(0, 30.0);
        assert_eq!(l.width(1), 150.0);
        l.drag_divider(2, -10_000.0);
        assert_eq!(l.width(2), MIN_COLUMN_WIDTH);
        l.drag_divider(3, f32::INFINITY);
        assert_eq!(l.width(3), 170.0);
        l.drag_divider(42, 10.0);
    }
}
