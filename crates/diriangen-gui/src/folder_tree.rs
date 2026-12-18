//! Lazy-loading directory tree model for the optional `FolderTree` side panel.
//!
//! The model never touches the filesystem on the UI thread: it only records which
//! directories need loading (`LoadRequest`) and accepts results produced elsewhere via
//! [`FolderTreeState::apply_loaded`]. [`read_subdirectories`] is the blocking loader meant
//! to run on a background executor.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Hard cap of children kept per directory to bound memory on pathological folders.
pub const MAX_CHILDREN_PER_DIR: usize = 5_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChildrenState {
    NotLoaded,
    Loading,
    Loaded(Vec<PathBuf>),
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NodeState {
    expanded: bool,
    children: ChildrenState,
}

impl Default for NodeState {
    fn default() -> Self {
        Self {
            expanded: false,
            children: ChildrenState::NotLoaded,
        }
    }
}

/// One rendered line of the tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeRow {
    pub path: PathBuf,
    pub label: String,
    pub depth: usize,
    pub expanded: bool,
    pub loading: bool,
    /// `false` only when the directory is known to have no subdirectories.
    pub expandable: bool,
    pub is_current: bool,
}

#[derive(Debug, Clone, Default)]
pub struct FolderTreeState {
    roots: Vec<PathBuf>,
    nodes: HashMap<PathBuf, NodeState>,
    current: Option<PathBuf>,
}

impl FolderTreeState {
    pub fn new(roots: Vec<PathBuf>) -> Self {
        Self {
            roots,
            nodes: HashMap::new(),
            current: None,
        }
    }

    /// Platform roots: home folder plus filesystem root(s).
    pub fn with_default_roots() -> Self {
        let mut roots = Vec::new();
        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            let home = PathBuf::from(home);
            if home.is_dir() {
                roots.push(home);
            }
        }
        #[cfg(windows)]
        {
            for letter in b'A'..=b'Z' {
                let drive = PathBuf::from(format!("{}:\\", letter as char));
                if drive.is_dir() {
                    roots.push(drive);
                }
            }
        }
        #[cfg(not(windows))]
        roots.push(PathBuf::from("/"));
        Self::new(roots)
    }

    #[cfg(test)]
    pub fn current(&self) -> Option<&Path> {
        self.current.as_deref()
    }

    #[cfg(test)]
    pub fn is_expanded(&self, path: &Path) -> bool {
        self.nodes.get(path).is_some_and(|n| n.expanded)
    }

    #[cfg(test)]
    pub fn children_state(&self, path: &Path) -> ChildrenState {
        self.nodes
            .get(path)
            .map(|n| n.children.clone())
            .unwrap_or(ChildrenState::NotLoaded)
    }

    /// Marks `path` as loading if needed; returns `true` when a load must be dispatched.
    fn request_load(&mut self, path: &Path) -> bool {
        let node = self.nodes.entry(path.to_path_buf()).or_default();
        match node.children {
            ChildrenState::NotLoaded | ChildrenState::Failed(_) => {
                node.children = ChildrenState::Loading;
                true
            }
            ChildrenState::Loading | ChildrenState::Loaded(_) => false,
        }
    }

    /// Expands/collapses a node. Returns the directory to load lazily, if any.
    pub fn toggle(&mut self, path: &Path) -> Option<PathBuf> {
        let expanded = {
            let node = self.nodes.entry(path.to_path_buf()).or_default();
            node.expanded = !node.expanded;
            node.expanded
        };
        (expanded && self.request_load(path)).then(|| path.to_path_buf())
    }

    /// Records the result of a background load. Stale results for unknown nodes are kept
    /// (harmless) so a later expand is instant.
    pub fn apply_loaded(&mut self, path: &Path, result: Result<Vec<PathBuf>, String>) {
        let node = self.nodes.entry(path.to_path_buf()).or_default();
        node.children = match result {
            Ok(children) => ChildrenState::Loaded(children),
            Err(err) => ChildrenState::Failed(err),
        };
    }

    /// Synchronizes the tree with the directory shown in the table: highlights it and
    /// expands every ancestor below the best matching root. Returns directories that
    /// still need loading.
    pub fn reveal(&mut self, dir: &Path) -> Vec<PathBuf> {
        self.current = Some(dir.to_path_buf());
        let Some(root) = self
            .roots
            .iter()
            .filter(|r| dir.starts_with(r))
            .max_by_key(|r| r.components().count())
            .cloned()
        else {
            return Vec::new();
        };
        let mut chain: Vec<PathBuf> = dir
            .ancestors()
            .take_while(|a| a.starts_with(&root))
            .filter(|a| *a != dir)
            .map(Path::to_path_buf)
            .collect();
        chain.reverse();
        let mut to_load = Vec::new();
        for ancestor in chain {
            if let Some(node) = self.nodes.get_mut(&ancestor) {
                node.expanded = true;
            } else {
                self.nodes.insert(
                    ancestor.clone(),
                    NodeState {
                        expanded: true,
                        children: ChildrenState::NotLoaded,
                    },
                );
            }
            if self.request_load(&ancestor) {
                to_load.push(ancestor);
            }
        }
        to_load
    }

    /// Flattens the expanded portion of the tree in display order.
    pub fn visible_rows(&self) -> Vec<TreeRow> {
        let mut rows = Vec::new();
        for root in &self.roots {
            let label = root.display().to_string();
            self.push_rows(root, label, 0, &mut rows);
        }
        rows
    }

    fn push_rows(&self, path: &Path, label: String, depth: usize, rows: &mut Vec<TreeRow>) {
        // Depth guard against symlink-free but absurdly deep hierarchies.
        if depth > 256 {
            return;
        }
        let node = self.nodes.get(path);
        let expanded = node.is_some_and(|n| n.expanded);
        let children = node.map(|n| &n.children);
        let loading = matches!(children, Some(ChildrenState::Loading));
        let expandable = !matches!(children, Some(ChildrenState::Loaded(c)) if c.is_empty());
        rows.push(TreeRow {
            path: path.to_path_buf(),
            label,
            depth,
            expanded,
            loading,
            expandable,
            is_current: self.current.as_deref() == Some(path),
        });
        if expanded && let Some(ChildrenState::Loaded(kids)) = children {
            for child in kids {
                let child_label = child
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| child.display().to_string());
                self.push_rows(child, child_label, depth.saturating_add(1), rows);
            }
        }
    }
}

/// Blocking loader: lists immediate subdirectories (symlinks are **not** followed to avoid
/// cycles), sorted naturally, hidden entries last-free (dot-folders are skipped).
pub fn read_subdirectories(path: &Path) -> Result<Vec<PathBuf>, String> {
    let rd = fs::read_dir(path).map_err(|e| e.to_string())?;
    let mut dirs: Vec<PathBuf> = Vec::new();
    for entry in rd.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() || ft.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        if name.to_string_lossy().starts_with('.') {
            continue;
        }
        dirs.push(entry.path());
        if dirs.len() >= MAX_CHILDREN_PER_DIR {
            break;
        }
    }
    dirs.sort_by(|a, b| {
        crate::file_table::natural_cmp(
            &a.file_name()
                .map(|n| n.to_string_lossy())
                .unwrap_or_default(),
            &b.file_name()
                .map(|n| n.to_string_lossy())
                .unwrap_or_default(),
        )
    });
    Ok(dirs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toggle_requests_lazy_load_only_once() {
        let root = PathBuf::from("/r");
        let mut t = FolderTreeState::new(vec![root.clone()]);
        assert_eq!(t.visible_rows().len(), 1);
        assert_eq!(t.toggle(&root), Some(root.clone()));
        assert_eq!(t.children_state(&root), ChildrenState::Loading);
        assert!(t.visible_rows()[0].loading);
        // Collapse + re-expand while still loading: no duplicate request.
        assert_eq!(t.toggle(&root), None);
        assert_eq!(t.toggle(&root), None);

        t.apply_loaded(&root, Ok(vec![root.join("b"), root.join("a")]));
        let rows = t.visible_rows();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[1].label, "b");
        assert_eq!(rows[1].depth, 1);
        // Loaded nodes do not reload when re-expanded.
        t.toggle(&root);
        assert_eq!(t.toggle(&root), None);
    }

    #[test]
    fn failed_load_can_be_retried_and_empty_dirs_are_not_expandable() {
        let root = PathBuf::from("/r");
        let mut t = FolderTreeState::new(vec![root.clone()]);
        t.toggle(&root);
        t.apply_loaded(&root, Err("denied".into()));
        assert!(matches!(t.children_state(&root), ChildrenState::Failed(_)));
        t.toggle(&root);
        assert_eq!(t.toggle(&root), Some(root.clone()));
        t.apply_loaded(&root, Ok(vec![]));
        assert!(!t.visible_rows()[0].expandable);
    }

    #[test]
    fn reveal_expands_ancestors_and_marks_current() {
        let root = PathBuf::from("/home/u");
        let mut t = FolderTreeState::new(vec![root.clone(), PathBuf::from("/")]);
        let target = root.join("a").join("b");
        let loads = t.reveal(&target);
        assert_eq!(loads, vec![root.clone(), root.join("a")]);
        assert!(t.is_expanded(&root));
        assert!(t.is_expanded(&root.join("a")));
        assert!(!t.is_expanded(&target));
        assert_eq!(t.current(), Some(target.as_path()));
        // Second reveal issues no duplicate loads.
        assert!(t.reveal(&target).is_empty());

        t.apply_loaded(&root, Ok(vec![root.join("a")]));
        t.apply_loaded(&root.join("a"), Ok(vec![target.clone()]));
        let rows = t.visible_rows();
        let cur = rows.iter().find(|r| r.is_current).map(|r| r.depth);
        assert_eq!(cur, Some(2));
        // Paths outside every root just update the highlight.
        assert!(t.reveal(Path::new("relative/dir")).is_empty());
    }

    #[test]
    fn loader_lists_only_real_subdirectories_naturally_sorted() {
        let tmp = tempfile::tempdir().expect("tempdir");
        for d in ["dir10", "dir2", ".hidden"] {
            fs::create_dir(tmp.path().join(d)).expect("mkdir");
        }
        fs::write(tmp.path().join("file.txt"), b"x").expect("write");
        #[cfg(unix)]
        std::os::unix::fs::symlink(tmp.path().join("dir2"), tmp.path().join("link"))
            .expect("symlink");
        let dirs = read_subdirectories(tmp.path()).expect("read");
        let names: Vec<String> = dirs
            .iter()
            .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .collect();
        assert_eq!(names, vec!["dir2", "dir10"]);
        assert!(read_subdirectories(&tmp.path().join("missing")).is_err());
    }
}
