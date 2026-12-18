//! Contextual routing of files dropped onto the main window (*drag & drop*).
//!
//! Pure decision logic so it can be unit-tested; `app.rs` translates the resulting
//! [`DropAction`] into the same `Action`/dialog flows used by toolbar and menus.

use std::path::{Path, PathBuf};

/// Where the user dropped the files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DropContext {
    /// Browsing a disk folder (or search results, which behave the same).
    Filesystem,
    /// Browsing inside an archive.
    Archive {
        archive_path: PathBuf,
        editable: bool,
    },
    /// A job or modal is active: drops are ignored.
    Busy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DropAction {
    /// Open a single dropped archive in `EntrySource::Archive`.
    OpenArchive(PathBuf),
    /// Open the `Add` dialog pre-loaded with the dropped items (new archive).
    AddToNewArchive(Vec<PathBuf>),
    /// Open the `Add` dialog targeting the archive currently being browsed.
    AddToCurrentArchive {
        archive_path: PathBuf,
        sources: Vec<PathBuf>,
    },
    Ignore,
}

/// Decides what to do with `paths`. `is_archive` reports whether a path is a supported
/// archive file (injected for testability, normally `FormatId::detect`).
pub fn route_drop(
    paths: &[PathBuf],
    ctx: &DropContext,
    is_archive: impl Fn(&Path) -> bool,
) -> DropAction {
    let mut unique: Vec<PathBuf> = Vec::with_capacity(paths.len());
    for p in paths {
        if !unique.contains(p) {
            unique.push(p.clone());
        }
    }
    if unique.is_empty() {
        return DropAction::Ignore;
    }
    let single_archive = match unique.as_slice() {
        [only] if is_archive(only) => Some(only.clone()),
        _ => None,
    };
    match ctx {
        DropContext::Busy => DropAction::Ignore,
        DropContext::Filesystem => match single_archive {
            Some(a) => DropAction::OpenArchive(a),
            None => DropAction::AddToNewArchive(unique),
        },
        DropContext::Archive {
            archive_path,
            editable,
        } => {
            // Never try to add an archive into itself.
            unique.retain(|p| p != archive_path);
            if unique.is_empty() {
                return DropAction::Ignore;
            }
            if *editable {
                DropAction::AddToCurrentArchive {
                    archive_path: archive_path.clone(),
                    sources: unique,
                }
            } else {
                match single_archive {
                    Some(a) => DropAction::OpenArchive(a),
                    None => DropAction::AddToNewArchive(unique),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_arch(p: &Path) -> bool {
        p.extension().is_some_and(|e| e == "zip")
    }

    #[test]
    fn single_archive_on_disk_opens_it() {
        let a = PathBuf::from("/x/a.zip");
        assert_eq!(
            route_drop(&[a.clone(), a.clone()], &DropContext::Filesystem, is_arch),
            DropAction::OpenArchive(a)
        );
    }

    #[test]
    fn regular_files_or_multiple_items_open_add() {
        let items = vec![PathBuf::from("/x/a.zip"), PathBuf::from("/x/b.txt")];
        assert_eq!(
            route_drop(&items, &DropContext::Filesystem, is_arch),
            DropAction::AddToNewArchive(items.clone())
        );
        assert_eq!(
            route_drop(&[], &DropContext::Filesystem, is_arch),
            DropAction::Ignore
        );
        assert_eq!(
            route_drop(&items, &DropContext::Busy, is_arch),
            DropAction::Ignore
        );
    }

    #[test]
    fn editable_archive_proposes_adding_and_excludes_itself() {
        let cur = PathBuf::from("/x/cur.zip");
        let ctx = DropContext::Archive {
            archive_path: cur.clone(),
            editable: true,
        };
        let b = PathBuf::from("/y/b.txt");
        assert_eq!(
            route_drop(&[b.clone(), cur.clone()], &ctx, is_arch),
            DropAction::AddToCurrentArchive {
                archive_path: cur.clone(),
                sources: vec![b]
            }
        );
        assert_eq!(route_drop(&[cur], &ctx, is_arch), DropAction::Ignore);
    }

    #[test]
    fn read_only_archive_falls_back_to_disk_behaviour() {
        let ctx = DropContext::Archive {
            archive_path: PathBuf::from("/x/cur.tar.zst"),
            editable: false,
        };
        let other = PathBuf::from("/x/o.zip");
        assert_eq!(
            route_drop(std::slice::from_ref(&other), &ctx, is_arch),
            DropAction::OpenArchive(other)
        );
        let f = PathBuf::from("/x/f.txt");
        assert_eq!(
            route_drop(std::slice::from_ref(&f), &ctx, is_arch),
            DropAction::AddToNewArchive(vec![f])
        );
    }
}
