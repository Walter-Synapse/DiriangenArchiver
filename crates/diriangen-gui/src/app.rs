use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use diriangen_core::{
    AppConfig, ArchiveDigests, ArchiveOptions, BatchTestReport, DeleteMode, DeleteSummary,
    DiriangenError, EntryFilter, EntryKind, EntryPreview, ExtractOptions, FileEntry, FormatId,
    InspectReport, OperationContext, PathMode, RepairReport, SearchHit, SearchOrigin, SecretString,
    TestOptions, VirtualArchiveTree, convert_archive, format_size_with_commas, generate_report,
    list_archive_with_password, list_directory, open_archive_tree_with_password, run_benchmark,
    summarize_delete_targets,
};
use iced::alignment::{Horizontal, Vertical};
use iced::keyboard::{self, Key, key::Named};
use iced::widget::{
    Column, Row, Space, button, column, container, image, mouse_area, opaque, row, scrollable,
    stack, svg, text, text_editor, text_input,
};
use iced::{
    Alignment, Element, Event, Length, Padding, Size, Subscription, Task, clipboard, event, mouse,
    window,
};
use std::sync::mpsc;

use crate::action::{Action, ActionContext};
use crate::address_bar::{push_history, suggest_directories};
use crate::drop_router::{DropAction, DropContext, route_drop};
use crate::file_table::{
    ColumnLayout, ROW_HEIGHT, RowGroup, SortColumn, SortKey, SortState, TableLayouts, apply_order,
    scroll_to_reveal, sorted_order, visible_window,
};
use crate::folder_tree::{FolderTreeState, TreeRow, read_subdirectories};
use crate::i18n::{self, Locale, TextKey};
use crate::icons;
use crate::selection::SelectionState;
use crate::theme;
use crate::ui::add_dialog::{
    AddDialogMessage, AddDialogState, UpdateMode as DialogUpdateMode, view_add_dialog,
};
use crate::ui::context_menu::{
    ContextMenuAction, ContextMenuState, build_context_menu_items, view_context_menu,
};
use crate::ui::delete_dialog::{DeleteDialogMessage, DeleteDialogState, view_delete_dialog};
use crate::ui::extract_dialog::{ExtractDialogMessage, ExtractDialogState, view_extract_dialog};
use crate::ui::find_dialog::{FindDialogMessage, FindDialogState, view_find_dialog};
use crate::ui::info_dialog::{InfoDialogMessage, InfoDialogState, view_info_dialog};
use crate::ui::modal::modal_overlay;
use crate::ui::password_dialog::{
    PasswordDialogMessage, PasswordDialogState, view_password_dialog,
};
use crate::ui::progress::{ProgressDialogState, view_progress_dialog};
use crate::ui::settings_dialog::{
    SettingsDialogMessage, SettingsDialogState, view_settings_dialog,
};
use crate::ui::test_report_dialog::{
    TestReportDialogMessage, TestReportDialogState, view_test_report_dialog,
};
use crate::ui::view_dialog::{
    MAX_PREVIEW_BYTES, ViewDialogMessage, ViewDialogState, view_view_dialog,
};
use crate::ui::wizard_dialog::{
    WizardDialogMessage, WizardDialogState, WizardIntent, view_wizard_dialog,
};
use crate::worker::{
    AddJobResult, DeleteJobResult, ExtractJobResult, PreviewSource, SearchEvent,
    SearchWorkerHandle, TestJobSpec, ViewJobSpec, WorkerEvent, WorkerHandle, WorkerOutcome,
    run_add_job, run_checksums_job, run_delete_job, run_extract_job, run_inspect_job,
    run_repair_job, run_test_job, run_view_job,
};

const DOUBLE_CLICK_MS: u64 = 400;
/// Width (px) of the draggable hit area for column and split-pane dividers.
const DIVIDER_HIT_WIDTH: f32 = 5.0;

fn table_scroll_id() -> scrollable::Id {
    scrollable::Id::new("diriangen-file-table")
}

type TreeLoadResult = (PathBuf, Result<Vec<PathBuf>, String>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DragTarget {
    Column(usize),
    TreeSplitter,
}

#[derive(Debug, Clone, Copy)]
struct DragState {
    target: DragTarget,
    last_x: Option<f32>,
}

#[derive(Debug, Clone)]
pub enum Message {
    SelectRow(usize),
    NavigateUp,
    DispatchAction(Action),
    MenuAction(TextKey),
    DismissMenus,
    MenuFileOpenArchive,
    MenuFileCopyPaths,
    MenuFileExit,
    MenuToolsConvert,
    MenuToolsBenchmark,
    MenuToolsGenerateReport,
    MenuFavoritesAddCurrent,
    MenuFavoritesOpen(PathBuf),
    MenuFavoritesClear,
    MenuOptionsOpenSettings,
    MenuOptionsToggleToolbarLabels,
    MenuOptionsToggleFolderTree,
    MenuHelpShortcuts,
    MenuHelpAbout,
    RowRightClicked(usize),
    ContextMenuSelected(ContextMenuAction),
    DismissContextMenu,
    SettingsDialog(SettingsDialogMessage),
    WizardDialog(WizardDialogMessage),
    CloseTextModal,
    TextNoticeEditorAction(text_editor::Action),
    CopyTextNotice,
    WindowClosed(window::Id),
    ToggleLocale,
    CloseAbout,
    ModifiersChanged(keyboard::Modifiers),
    /// Key press; the flag reports whether a focused widget (e.g. address bar) captured it.
    KeyPressed(Key, keyboard::Modifiers, bool),
    SortBy(SortColumn),
    ColumnDividerPressed(usize),
    TreeSplitterPressed,
    DragMoved(f32),
    DragEnded,
    TableScrolled(scrollable::Viewport),
    AddressChanged(String),
    AddressSubmitted,
    AddressPicked(PathBuf),
    AddressHistoryToggle,
    FilesHovered,
    FilesHoveredLeft,
    FileDropped(PathBuf),
    TreeToggle(PathBuf),
    TreeSelect(PathBuf),
    AddDialog(AddDialogMessage),
    ExtractDialog(ExtractDialogMessage),
    TestReportDialog(TestReportDialogMessage),
    ViewDialog(ViewDialogMessage),
    DeleteDialog(DeleteDialogMessage),
    FindDialog(FindDialogMessage),
    InfoDialog(InfoDialogMessage),
    PasswordDialog(PasswordDialogMessage),
    WorkerTick,
    CancelWorker,
    CancelSearch,
}

#[derive(Debug, Clone)]
pub enum EntrySource {
    Filesystem(PathBuf),
    Archive {
        archive_path: PathBuf,
        inner_dir: String,
        format: FormatId,
        tree: VirtualArchiveTree,
    },
    SearchResults {
        origin_dir: PathBuf,
        query_label: String,
        hits: Vec<SearchHit>,
    },
}

enum ActiveModal {
    Add(AddDialogState),
    Extract(ExtractDialogState),
    TestReport(TestReportDialogState),
    View(ViewDialogState),
    Delete(DeleteDialogState),
    Find(FindDialogState),
    Info(Box<InfoDialogState>),
    Settings(SettingsDialogState),
    Wizard(WizardDialogState),
    Password(PasswordDialogState),
    TextNotice {
        title: String,
        body: String,
        editor: text_editor::Content,
    },
}

impl ActiveModal {
    fn text_notice(title: String, body: String) -> Self {
        let editor = text_editor::Content::with_text(&body);
        Self::TextNotice {
            title,
            body,
            editor,
        }
    }
}

enum ActiveJob {
    Add {
        handle: WorkerHandle<AddJobResult>,
        progress: ProgressDialogState,
    },
    Extract {
        handle: WorkerHandle<ExtractJobResult>,
        progress: ProgressDialogState,
        spec: crate::worker::ExtractJobSpec,
        title: String,
    },
    Test {
        handle: WorkerHandle<BatchTestReport>,
        progress: ProgressDialogState,
        spec: TestJobSpec,
        title: String,
    },
    View {
        handle: WorkerHandle<EntryPreview>,
        progress: ProgressDialogState,
    },
    Delete {
        handle: WorkerHandle<DeleteJobResult>,
        progress: ProgressDialogState,
        prev_selected_idx: Option<usize>,
    },
    Inspect {
        handle: WorkerHandle<InspectReport>,
        progress: ProgressDialogState,
    },
    Checksums {
        handle: WorkerHandle<ArchiveDigests>,
        progress: ProgressDialogState,
        info_state: Box<InfoDialogState>,
    },
    Repair {
        handle: WorkerHandle<RepairReport>,
        progress: ProgressDialogState,
    },
}

#[derive(Debug, Clone)]
enum PendingPasswordAction {
    OpenArchive {
        path: PathBuf,
        inner_dir: String,
    },
    Extract {
        spec: crate::worker::ExtractJobSpec,
        title: String,
    },
    Test {
        spec: TestJobSpec,
        title: String,
    },
}

pub struct DiriangenApp {
    main_window_id: Option<window::Id>,
    dialog_window_id: Option<window::Id>,
    config: AppConfig,
    locale: Locale,
    open_menu: Option<TextKey>,
    context_menu: Option<ContextMenuState>,
    source: EntrySource,
    entries: Vec<FileEntry>,
    archive_row_meta: Vec<Option<(Option<u64>, Option<u32>)>>,
    search_locations: Vec<String>,
    total_files: usize,
    total_bytes: u64,
    selection: SelectionState,
    modifiers: keyboard::Modifiers,
    last_click: Option<(usize, Instant)>,
    status_note: Option<String>,
    show_about: bool,
    modal: Option<ActiveModal>,
    active_job: Option<ActiveJob>,
    search_worker: Option<SearchWorkerHandle>,
    archive_password: Option<SecretString>,
    pending_password_action: Option<PendingPasswordAction>,
    recent_extract_paths: Vec<String>,
    sort: SortState,
    layouts: TableLayouts,
    drag: Option<DragState>,
    scroll_offset: f32,
    viewport_height: f32,
    scroll_reset_pending: bool,
    address_input: String,
    address_suggestions: Vec<PathBuf>,
    address_history_open: bool,
    nav_history: Vec<PathBuf>,
    drop_hovering: bool,
    pending_drops: Vec<PathBuf>,
    folder_tree: FolderTreeState,
    tree_width: f32,
    tree_tx: mpsc::Sender<TreeLoadResult>,
    tree_rx: mpsc::Receiver<TreeLoadResult>,
    tree_loads_in_flight: usize,
}

/// Startup intent parsed from OS file manager / desktop / context-menu CLI arguments.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum LaunchCommand {
    #[default]
    Normal,
    /// Open the `Add` dialog pre-populated with the given files/folders (`--add <paths...>`).
    Add(Vec<PathBuf>),
    /// Open the `Extract To` dialog for the given archive (`--extract <archive>`).
    Extract(PathBuf),
    /// Open an archive or browse a directory passed as a positional argument (`diriangen-gui <path>`).
    Open(PathBuf),
}

impl LaunchCommand {
    /// Parses OS launch arguments (skipping argv[0]).
    pub fn parse_args<I, S>(args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<std::ffi::OsString>,
    {
        let mut iter = args.into_iter().skip(1).map(Into::into);
        let Some(first) = iter.next() else {
            return Self::Normal;
        };

        if first == "--add" {
            let paths: Vec<PathBuf> = iter.map(PathBuf::from).collect();
            if paths.is_empty() {
                Self::Normal
            } else {
                Self::Add(paths)
            }
        } else if first == "--extract" {
            match iter.next() {
                Some(path) => Self::Extract(PathBuf::from(path)),
                None => Self::Normal,
            }
        } else {
            Self::Open(PathBuf::from(first))
        }
    }
}

impl Default for DiriangenApp {
    fn default() -> Self {
        let (config, config_warning) = AppConfig::load();
        let locale = match config.language.as_str() {
            "en" => Locale::En,
            "es" => Locale::Es,
            _ => Locale::detect_system(),
        };
        let recent_extract_paths: Vec<String> = config
            .recent_extract_paths
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        let initial_dir = default_start_dir();
        let tree_width = diriangen_core::clamp_folder_tree_width(config.folder_tree_width) as f32;
        let nav_history: Vec<PathBuf> = config.recent_paths.clone();
        let (tree_tx, tree_rx) = mpsc::channel();
        let mut app = Self {
            main_window_id: None,
            dialog_window_id: None,
            config,
            locale,
            open_menu: None,
            context_menu: None,
            source: EntrySource::Filesystem(initial_dir.clone()),
            entries: Vec::new(),
            archive_row_meta: Vec::new(),
            search_locations: Vec::new(),
            total_files: 0,
            total_bytes: 0,
            selection: SelectionState::new(),
            modifiers: keyboard::Modifiers::empty(),
            last_click: None,
            status_note: config_warning,
            show_about: false,
            modal: None,
            active_job: None,
            search_worker: None,
            archive_password: None,
            pending_password_action: None,
            recent_extract_paths,
            sort: SortState::default(),
            layouts: TableLayouts::default(),
            drag: None,
            scroll_offset: 0.0,
            viewport_height: 0.0,
            scroll_reset_pending: false,
            address_input: String::new(),
            address_suggestions: Vec::new(),
            address_history_open: false,
            nav_history,
            drop_hovering: false,
            pending_drops: Vec::new(),
            folder_tree: FolderTreeState::with_default_roots(),
            tree_width,
            tree_tx,
            tree_rx,
            tree_loads_in_flight: 0,
        };
        app.load_directory(initial_dir);
        app
    }
}

impl DiriangenApp {
    /// Boots the multi-window daemon, opening the main window and any startup dialog.
    pub fn boot(launch: LaunchCommand, main_settings: window::Settings) -> (Self, Task<Message>) {
        let mut app = Self::from_launch(launch);
        let (main_id, open_main) = window::open(main_settings);
        app.main_window_id = Some(main_id);
        let open_dialog = app.sync_dialog_window();
        (app, Task::batch([open_main.discard(), open_dialog]))
    }

    /// Creates the application and applies any OS launch command (`--add`, `--extract`, or `<path>`).
    pub fn from_launch(launch: LaunchCommand) -> Self {
        let mut app = Self::default();
        app.apply_launch_command(launch);
        app
    }

    pub fn apply_launch_command(&mut self, launch: LaunchCommand) {
        match launch {
            LaunchCommand::Normal => {}
            LaunchCommand::Add(paths) => {
                let base_dir = paths
                    .first()
                    .and_then(|p| p.parent())
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(PathBuf::from)
                    .unwrap_or_else(|| self.current_disk_dir());
                if base_dir.is_dir() {
                    self.load_directory(base_dir.clone());
                }
                self.open_add_dialog(paths, base_dir, None);
            }
            LaunchCommand::Extract(archive_path) => {
                let dest_dir = archive_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(PathBuf::from)
                    .unwrap_or_else(|| self.current_disk_dir());
                if dest_dir.is_dir() {
                    self.load_directory(dest_dir.clone());
                }
                self.modal = Some(ActiveModal::Extract(ExtractDialogState::new(
                    archive_path,
                    dest_dir,
                    self.recent_extract_paths.clone(),
                )));
            }
            LaunchCommand::Open(path) => {
                if path.is_dir() {
                    self.load_directory(path);
                } else if path.is_file() {
                    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                        self.load_directory(parent.to_path_buf());
                    }
                    if FormatId::from_path(&path).is_some() {
                        self.open_archive(path);
                    }
                }
            }
        }
    }

    pub fn title(&self, window: window::Id) -> String {
        if self.dialog_window_id == Some(window) {
            return self.dialog_title();
        }
        match &self.source {
            EntrySource::Filesystem(dir) => {
                let folder_name = dir
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .filter(|n| !n.is_empty())
                    .unwrap_or_else(|| dir.display().to_string());
                format!("{folder_name} - Diriangen Archiver")
            }
            EntrySource::Archive {
                archive_path,
                inner_dir,
                format,
                ..
            } => {
                let archive_name = archive_path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| archive_path.display().to_string());
                let inner = if inner_dir.is_empty() {
                    archive_name
                } else {
                    format!("{archive_name}/{inner_dir}")
                };
                format!("{inner} [{}] - Diriangen Archiver", format.display_name())
            }
            EntrySource::SearchResults { query_label, .. } => {
                format!("{query_label} - Diriangen Archiver")
            }
        }
    }

    fn dialog_title(&self) -> String {
        if let Some(job) = &self.active_job {
            let progress = match job {
                ActiveJob::Add { progress, .. }
                | ActiveJob::Extract { progress, .. }
                | ActiveJob::Test { progress, .. }
                | ActiveJob::View { progress, .. }
                | ActiveJob::Delete { progress, .. }
                | ActiveJob::Inspect { progress, .. }
                | ActiveJob::Checksums { progress, .. }
                | ActiveJob::Repair { progress, .. } => progress,
            };
            return progress.title.clone();
        }
        match &self.modal {
            Some(ActiveModal::Add(_)) => i18n::t(self.locale, TextKey::AddDialogTitle).to_string(),
            Some(ActiveModal::Extract(_)) => {
                i18n::t(self.locale, TextKey::ExtractDialogTitle).to_string()
            }
            Some(ActiveModal::TestReport(_)) => {
                i18n::t(self.locale, TextKey::TestReportTitle).to_string()
            }
            Some(ActiveModal::View(_)) => i18n::t(self.locale, TextKey::ViewTitle).to_string(),
            Some(ActiveModal::Delete(_)) => {
                i18n::t(self.locale, TextKey::DeleteDialogTitle).to_string()
            }
            Some(ActiveModal::Find(_)) => {
                i18n::t(self.locale, TextKey::FindDialogTitle).to_string()
            }
            Some(ActiveModal::Info(_)) => {
                i18n::t(self.locale, TextKey::InfoDialogTitle).to_string()
            }
            Some(ActiveModal::Settings(_)) => {
                i18n::t(self.locale, TextKey::SettingsDialogTitle).to_string()
            }
            Some(ActiveModal::Wizard(_)) => i18n::t(self.locale, TextKey::WizardTitle).to_string(),
            Some(ActiveModal::Password(_)) => {
                i18n::t(self.locale, TextKey::PasswordDialogTitle).to_string()
            }
            Some(ActiveModal::TextNotice { title, .. }) => title.clone(),
            None => "Diriangen Archiver".to_string(),
        }
    }

    fn dialog_window_size(&self) -> Size {
        if self.active_job.is_some() {
            return Size::new(500.0, 240.0);
        }
        match &self.modal {
            Some(ActiveModal::Add(_)) => Size::new(660.0, 600.0),
            Some(ActiveModal::Extract(_)) => Size::new(580.0, 500.0),
            Some(ActiveModal::TestReport(_)) => Size::new(660.0, 480.0),
            Some(ActiveModal::View(_)) => Size::new(980.0, 720.0),
            Some(ActiveModal::Delete(_)) => Size::new(520.0, 380.0),
            Some(ActiveModal::Find(_)) => Size::new(600.0, 500.0),
            Some(ActiveModal::Info(_)) => Size::new(620.0, 500.0),
            Some(ActiveModal::Settings(_)) => Size::new(560.0, 480.0),
            Some(ActiveModal::Wizard(_)) => Size::new(560.0, 420.0),
            Some(ActiveModal::Password(_)) => Size::new(460.0, 260.0),
            Some(ActiveModal::TextNotice { .. }) => Size::new(560.0, 340.0),
            None => Size::new(520.0, 340.0),
        }
    }

    fn sync_dialog_window(&mut self) -> Task<Message> {
        let needs_dialog = self.modal.is_some() || self.active_job.is_some();
        if needs_dialog && self.dialog_window_id.is_none() {
            let size = self.dialog_window_size();
            let mut settings = window::Settings {
                size,
                min_size: Some(Size::new(380.0, 200.0)),
                decorations: true,
                icon: icons::window_icon(),
                ..Default::default()
            };
            #[cfg(target_os = "linux")]
            {
                settings.platform_specific.application_id = "diriangen-archiver".to_string();
            }
            let (id, open_task) = window::open(settings);
            self.dialog_window_id = Some(id);
            return open_task.discard();
        }
        if !needs_dialog && let Some(id) = self.dialog_window_id.take() {
            return window::close(id);
        }
        Task::none()
    }

    pub fn subscription(&self) -> Subscription<Message> {
        let base_sub = event::listen_with(|ev, status, _window| match ev {
            Event::Keyboard(keyboard::Event::ModifiersChanged(mods)) => {
                Some(Message::ModifiersChanged(mods))
            }
            Event::Keyboard(keyboard::Event::KeyPressed { key, modifiers, .. }) => Some(
                Message::KeyPressed(key, modifiers, status == event::Status::Captured),
            ),
            Event::Window(window::Event::FileHovered(_)) => Some(Message::FilesHovered),
            Event::Window(window::Event::FilesHoveredLeft) => Some(Message::FilesHoveredLeft),
            Event::Window(window::Event::FileDropped(path)) => Some(Message::FileDropped(path)),
            _ => None,
        });

        let mut subs = vec![base_sub, window::close_events().map(Message::WindowClosed)];
        if self.drag.is_some() {
            subs.push(event::listen_with(|ev, _status, _window| match ev {
                Event::Mouse(mouse::Event::CursorMoved { position }) => {
                    Some(Message::DragMoved(position.x))
                }
                Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left))
                | Event::Mouse(mouse::Event::CursorLeft) => Some(Message::DragEnded),
                _ => None,
            }));
        }
        if self.active_job.is_some()
            || self.search_worker.is_some()
            || self.tree_loads_in_flight > 0
            || !self.pending_drops.is_empty()
        {
            subs.push(window::frames().map(|_| Message::WorkerTick));
        }
        Subscription::batch(subs)
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        let task = self.update_inner(message);
        let dialog_task = self.sync_dialog_window();
        if self.scroll_reset_pending {
            self.scroll_reset_pending = false;
            self.scroll_offset = 0.0;
            return Task::batch([
                task,
                dialog_task,
                scrollable::scroll_to(table_scroll_id(), scrollable::AbsoluteOffset::default()),
            ]);
        }
        Task::batch([task, dialog_task])
    }

    fn update_inner(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::ModifiersChanged(mods) => {
                self.modifiers = mods;
            }
            Message::SortBy(column) => {
                self.sort.clicked(column);
                self.apply_sort(true);
            }
            Message::ColumnDividerPressed(idx) => {
                self.drag = Some(DragState {
                    target: DragTarget::Column(idx),
                    last_x: None,
                });
            }
            Message::TreeSplitterPressed => {
                self.drag = Some(DragState {
                    target: DragTarget::TreeSplitter,
                    last_x: None,
                });
            }
            Message::DragMoved(x) => self.handle_drag_moved(x),
            Message::DragEnded => {
                if matches!(self.drag.map(|d| d.target), Some(DragTarget::TreeSplitter)) {
                    self.config.folder_tree_width = self.tree_width.round() as u32;
                    let _ = self.config.save();
                }
                self.drag = None;
            }
            Message::TableScrolled(viewport) => {
                self.scroll_offset = viewport.absolute_offset().y;
                self.viewport_height = viewport.bounds().height;
            }
            Message::AddressChanged(value) => {
                self.address_history_open = false;
                self.address_suggestions = suggest_directories(&value);
                self.address_input = value;
            }
            Message::AddressSubmitted => {
                self.address_suggestions.clear();
                self.address_history_open = false;
                let typed = self.address_input.trim().to_string();
                self.navigate_to_typed_path(PathBuf::from(typed));
            }
            Message::AddressPicked(path) => {
                self.address_suggestions.clear();
                self.address_history_open = false;
                self.navigate_to_typed_path(path);
            }
            Message::AddressHistoryToggle => {
                self.address_suggestions.clear();
                self.address_history_open = !self.address_history_open;
            }
            Message::FilesHovered => {
                self.drop_hovering = true;
            }
            Message::FilesHoveredLeft => {
                self.drop_hovering = false;
            }
            Message::FileDropped(path) => {
                self.drop_hovering = false;
                self.pending_drops.push(path);
            }
            Message::TreeToggle(path) => {
                if let Some(to_load) = self.folder_tree.toggle(&path) {
                    self.spawn_tree_load(to_load);
                }
            }
            Message::TreeSelect(path) => {
                if self.active_job.is_none() && self.modal.is_none() {
                    if let Some(worker) = self.search_worker.take() {
                        worker.cancel();
                    }
                    self.load_directory(path);
                }
            }
            Message::SelectRow(idx) => {
                let now = Instant::now();
                let is_double_click = self.modifiers.is_empty()
                    && self.last_click.is_some_and(|(prev_idx, prev_time)| {
                        prev_idx == idx
                            && now.duration_since(prev_time)
                                <= Duration::from_millis(DOUBLE_CLICK_MS)
                    });

                self.selection
                    .click(idx, self.modifiers, self.entries.len());
                self.last_click = Some((idx, now));

                if is_double_click && let Some(entry) = self.entries.get(idx).cloned() {
                    self.activate_entry(idx, entry);
                }
            }
            Message::KeyPressed(key, modifiers, captured) => {
                return self.handle_key_pressed(key, modifiers, captured);
            }
            Message::NavigateUp => {
                if self.active_job.is_some() || self.modal.is_some() {
                    return Task::none();
                }
                self.navigate_up();
            }
            Message::DispatchAction(action) => {
                self.handle_action(action);
            }
            Message::MenuAction(menu_key) => {
                self.context_menu = None;
                self.open_menu = if self.open_menu == Some(menu_key) {
                    None
                } else {
                    Some(menu_key)
                };
            }
            Message::DismissMenus => {
                self.open_menu = None;
            }
            Message::MenuFileOpenArchive => {
                self.open_menu = None;
                if let Some(entry) = self
                    .selection
                    .selected_entries(&self.entries)
                    .into_iter()
                    .find(|e| e.kind == EntryKind::Archive)
                {
                    let path = entry.path.clone();
                    self.open_archive(path);
                } else {
                    self.status_note =
                        Some(i18n::t(self.locale, TextKey::ErrSelectArchiveFirst).to_string());
                }
            }
            Message::MenuFileCopyPaths => {
                self.open_menu = None;
                let joined: String = self
                    .selection
                    .selected_entries(&self.entries)
                    .into_iter()
                    .map(|e| e.path.display().to_string())
                    .collect::<Vec<_>>()
                    .join("\n");
                if !joined.is_empty() {
                    return clipboard::write(joined);
                }
            }
            Message::MenuFileExit => {
                return window::get_latest().and_then(window::close);
            }
            Message::MenuToolsConvert => {
                self.open_menu = None;
                let archive = self
                    .selection
                    .selected_entries(&self.entries)
                    .into_iter()
                    .find(|e| e.kind == EntryKind::Archive)
                    .map(|e| e.path.clone());
                if let Some(src) = archive {
                    let target_fmt = if FormatId::detect(&src) == Some(FormatId::Zip) {
                        FormatId::TarGz
                    } else {
                        FormatId::Zip
                    };
                    let stem = diriangen_core::archive_stem_name(&src);
                    let dest = src
                        .parent()
                        .unwrap_or_else(|| Path::new("."))
                        .join(format!("{stem}_converted.{}", target_fmt.extension()));
                    let ctx = OperationContext::new();
                    match convert_archive(&src, &dest, target_fmt, &ArchiveOptions::default(), &ctx)
                    {
                        Ok(()) => {
                            self.status_note = Some(format!(
                                "Converted to {}",
                                dest.file_name()
                                    .map(|n| n.to_string_lossy().into_owned())
                                    .unwrap_or_else(|| dest.display().to_string())
                            ));
                            self.refresh_current_source(None);
                        }
                        Err(err) => {
                            self.status_note = Some(i18n::format_core_error(self.locale, &err));
                        }
                    }
                } else {
                    self.status_note =
                        Some(i18n::t(self.locale, TextKey::ErrSelectArchiveFirst).to_string());
                }
            }
            Message::MenuToolsBenchmark => {
                self.open_menu = None;
                let ctx = OperationContext::new();
                match run_benchmark(&ctx) {
                    Ok(report) => {
                        let body = format!(
                            "Payload: {} bytes\nCompressed: {} bytes\nCompress speed: {:.1} MB/s\nDecompress speed: {:.1} MB/s\nElapsed: {} ms",
                            format_size_with_commas(report.payload_bytes),
                            format_size_with_commas(report.compressed_bytes),
                            report.compress_mb_per_sec,
                            report.decompress_mb_per_sec,
                            report.elapsed_ms,
                        );
                        self.modal = Some(ActiveModal::text_notice(
                            i18n::t(self.locale, TextKey::BenchmarkTitle).to_string(),
                            body,
                        ));
                    }
                    Err(err) => {
                        self.status_note = Some(i18n::format_core_error(self.locale, &err));
                    }
                }
            }
            Message::MenuToolsGenerateReport => {
                self.open_menu = None;
                let target = self
                    .selection
                    .selected_entries(&self.entries)
                    .first()
                    .map(|e| e.path.clone())
                    .unwrap_or_else(|| self.current_disk_dir());
                match generate_report(&target) {
                    Ok(body) => {
                        self.modal = Some(ActiveModal::text_notice(
                            i18n::t(self.locale, TextKey::ReportTitle).to_string(),
                            body,
                        ));
                    }
                    Err(err) => {
                        self.status_note = Some(i18n::format_core_error(self.locale, &err));
                    }
                }
            }
            Message::MenuFavoritesAddCurrent => {
                self.open_menu = None;
                let dir = self.current_disk_dir();
                let name = dir
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .filter(|n| !n.is_empty())
                    .unwrap_or_else(|| dir.display().to_string());
                self.config.add_favorite(name, dir);
                let _ = self.config.save();
            }
            Message::MenuFavoritesOpen(path) => {
                self.open_menu = None;
                self.load_directory(path);
            }
            Message::MenuFavoritesClear => {
                self.open_menu = None;
                self.config.favorites.clear();
                let _ = self.config.save();
            }
            Message::MenuOptionsOpenSettings => {
                self.open_menu = None;
                self.modal = Some(ActiveModal::Settings(SettingsDialogState::from_config(
                    &self.config,
                    self.locale,
                )));
            }
            Message::MenuOptionsToggleToolbarLabels => {
                self.open_menu = None;
                self.config.show_toolbar_labels = !self.config.show_toolbar_labels;
                let _ = self.config.save();
            }
            Message::MenuOptionsToggleFolderTree => {
                self.open_menu = None;
                self.config.show_folder_tree = !self.config.show_folder_tree;
                let _ = self.config.save();
                if self.config.show_folder_tree {
                    self.sync_folder_tree();
                }
            }
            Message::MenuHelpShortcuts => {
                self.open_menu = None;
                let body = i18n::shortcuts_dialog_body(self.locale);
                self.modal = Some(ActiveModal::text_notice(
                    i18n::t(self.locale, TextKey::ShortcutsDialogTitle).to_string(),
                    body,
                ));
            }
            Message::MenuHelpAbout => {
                self.open_menu = None;
                self.show_about = !self.show_about;
            }
            Message::RowRightClicked(idx) => {
                self.open_menu = None;
                if !self.selection.is_selected(idx) {
                    self.selection
                        .click(idx, keyboard::Modifiers::empty(), self.entries.len());
                }
                if let Some(entry) = self.entries.get(idx)
                    && entry.kind != EntryKind::ParentDir
                {
                    let items = build_context_menu_items(
                        entry.kind == EntryKind::Archive,
                        &entry.name,
                        self.config.default_format,
                        self.locale,
                    );
                    self.context_menu = Some(ContextMenuState { items });
                }
            }
            Message::DismissContextMenu => {
                self.context_menu = None;
            }
            Message::ContextMenuSelected(action) => {
                self.context_menu = None;
                self.handle_context_menu_action(action);
            }
            Message::SettingsDialog(msg) => {
                self.handle_settings_dialog_message(msg);
            }
            Message::WizardDialog(msg) => {
                self.handle_wizard_dialog_message(msg);
            }
            Message::CloseTextModal => {
                self.modal = None;
            }
            Message::TextNoticeEditorAction(action) => {
                if !action.is_edit()
                    && let Some(ActiveModal::TextNotice { editor, .. }) = &mut self.modal
                {
                    editor.perform(action);
                }
            }
            Message::CopyTextNotice => {
                if let Some(ActiveModal::TextNotice { body, .. }) = &self.modal {
                    return clipboard::write(body.clone());
                }
            }
            Message::WindowClosed(id) => {
                if self.main_window_id == Some(id) {
                    return iced::exit();
                }
                if self.dialog_window_id == Some(id) {
                    self.dialog_window_id = None;
                    if self.active_job.is_some() {
                        self.cancel_active_job();
                    } else {
                        self.modal = None;
                        self.pending_password_action = None;
                    }
                }
            }
            Message::ToggleLocale => {
                self.locale = self.locale.toggle();
                if let Some(ActiveModal::Add(state)) = &mut self.modal {
                    state.refresh_overwrite_warning(self.locale);
                }
            }
            Message::CloseAbout => {
                self.show_about = false;
            }
            Message::AddDialog(msg) => {
                self.handle_add_dialog_message(msg);
            }
            Message::ExtractDialog(msg) => {
                self.handle_extract_dialog_message(msg);
            }
            Message::TestReportDialog(msg) => {
                return self.handle_test_report_message(msg);
            }
            Message::ViewDialog(msg) => {
                return self.handle_view_dialog_message(msg);
            }
            Message::DeleteDialog(msg) => {
                self.handle_delete_dialog_message(msg);
            }
            Message::FindDialog(msg) => {
                self.handle_find_dialog_message(msg);
            }
            Message::InfoDialog(msg) => {
                return self.handle_info_dialog_message(msg);
            }
            Message::PasswordDialog(msg) => {
                self.handle_password_dialog_message(msg);
            }
            Message::WorkerTick => {
                self.poll_active_job();
                self.poll_search_worker();
                self.poll_tree_loads();
                self.flush_pending_drops();
            }
            Message::CancelWorker => {
                self.cancel_active_job();
            }
            Message::CancelSearch => {
                if let Some(worker) = &self.search_worker {
                    worker.cancel();
                }
            }
        }
        Task::none()
    }

    pub fn view(&self, window: window::Id) -> Element<'_, Message> {
        if self.dialog_window_id == Some(window) {
            return self.view_dialog_window();
        }

        let mut layout_col = column![self.view_menubar(), h_line(theme::BORDER_MENU)];

        if self.show_about {
            layout_col = layout_col
                .push(self.view_about_banner())
                .push(h_line(theme::BORDER_TOOLBAR));
        }

        layout_col = layout_col
            .push(self.view_toolbar())
            .push(h_line(theme::BORDER_TOOLBAR))
            .push(self.view_address_row())
            .push(h_line(theme::BORDER_ADDRESS));

        if let Some(banner) = self.view_live_search_banner() {
            layout_col = layout_col.push(banner).push(h_line(theme::BORDER_ADDRESS));
        }

        let layout = layout_col
            .push(self.view_file_area())
            .push(h_line(theme::BORDER_ADDRESS))
            .push(self.view_statusbar())
            .width(Length::Fill)
            .height(Length::Fill);

        let mut base: Element<'_, Message> = layout.into();
        if self.drop_hovering && self.modal.is_none() && self.active_job.is_none() {
            base = stack![base, self.view_drop_overlay()].into();
        }

        if let Some(ctx_menu) = &self.context_menu {
            return view_context_menu(
                base,
                ctx_menu,
                Message::ContextMenuSelected,
                Message::DismissContextMenu,
            );
        }

        if let Some(menu_key) = self.open_menu {
            return self.view_dropdown_overlay(base, menu_key);
        }

        base
    }

    fn view_dialog_window(&self) -> Element<'_, Message> {
        let base: Element<'_, Message> = Space::new(Length::Fill, Length::Fill).into();

        if let Some(job) = &self.active_job {
            let progress = match job {
                ActiveJob::Add { progress, .. }
                | ActiveJob::Extract { progress, .. }
                | ActiveJob::Test { progress, .. }
                | ActiveJob::View { progress, .. }
                | ActiveJob::Delete { progress, .. }
                | ActiveJob::Inspect { progress, .. }
                | ActiveJob::Checksums { progress, .. }
                | ActiveJob::Repair { progress, .. } => progress,
            };
            return view_progress_dialog(base, progress, self.locale, Message::CancelWorker);
        }

        match &self.modal {
            Some(ActiveModal::Add(state)) => {
                view_add_dialog(base, state, self.locale, Message::AddDialog)
            }
            Some(ActiveModal::Extract(state)) => {
                view_extract_dialog(base, state, self.locale, Message::ExtractDialog)
            }
            Some(ActiveModal::TestReport(state)) => {
                view_test_report_dialog(base, state, self.locale, Message::TestReportDialog)
            }
            Some(ActiveModal::View(state)) => {
                view_view_dialog(base, state, self.locale, Message::ViewDialog)
            }
            Some(ActiveModal::Delete(state)) => {
                view_delete_dialog(base, state, self.locale, Message::DeleteDialog)
            }
            Some(ActiveModal::Find(state)) => {
                view_find_dialog(base, state, self.locale, Message::FindDialog)
            }
            Some(ActiveModal::Info(state)) => {
                view_info_dialog(base, state, self.locale, Message::InfoDialog)
            }
            Some(ActiveModal::Settings(state)) => {
                view_settings_dialog(base, state, self.locale, Message::SettingsDialog)
            }
            Some(ActiveModal::Wizard(state)) => {
                view_wizard_dialog(base, state, self.locale, Message::WizardDialog)
            }
            Some(ActiveModal::Password(state)) => {
                view_password_dialog(base, state, self.locale, Message::PasswordDialog)
            }
            Some(ActiveModal::TextNotice { title, editor, .. }) => {
                let content = text_editor(editor)
                    .on_action(Message::TextNoticeEditorAction)
                    .height(Length::Fixed(220.0))
                    .size(13);
                let footer = row![
                    button(text(i18n::t(self.locale, TextKey::BtnCopyLog)).size(13))
                        .padding([6, 14])
                        .style(theme::tool_button_style)
                        .on_press(Message::CopyTextNotice),
                    Space::with_width(Length::Fill),
                    button(text(i18n::t(self.locale, TextKey::BtnClose)).size(13))
                        .padding([6, 16])
                        .style(theme::primary_button_style)
                        .on_press(Message::CloseTextModal),
                ]
                .spacing(8)
                .width(Length::Fill);
                modal_overlay(
                    base,
                    title,
                    520.0,
                    content.into(),
                    None,
                    footer.into(),
                    Some(Message::CloseTextModal),
                )
            }
            None => base,
        }
    }

    fn cancel_active_job(&mut self) {
        match &mut self.active_job {
            Some(ActiveJob::Add { handle, progress }) => {
                handle.cancel();
                progress.cancelling = true;
            }
            Some(ActiveJob::Extract {
                handle, progress, ..
            }) => {
                handle.cancel();
                progress.cancelling = true;
            }
            Some(ActiveJob::Test {
                handle, progress, ..
            }) => {
                handle.cancel();
                progress.cancelling = true;
            }
            Some(ActiveJob::View { handle, progress }) => {
                handle.cancel();
                progress.cancelling = true;
            }
            Some(ActiveJob::Delete {
                handle, progress, ..
            }) => {
                handle.cancel();
                progress.cancelling = true;
            }
            Some(ActiveJob::Inspect { handle, progress }) => {
                handle.cancel();
                progress.cancelling = true;
            }
            Some(ActiveJob::Checksums {
                handle, progress, ..
            }) => {
                handle.cancel();
                progress.cancelling = true;
            }
            Some(ActiveJob::Repair { handle, progress }) => {
                handle.cancel();
                progress.cancelling = true;
            }
            None => {}
        }
    }

    fn handle_key_pressed(
        &mut self,
        key: Key,
        modifiers: keyboard::Modifiers,
        captured: bool,
    ) -> Task<Message> {
        if self.active_job.is_some() {
            if matches!(key, Key::Named(Named::Escape)) {
                self.cancel_active_job();
            }
            return Task::none();
        }

        if self.modal.is_some() {
            match key {
                Key::Named(Named::Escape) => {
                    self.modal = None;
                }
                Key::Named(Named::Enter) => {
                    self.confirm_active_modal();
                }
                _ => {}
            }
            return Task::none();
        }

        if matches!(key, Key::Named(Named::Escape))
            && (self.address_history_open || !self.address_suggestions.is_empty())
        {
            self.address_history_open = false;
            self.address_suggestions.clear();
            return Task::none();
        }

        // Keys consumed by a focused text field (address bar) must not trigger table
        // navigation or global shortcuts (e.g. Backspace = parent folder).
        if captured {
            return Task::none();
        }

        if let Some(worker) = &self.search_worker
            && matches!(key, Key::Named(Named::Escape))
        {
            worker.cancel();
            return Task::none();
        }

        if self.open_menu.is_some() || self.context_menu.is_some() {
            if matches!(key, Key::Named(Named::Escape)) {
                self.open_menu = None;
                self.context_menu = None;
            }
            return Task::none();
        }

        if modifiers.command() && matches!(&key, Key::Character(c) if c.eq_ignore_ascii_case("a")) {
            self.selection.select_all(&self.entries);
            self.last_click = None;
            return Task::none();
        }

        if modifiers.is_empty() || modifiers.shift() {
            let last = self.entries.len().saturating_sub(1);
            let cursor = self
                .selection
                .focus_index()
                .or_else(|| self.selection.first_selected());
            let page = ((self.viewport_height / ROW_HEIGHT).floor() as usize).max(1);
            let target = match &key {
                Key::Named(Named::ArrowDown) => {
                    Some(cursor.map(|i| i.saturating_add(1).min(last)).unwrap_or(0))
                }
                Key::Named(Named::ArrowUp) => {
                    Some(cursor.map(|i| i.saturating_sub(1)).unwrap_or(0))
                }
                Key::Named(Named::PageDown) => Some(
                    cursor
                        .map(|i| i.saturating_add(page).min(last))
                        .unwrap_or(0),
                ),
                Key::Named(Named::PageUp) => {
                    Some(cursor.map(|i| i.saturating_sub(page)).unwrap_or(0))
                }
                Key::Named(Named::Home) => Some(0),
                Key::Named(Named::End) => Some(last),
                _ => None,
            };
            if let Some(target) = target {
                if self.entries.is_empty() {
                    return Task::none();
                }
                let mods = if modifiers.shift() {
                    keyboard::Modifiers::SHIFT
                } else {
                    keyboard::Modifiers::empty()
                };
                self.selection.click(target, mods, self.entries.len());
                self.last_click = None;
                return self.reveal_row(target);
            }
        }

        if modifiers.is_empty() {
            match &key {
                Key::Named(Named::F5) => {
                    self.refresh_current_source(None);
                    return Task::none();
                }
                Key::Named(Named::Backspace) => {
                    self.navigate_up();
                    return Task::none();
                }
                Key::Named(Named::Enter) => {
                    if let Some(idx) = self.selection.selected_indices().into_iter().next()
                        && let Some(entry) = self.entries.get(idx).cloned()
                    {
                        self.activate_entry(idx, entry);
                    }
                    return Task::none();
                }
                _ => {}
            }
        }

        if let Some(action) = Action::from_shortcut(&key, modifiers) {
            self.handle_action(action);
        }
        Task::none()
    }

    /// Scrolls the virtualized table so that `row` is visible.
    fn reveal_row(&mut self, row: usize) -> Task<Message> {
        match scroll_to_reveal(row, self.scroll_offset, self.viewport_height) {
            Some(y) => {
                self.scroll_offset = y;
                scrollable::scroll_to(table_scroll_id(), scrollable::AbsoluteOffset { x: 0.0, y })
            }
            None => Task::none(),
        }
    }

    fn table_mode(&self) -> TableMode {
        if self.in_archive() {
            TableMode::Archive
        } else if self.in_search() {
            TableMode::SearchResults
        } else {
            TableMode::Disk
        }
    }

    fn layout_for(&self, mode: TableMode) -> &ColumnLayout {
        match mode {
            TableMode::Disk => &self.layouts.disk,
            TableMode::Archive => &self.layouts.archive,
            TableMode::SearchResults => &self.layouts.search,
        }
    }

    fn layout_for_mut(&mut self, mode: TableMode) -> &mut ColumnLayout {
        match mode {
            TableMode::Disk => &mut self.layouts.disk,
            TableMode::Archive => &mut self.layouts.archive,
            TableMode::SearchResults => &mut self.layouts.search,
        }
    }

    fn build_sort_keys(&self) -> Vec<SortKey> {
        let mode = self.table_mode();
        self.entries
            .iter()
            .enumerate()
            .map(|(idx, entry)| {
                let group = match entry.kind {
                    EntryKind::ParentDir => RowGroup::Parent,
                    EntryKind::Directory => RowGroup::Folder,
                    EntryKind::Archive | EntryKind::Config | EntryKind::File => RowGroup::File,
                };
                let (packed, crc) = if mode == TableMode::Archive {
                    self.archive_row_meta
                        .get(idx)
                        .copied()
                        .flatten()
                        .unwrap_or((None, None))
                } else {
                    (None, None)
                };
                let location = if mode == TableMode::SearchResults {
                    self.search_locations.get(idx).cloned().unwrap_or_default()
                } else {
                    String::new()
                };
                SortKey {
                    group,
                    name: entry.name.clone(),
                    size: entry.size,
                    packed,
                    type_label: i18n::entry_type_label(self.locale, entry).to_string(),
                    modified: entry.modified.clone(),
                    crc,
                    location,
                }
            })
            .collect()
    }

    /// Reorders every parallel vector of the current view according to `self.sort`.
    fn apply_sort(&mut self, reset_scroll: bool) {
        let order = {
            let keys = self.build_sort_keys();
            sorted_order(&keys, self.sort)
        };
        if order.len() == self.entries.len() && !order.is_empty() {
            let hit_order: Vec<usize> = order.iter().filter_map(|&o| o.checked_sub(1)).collect();
            apply_order(&mut self.entries, &order);
            if self.archive_row_meta.len() == order.len() {
                apply_order(&mut self.archive_row_meta, &order);
            }
            if self.search_locations.len() == order.len() {
                apply_order(&mut self.search_locations, &order);
            }
            if let EntrySource::SearchResults { hits, .. } = &mut self.source
                && hit_order.len() == hits.len()
            {
                apply_order(hits, &hit_order);
            }
            self.selection.remap(&order);
        }
        if reset_scroll {
            self.scroll_offset = 0.0;
            self.scroll_reset_pending = true;
        }
    }

    fn handle_drag_moved(&mut self, x: f32) {
        let Some(mut drag) = self.drag else {
            return;
        };
        let delta = drag.last_x.map(|last| x - last).unwrap_or(0.0);
        drag.last_x = Some(x);
        self.drag = Some(drag);
        if !delta.is_finite() || delta == 0.0 {
            return;
        }
        match drag.target {
            DragTarget::Column(idx) => {
                let mode = self.table_mode();
                self.layout_for_mut(mode).drag_divider(idx, delta);
            }
            DragTarget::TreeSplitter => {
                self.tree_width = (self.tree_width + delta).clamp(
                    diriangen_core::MIN_FOLDER_TREE_WIDTH as f32,
                    diriangen_core::MAX_FOLDER_TREE_WIDTH as f32,
                );
            }
        }
    }

    fn navigate_to_typed_path(&mut self, path: PathBuf) {
        if path.as_os_str().is_empty() {
            return;
        }
        if path.is_dir() {
            self.load_directory(path);
        } else if path.is_file() && FormatId::detect(&path).is_some() {
            self.open_archive(path);
        } else {
            self.status_note = Some(i18n::t(self.locale, TextKey::ErrPathNotFound).to_string());
        }
    }

    fn sync_address_from_source(&mut self) {
        self.address_input = match &self.source {
            EntrySource::Filesystem(dir) => dir.display().to_string(),
            EntrySource::Archive {
                archive_path,
                inner_dir,
                ..
            } => {
                if inner_dir.is_empty() {
                    archive_path.display().to_string()
                } else {
                    format!("{}/{}", archive_path.display(), inner_dir)
                }
            }
            EntrySource::SearchResults { origin_dir, .. } => origin_dir.display().to_string(),
        };
    }

    fn spawn_tree_load(&mut self, path: PathBuf) {
        let tx = self.tree_tx.clone();
        self.tree_loads_in_flight = self.tree_loads_in_flight.saturating_add(1);
        std::thread::spawn(move || {
            let result = read_subdirectories(&path);
            let _ = tx.send((path, result));
        });
    }

    fn poll_tree_loads(&mut self) {
        while let Ok((path, result)) = self.tree_rx.try_recv() {
            self.folder_tree.apply_loaded(&path, result);
            self.tree_loads_in_flight = self.tree_loads_in_flight.saturating_sub(1);
        }
    }

    fn sync_folder_tree(&mut self) {
        if !self.config.show_folder_tree {
            return;
        }
        let dir = match &self.source {
            EntrySource::Filesystem(dir) => dir.clone(),
            _ => self.current_disk_dir(),
        };
        let to_load = self.folder_tree.reveal(&dir);
        for path in to_load {
            self.spawn_tree_load(path);
        }
    }

    fn open_add_dialog(
        &mut self,
        sources: Vec<PathBuf>,
        base_dir: PathBuf,
        target_archive: Option<PathBuf>,
    ) {
        if sources.is_empty() {
            return;
        }
        let mut state = AddDialogState::new(base_dir, sources, self.locale);
        state.profiles = self.config.profiles.clone();
        for fav in &self.config.favorites {
            state.quick_folders.push((
                crate::ui::add_dialog::QuickFolderLabel::Custom(fav.name.clone()),
                fav.path.clone(),
            ));
        }
        if let Some(target) = target_archive {
            if let Some(fmt) = FormatId::from_path(&target) {
                if !state.available_formats.contains(&fmt) {
                    state.available_formats.push(fmt);
                }
                state.selected_format = fmt;
            }
            state.set_archive_path(target.display().to_string(), self.locale);
            // Preserve existing entries while adding/updating the dropped sources.
            state.set_update_mode(DialogUpdateMode::AddAndUpdate);
        }
        self.modal = Some(ActiveModal::Add(state));
    }

    fn flush_pending_drops(&mut self) {
        if self.pending_drops.is_empty() {
            return;
        }
        let paths = std::mem::take(&mut self.pending_drops);
        let ctx = if self.active_job.is_some() || self.modal.is_some() {
            DropContext::Busy
        } else {
            match &self.source {
                EntrySource::Filesystem(_) | EntrySource::SearchResults { .. } => {
                    DropContext::Filesystem
                }
                EntrySource::Archive {
                    archive_path,
                    format,
                    ..
                } => DropContext::Archive {
                    archive_path: archive_path.clone(),
                    editable: format.can_edit(),
                },
            }
        };
        let action = route_drop(&paths, &ctx, |p| FormatId::detect(p).is_some());
        match action {
            DropAction::OpenArchive(path) => self.open_archive(path),
            DropAction::AddToNewArchive(sources) => {
                let base_dir = self.current_disk_dir();
                self.open_add_dialog(sources, base_dir, None);
            }
            DropAction::AddToCurrentArchive {
                archive_path,
                sources,
            } => {
                let base_dir = archive_path
                    .parent()
                    .map(PathBuf::from)
                    .unwrap_or_else(|| self.current_disk_dir());
                self.open_add_dialog(sources, base_dir, Some(archive_path));
            }
            DropAction::Ignore => {}
        }
    }

    fn current_disk_dir(&self) -> PathBuf {
        match &self.source {
            EntrySource::Filesystem(dir) => dir.clone(),
            EntrySource::Archive { archive_path, .. } => archive_path
                .parent()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(".")),
            EntrySource::SearchResults { origin_dir, .. } => origin_dir.clone(),
        }
    }

    fn in_archive(&self) -> bool {
        matches!(self.source, EntrySource::Archive { .. })
    }

    fn in_search(&self) -> bool {
        matches!(self.source, EntrySource::SearchResults { .. })
    }

    fn action_context(&self) -> ActionContext {
        let selected = self.selection.selected_entries(&self.entries);
        let has_selection = !selected.is_empty();
        let has_archive_selected = match &self.source {
            EntrySource::SearchResults { hits, .. } => self
                .selection
                .selected_indices()
                .into_iter()
                .filter_map(|idx| idx.checked_sub(1).and_then(|hi| hits.get(hi)))
                .any(|hit| match &hit.origin {
                    SearchOrigin::Archive { .. } => true,
                    SearchOrigin::Disk(p) => !hit.is_dir && FormatId::from_path(p).is_some(),
                }),
            _ => selected.iter().any(|e| e.kind == EntryKind::Archive),
        };
        let archive_editable = match &self.source {
            EntrySource::Archive { format, .. } => format.can_edit(),
            EntrySource::Filesystem(_) | EntrySource::SearchResults { .. } => false,
        };

        ActionContext {
            has_selection,
            has_archive_selected,
            in_archive: self.in_archive(),
            archive_editable,
            in_search: self.in_search(),
            is_busy: self.active_job.is_some() || self.modal.is_some(),
        }
    }

    fn handle_action(&mut self, action: Action) {
        let ctx = self.action_context();
        if !action.is_enabled(&ctx) {
            return;
        }

        match action {
            Action::Add => {
                let sources: Vec<PathBuf> = self
                    .selection
                    .selected_entries(&self.entries)
                    .into_iter()
                    .map(|e| e.path.clone())
                    .collect();
                if sources.is_empty() {
                    self.status_note =
                        Some(i18n::t(self.locale, TextKey::StatusSelectItemsFirst).to_string());
                    return;
                }
                let base_dir = self.current_disk_dir();
                self.open_add_dialog(sources, base_dir, None);
            }
            Action::ExtractTo => {
                let (archive_path, filter) = match &self.source {
                    EntrySource::Archive { archive_path, .. } => {
                        let selected_paths: Vec<String> = self
                            .selection
                            .selected_entries(&self.entries)
                            .into_iter()
                            .map(|e| e.path.to_string_lossy().into_owned())
                            .collect();
                        let filter = if selected_paths.is_empty() {
                            None
                        } else {
                            Some(EntryFilter::new(selected_paths))
                        };
                        (archive_path.clone(), filter)
                    }
                    EntrySource::Filesystem(_) => {
                        let archive = self
                            .selection
                            .selected_entries(&self.entries)
                            .into_iter()
                            .find(|e| e.kind == EntryKind::Archive)
                            .map(|e| e.path.clone());
                        let Some(archive_path) = archive else {
                            self.status_note = Some(
                                i18n::t(self.locale, TextKey::ErrSelectArchiveFirst).to_string(),
                            );
                            return;
                        };
                        (archive_path, None)
                    }
                    EntrySource::SearchResults { hits, .. } => {
                        let selected_hits: Vec<&SearchHit> = self
                            .selection
                            .selected_indices()
                            .into_iter()
                            .filter_map(|idx| idx.checked_sub(1).and_then(|hi| hits.get(hi)))
                            .collect();
                        if let Some(SearchOrigin::Archive { archive_path, .. }) =
                            selected_hits.iter().find_map(|h| match &h.origin {
                                orig @ SearchOrigin::Archive { .. } => Some(orig),
                                _ => None,
                            })
                        {
                            let inner_paths: Vec<String> = selected_hits
                                .iter()
                                .filter_map(|h| match &h.origin {
                                    SearchOrigin::Archive {
                                        archive_path: ap,
                                        inner_path,
                                    } if ap == archive_path => Some(inner_path.clone()),
                                    _ => None,
                                })
                                .collect();
                            let filter =
                                (!inner_paths.is_empty()).then(|| EntryFilter::new(inner_paths));
                            (archive_path.clone(), filter)
                        } else if let Some(disk_archive) =
                            selected_hits.iter().find_map(|h| match &h.origin {
                                SearchOrigin::Disk(p)
                                    if !h.is_dir && FormatId::from_path(p).is_some() =>
                                {
                                    Some(p.clone())
                                }
                                _ => None,
                            })
                        {
                            (disk_archive, None)
                        } else {
                            self.status_note = Some(
                                i18n::t(self.locale, TextKey::ErrSelectArchiveFirst).to_string(),
                            );
                            return;
                        }
                    }
                };
                self.modal = Some(ActiveModal::Extract(
                    ExtractDialogState::new(
                        archive_path,
                        self.current_disk_dir(),
                        self.recent_extract_paths.clone(),
                    )
                    .with_filter(filter),
                ));
            }
            Action::Test => {
                let archives: Vec<PathBuf> = match &self.source {
                    EntrySource::Archive { archive_path, .. } => vec![archive_path.clone()],
                    EntrySource::Filesystem(_) => self
                        .selection
                        .selected_entries(&self.entries)
                        .into_iter()
                        .filter(|e| e.kind == EntryKind::Archive)
                        .map(|e| e.path.clone())
                        .collect(),
                    EntrySource::SearchResults { hits, .. } => {
                        let mut paths = Vec::new();
                        for idx in self.selection.selected_indices() {
                            if let Some(hit) = idx.checked_sub(1).and_then(|hi| hits.get(hi)) {
                                match &hit.origin {
                                    SearchOrigin::Archive { archive_path, .. } => {
                                        if !paths.contains(archive_path) {
                                            paths.push(archive_path.clone());
                                        }
                                    }
                                    SearchOrigin::Disk(p)
                                        if !hit.is_dir
                                            && FormatId::from_path(p).is_some()
                                            && !paths.contains(p) =>
                                    {
                                        paths.push(p.clone());
                                    }
                                    _ => {}
                                }
                            }
                        }
                        paths
                    }
                };
                if archives.is_empty() {
                    self.status_note =
                        Some(i18n::t(self.locale, TextKey::ErrSelectArchiveToTest).to_string());
                    return;
                }
                let title = i18n::testing_title(self.locale, archives.len());
                let password = if let EntrySource::Archive { archive_path, .. } = &self.source
                    && archives.len() == 1
                    && &archives[0] == archive_path
                {
                    self.archive_password.clone()
                } else {
                    None
                };
                let spec = TestJobSpec {
                    archives,
                    options: TestOptions {
                        continue_on_error: true,
                        compute_digests: true,
                        password,
                    },
                };
                if spec.options.password.is_none()
                    && spec.archives.iter().any(|p| archive_requires_password(p))
                {
                    self.request_password(
                        TextKey::PasswordPromptTest,
                        PendingPasswordAction::Test { spec, title },
                        None,
                    );
                } else {
                    self.spawn_test_job(spec, title);
                }
            }
            Action::View => {
                if let EntrySource::SearchResults { hits, .. } = &self.source {
                    let hit = self
                        .selection
                        .selected_indices()
                        .into_iter()
                        .filter_map(|idx| idx.checked_sub(1).and_then(|hi| hits.get(hi)))
                        .find(|h| !h.is_dir)
                        .cloned();
                    let Some(hit) = hit else {
                        self.status_note =
                            Some(i18n::t(self.locale, TextKey::ErrSelectFileToView).to_string());
                        return;
                    };
                    self.start_view_for_search_hit(&hit);
                    return;
                }
                let target = self
                    .selection
                    .selected_entries(&self.entries)
                    .into_iter()
                    .find(|e| !matches!(e.kind, EntryKind::Directory | EntryKind::ParentDir))
                    .cloned();
                let Some(entry) = target else {
                    self.status_note =
                        Some(i18n::t(self.locale, TextKey::ErrSelectFileToView).to_string());
                    return;
                };
                self.start_view_for_entry(&entry);
            }
            Action::Delete | Action::DeletePermanent => {
                let selected = self.selection.selected_entries(&self.entries);
                if selected.is_empty() {
                    self.status_note =
                        Some(i18n::t(self.locale, TextKey::ErrSelectItemsToDelete).to_string());
                    return;
                }
                let preview_names: Vec<String> = selected.iter().map(|e| e.name.clone()).collect();

                match &self.source {
                    EntrySource::Filesystem(_) => {
                        let paths: Vec<PathBuf> =
                            selected.into_iter().map(|e| e.path.clone()).collect();
                        let summary = summarize_delete_targets(&paths);
                        let permanent = action == Action::DeletePermanent;
                        self.modal = Some(ActiveModal::Delete(DeleteDialogState::new_disk(
                            paths,
                            summary,
                            preview_names,
                            permanent,
                        )));
                    }
                    EntrySource::Archive {
                        archive_path,
                        format,
                        ..
                    } => {
                        if !format.can_edit() {
                            self.status_note =
                                Some(i18n::t(self.locale, TextKey::ErrArchiveReadOnly).to_string());
                            return;
                        }
                        let mut summary = DeleteSummary::default();
                        let mut entries = Vec::with_capacity(selected.len());
                        for e in selected {
                            if e.kind == EntryKind::Directory {
                                summary.dirs = summary.dirs.saturating_add(1);
                            } else {
                                summary.files = summary.files.saturating_add(1);
                                summary.total_bytes =
                                    summary.total_bytes.saturating_add(e.size.unwrap_or(0));
                            }
                            entries.push(e.path.to_string_lossy().into_owned());
                        }
                        self.modal = Some(ActiveModal::Delete(DeleteDialogState::new_archive(
                            archive_path.clone(),
                            entries,
                            summary,
                            preview_names,
                        )));
                    }
                    EntrySource::SearchResults { .. } => {}
                }
            }
            Action::Find => {
                self.modal = Some(ActiveModal::Find(FindDialogState::new(
                    self.current_disk_dir(),
                )));
            }
            Action::Info => {
                let target_path = match &self.source {
                    EntrySource::Filesystem(dir) => self
                        .selection
                        .selected_entries(&self.entries)
                        .first()
                        .map(|e| e.path.clone())
                        .unwrap_or_else(|| dir.clone()),
                    EntrySource::Archive { archive_path, .. } => archive_path.clone(),
                    EntrySource::SearchResults {
                        origin_dir, hits, ..
                    } => self
                        .selection
                        .selected_indices()
                        .into_iter()
                        .filter_map(|idx| idx.checked_sub(1).and_then(|hi| hits.get(hi)))
                        .next()
                        .map(|hit| match &hit.origin {
                            SearchOrigin::Disk(p) => p.clone(),
                            SearchOrigin::Archive { archive_path, .. } => archive_path.clone(),
                        })
                        .unwrap_or_else(|| origin_dir.clone()),
                };
                let name = target_path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .filter(|n| !n.is_empty())
                    .unwrap_or_else(|| target_path.display().to_string());
                let title = format!(
                    "{} — {name}",
                    i18n::t(self.locale, TextKey::InfoDialogTitle)
                );
                let handle = WorkerHandle::spawn(move |ctx, reporter| {
                    run_inspect_job(target_path, ctx, reporter)
                });
                let progress = ProgressDialogState::new(title, TextKey::PhaseInspecting);
                self.active_job = Some(ActiveJob::Inspect { handle, progress });
            }
            Action::Wizard => {
                let sources: Vec<PathBuf> = self
                    .selection
                    .selected_entries(&self.entries)
                    .into_iter()
                    .map(|e| e.path.clone())
                    .collect();
                let selected_archive = self
                    .selection
                    .selected_entries(&self.entries)
                    .into_iter()
                    .find(|e| e.kind == EntryKind::Archive)
                    .map(|e| e.path.clone());
                self.modal = Some(ActiveModal::Wizard(WizardDialogState::new(
                    self.current_disk_dir(),
                    sources,
                    selected_archive,
                    self.config.default_format,
                )));
            }
            Action::Repair => {
                let target = match &self.source {
                    EntrySource::Archive { archive_path, .. } => Some(archive_path.clone()),
                    _ => self
                        .selection
                        .selected_entries(&self.entries)
                        .into_iter()
                        .find(|e| e.kind == EntryKind::Archive)
                        .map(|e| e.path.clone()),
                };
                let Some(archive_path) = target else {
                    self.status_note =
                        Some(i18n::t(self.locale, TextKey::ErrSelectArchiveToRepair).to_string());
                    return;
                };
                let title = i18n::t(self.locale, TextKey::RepairDialogTitle).to_string();
                let handle = WorkerHandle::spawn(move |ctx, reporter| {
                    run_repair_job(archive_path, ctx, reporter)
                });
                let progress = ProgressDialogState::new(title, TextKey::PhaseRepairingArchive);
                self.active_job = Some(ActiveJob::Repair { handle, progress });
            }
        }
    }

    fn spawn_extract_job(&mut self, spec: crate::worker::ExtractJobSpec, title: String) {
        let handle = WorkerHandle::spawn({
            let spec = spec.clone();
            move |ctx, reporter| run_extract_job(spec, ctx, reporter)
        });
        let progress = ProgressDialogState::new(title.clone(), TextKey::PhaseExtractingArchive);
        self.active_job = Some(ActiveJob::Extract {
            handle,
            progress,
            spec,
            title,
        });
    }

    fn spawn_test_job(&mut self, spec: TestJobSpec, title: String) {
        let handle = WorkerHandle::spawn({
            let spec = spec.clone();
            move |ctx, reporter| run_test_job(spec, ctx, reporter)
        });
        let progress = ProgressDialogState::new(title.clone(), TextKey::PhaseTestingArchives);
        self.active_job = Some(ActiveJob::Test {
            handle,
            progress,
            spec,
            title,
        });
    }

    fn request_password(
        &mut self,
        prompt: TextKey,
        action: PendingPasswordAction,
        error: Option<String>,
    ) {
        let mut state = PasswordDialogState::new(prompt);
        state.error = error;
        self.pending_password_action = Some(action);
        self.modal = Some(ActiveModal::Password(state));
    }

    fn handle_password_dialog_message(&mut self, msg: PasswordDialogMessage) {
        match msg {
            PasswordDialogMessage::PasswordChanged(value) => {
                if let Some(ActiveModal::Password(state)) = &mut self.modal {
                    state.set_password(value);
                }
            }
            PasswordDialogMessage::Confirm => self.confirm_password_dialog(),
            PasswordDialogMessage::Cancel => {
                self.pending_password_action = None;
                self.modal = None;
            }
        }
    }

    fn confirm_password_dialog(&mut self) {
        let Some(ActiveModal::Password(state)) = &mut self.modal else {
            return;
        };
        if state.password.is_empty() {
            state.error = Some(i18n::t(self.locale, TextKey::ErrPasswordEmpty).to_string());
            return;
        }
        let secret = SecretString::from(state.take_password());
        let action = self.pending_password_action.take();
        self.modal = None;
        match action {
            Some(PendingPasswordAction::OpenArchive { path, inner_dir }) => {
                self.archive_password = Some(secret);
                self.open_archive_at(path, inner_dir);
            }
            Some(PendingPasswordAction::Extract { mut spec, title }) => {
                spec.options.password = Some(secret);
                self.spawn_extract_job(spec, title);
            }
            Some(PendingPasswordAction::Test { mut spec, title }) => {
                spec.options.password = Some(secret);
                self.spawn_test_job(spec, title);
            }
            None => {}
        }
    }

    fn handle_add_dialog_message(&mut self, msg: AddDialogMessage) {
        let locale = self.locale;
        let Some(ActiveModal::Add(state)) = &mut self.modal else {
            return;
        };

        match msg {
            AddDialogMessage::SelectTab(tab) => state.set_tab(tab),
            AddDialogMessage::PathChanged(path) => state.set_archive_path(path, locale),
            AddDialogMessage::BrowseClicked => state.toggle_browse_panel(),
            AddDialogMessage::ProfilesClicked => state.toggle_profiles_panel(),
            AddDialogMessage::UpdateModeSelected(choice) => state.set_update_mode(choice.value),
            AddDialogMessage::FormatSelected(fmt) => state.set_format(fmt, locale),
            AddDialogMessage::CompressionSelected(choice) => {
                state.set_compression_level(choice.value);
            }
            AddDialogMessage::DictionarySelected(size) => state.set_dictionary_size(size),
            AddDialogMessage::SplitPresetSelected(choice) => state.set_split_preset(choice.value),
            AddDialogMessage::SplitUnitSelected(unit) => state.set_split_unit(unit),
            AddDialogMessage::ToggleDeleteAfter(v) => state.set_delete_after_archive(v),
            AddDialogMessage::ToggleCreateSolid(v) => state.set_create_solid(v),
            AddDialogMessage::ToggleAddRecovery(v) => state.set_add_recovery_record(v),
            AddDialogMessage::ToggleTestAfter(v) => state.set_test_after_archive(v),
            AddDialogMessage::ToggleLockArchive(v) => state.set_lock_archive(v),
            AddDialogMessage::SetPasswordClicked => state.toggle_password_panel(),
            AddDialogMessage::PasswordChanged(p) => state.set_password(p),
            AddDialogMessage::PasswordConfirmChanged(p) => state.set_password_confirm(p),
            AddDialogMessage::ToggleEncryptFilenames(v) => state.set_encrypt_filenames(v),
            AddDialogMessage::ClearPassword => state.clear_password(),
            AddDialogMessage::CodecSelected(choice) => state.set_sevenz_codec(choice.value),
            AddDialogMessage::RecoverySelected(percent) => state.set_recovery_percent(percent),
            AddDialogMessage::CommentChanged(comment) => state.set_comment(comment),
            AddDialogMessage::ExcludePatternsChanged(p) => state.set_exclude_patterns(p),
            AddDialogMessage::ToggleStoreFullPaths(v) => state.set_store_full_paths(v),
            AddDialogMessage::ToggleGenerateBackupName(v) => state.set_generate_backup_name(v),
            AddDialogMessage::TogglePreserveMtime(v) => state.set_preserve_mtime(v),
            AddDialogMessage::ToggleSetArchiveTimeLatest(v) => {
                state.set_set_archive_time_to_latest(v);
            }
            AddDialogMessage::QuickFolderSelected(folder) => {
                state.apply_quick_folder(&folder, locale);
            }
            AddDialogMessage::ProfileNameChanged(name) => {
                state.profile_name_input = name;
            }
            AddDialogMessage::LoadProfile(idx) => {
                if let Some(prof) = state.profiles.get(idx).cloned() {
                    state.apply_profile(&prof, locale);
                }
            }
            AddDialogMessage::SaveProfile => {
                let name = state.profile_name_input.trim().to_string();
                if !name.is_empty() {
                    let prof = state.to_profile(name);
                    self.config.upsert_profile(prof);
                    let _ = self.config.save();
                    if let Some(ActiveModal::Add(st)) = &mut self.modal {
                        st.profiles = self.config.profiles.clone();
                        st.profile_name_input.clear();
                    }
                }
            }
            AddDialogMessage::DeleteProfile(name) => {
                self.config.remove_profile(&name);
                let _ = self.config.save();
                if let Some(ActiveModal::Add(st)) = &mut self.modal {
                    st.profiles = self.config.profiles.clone();
                }
            }
            AddDialogMessage::HelpClicked => state.show_notice(TextKey::NoticeHelpAdd),
            AddDialogMessage::Confirm => self.confirm_active_modal(),
            AddDialogMessage::Cancel => self.modal = None,
        }
    }

    fn handle_settings_dialog_message(&mut self, msg: SettingsDialogMessage) {
        let Some(ActiveModal::Settings(state)) = &mut self.modal else {
            return;
        };
        match msg {
            SettingsDialogMessage::LocaleSelected(loc) => {
                state.locale = loc;
                self.locale = loc;
            }
            SettingsDialogMessage::DefaultFormatSelected(fmt) => state.default_format = fmt,
            SettingsDialogMessage::DefaultLevelSelected(choice) => {
                state.default_level = choice.value;
            }
            SettingsDialogMessage::ToggleToolbarLabels(v) => state.show_toolbar_labels = v,
            SettingsDialogMessage::ToggleFolderTree(v) => state.show_folder_tree = v,
            SettingsDialogMessage::MaxEntryChanged(v) => state.max_entry_mib = v,
            SettingsDialogMessage::MaxTotalChanged(v) => state.max_total_mib = v,
            SettingsDialogMessage::MaxRatioChanged(v) => state.max_ratio = v,
            SettingsDialogMessage::Save => {
                state.apply_to_config(&mut self.config);
                let _ = self.config.save();
                state.saved_notice = Some(TextKey::SettingsSavedNotice);
            }
            SettingsDialogMessage::Close => self.modal = None,
        }
    }

    fn handle_wizard_dialog_message(&mut self, msg: WizardDialogMessage) {
        let Some(ActiveModal::Wizard(state)) = &mut self.modal else {
            return;
        };
        match msg {
            WizardDialogMessage::SelectIntent(intent) => state.set_intent(intent),
            WizardDialogMessage::TargetPathChanged(p) => state.target_path = p,
            WizardDialogMessage::FormatSelected(fmt) => state.format = fmt,
            WizardDialogMessage::Back => state.prev_step(),
            WizardDialogMessage::Next => state.next_step(),
            WizardDialogMessage::Cancel => self.modal = None,
            WizardDialogMessage::Finish => {
                let cloned = state.clone();
                self.modal = None;
                match cloned.intent {
                    WizardIntent::UnpackArchive => {
                        if let Some(archive) = cloned.selected_archive {
                            let dest = PathBuf::from(cloned.target_path);
                            self.start_quick_extract(archive, dest, PathMode::PreservePaths);
                        } else {
                            self.handle_action(Action::ExtractTo);
                        }
                    }
                    WizardIntent::CreateArchive | WizardIntent::AddToExisting => {
                        let mut add_state =
                            AddDialogState::new(cloned.base_dir, cloned.sources, self.locale);
                        add_state.set_format(cloned.format, self.locale);
                        add_state.set_archive_path(cloned.target_path, self.locale);
                        if cloned.intent == WizardIntent::AddToExisting {
                            add_state
                                .set_update_mode(crate::ui::add_dialog::UpdateMode::AddAndUpdate);
                        }
                        self.modal = Some(ActiveModal::Add(add_state));
                    }
                }
            }
        }
    }

    fn handle_context_menu_action(&mut self, action: ContextMenuAction) {
        match action {
            ContextMenuAction::AddToArchive | ContextMenuAction::CompressAndEmail => {
                self.handle_action(Action::Add);
            }
            ContextMenuAction::QuickAdd(archive_name)
            | ContextMenuAction::QuickCompressAndEmail(archive_name) => {
                let sources: Vec<PathBuf> = self
                    .selection
                    .selected_entries(&self.entries)
                    .into_iter()
                    .map(|e| e.path.clone())
                    .collect();
                if sources.is_empty() {
                    return;
                }
                let output_path = self.current_disk_dir().join(archive_name);
                let spec = crate::worker::AddJobSpec {
                    sources,
                    output_path,
                    format: self.config.default_format,
                    options: ArchiveOptions {
                        compression_level: self.config.default_compression_level,
                        ..ArchiveOptions::default()
                    },
                    test_after_archive: false,
                    delete_after_archive: false,
                };
                let title = i18n::creating_title(self.locale, spec.format.display_name());
                let handle =
                    WorkerHandle::spawn(move |ctx, reporter| run_add_job(spec, ctx, reporter));
                let progress = ProgressDialogState::new(title, TextKey::PhaseCreatingArchive);
                self.active_job = Some(ActiveJob::Add { handle, progress });
            }
            ContextMenuAction::ExtractFiles => {
                self.handle_action(Action::ExtractTo);
            }
            ContextMenuAction::ExtractHere => {
                if let Some(archive) = self
                    .selection
                    .selected_entries(&self.entries)
                    .into_iter()
                    .find(|e| e.kind == EntryKind::Archive)
                    .map(|e| e.path.clone())
                {
                    let dest = self.current_disk_dir();
                    self.start_quick_extract(archive, dest, PathMode::PreservePaths);
                }
            }
            ContextMenuAction::ExtractToSubdir(_stem) => {
                if let Some(archive) = self
                    .selection
                    .selected_entries(&self.entries)
                    .into_iter()
                    .find(|e| e.kind == EntryKind::Archive)
                    .map(|e| e.path.clone())
                {
                    let dest = self.current_disk_dir();
                    self.start_quick_extract(archive, dest, PathMode::SubdirFromArchive);
                }
            }
        }
    }

    fn start_quick_extract(
        &mut self,
        archive_path: PathBuf,
        dest_dir: PathBuf,
        path_mode: PathMode,
    ) {
        let password = if let EntrySource::Archive {
            archive_path: active,
            ..
        } = &self.source
            && active == &archive_path
        {
            self.archive_password.clone()
        } else {
            None
        };
        let spec = crate::worker::ExtractJobSpec {
            archive_path: archive_path.clone(),
            dest_dir,
            options: ExtractOptions {
                path_mode,
                password,
                ..ExtractOptions::default()
            },
        };
        let archive_name = archive_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| archive_path.display().to_string());
        let title = i18n::extracting_title(self.locale, &archive_name);
        let handle = WorkerHandle::spawn({
            let spec = spec.clone();
            move |ctx, reporter| run_extract_job(spec, ctx, reporter)
        });
        let progress = ProgressDialogState::new(title.clone(), TextKey::PhaseExtractingArchive);
        self.active_job = Some(ActiveJob::Extract {
            handle,
            progress,
            spec,
            title,
        });
    }

    fn view_dropdown_overlay<'a>(
        &'a self,
        base: Element<'a, Message>,
        menu_key: TextKey,
    ) -> Element<'a, Message> {
        let ctx = self.action_context();
        let mut items = Column::new().spacing(2);

        let left_offset = match menu_key {
            TextKey::MenuFile => 8.0,
            TextKey::MenuCommands => 58.0,
            TextKey::MenuTools => 145.0,
            TextKey::MenuFavorites => 205.0,
            TextKey::MenuOptions => 282.0,
            TextKey::MenuHelp => 352.0,
            _ => 8.0,
        };

        let mut menu_entries: Vec<(String, Option<Message>)> = Vec::new();
        let mut push_item = |label: String, msg: Option<Message>| {
            menu_entries.push((label, msg));
        };

        match menu_key {
            TextKey::MenuFile => {
                push_item(
                    i18n::t(self.locale, TextKey::MenuOpenArchive).to_string(),
                    Some(Message::MenuFileOpenArchive),
                );
                push_item(
                    i18n::t(self.locale, TextKey::MenuChangeFolder).to_string(),
                    Some(Message::NavigateUp),
                );
                push_item(
                    i18n::t(self.locale, TextKey::MenuCopyPaths).to_string(),
                    Some(Message::MenuFileCopyPaths),
                );
                push_item(
                    i18n::t(self.locale, TextKey::MenuExit).to_string(),
                    Some(Message::MenuFileExit),
                );
            }
            TextKey::MenuCommands => {
                for (act, shortcut) in [
                    (Action::Add, "Alt+A"),
                    (Action::ExtractTo, "Alt+E"),
                    (Action::Test, "Alt+T"),
                    (Action::View, "Alt+V"),
                    (Action::Delete, "Del"),
                    (Action::Find, "F3"),
                    (Action::Repair, "Alt+R"),
                ] {
                    let label = format!("{}  ({shortcut})", i18n::t(self.locale, act.label_key()));
                    let msg = act.is_enabled(&ctx).then_some(Message::DispatchAction(act));
                    push_item(label, msg);
                }
            }
            TextKey::MenuTools => {
                push_item(
                    format!("{}  (Alt+W)", i18n::t(self.locale, TextKey::ActionWizard)),
                    Some(Message::DispatchAction(Action::Wizard)),
                );
                push_item(
                    i18n::t(self.locale, TextKey::MenuConvertArchive).to_string(),
                    Some(Message::MenuToolsConvert),
                );
                push_item(
                    i18n::t(self.locale, TextKey::MenuBenchmark).to_string(),
                    Some(Message::MenuToolsBenchmark),
                );
                push_item(
                    i18n::t(self.locale, TextKey::MenuGenerateReport).to_string(),
                    Some(Message::MenuToolsGenerateReport),
                );
            }
            TextKey::MenuFavorites => {
                push_item(
                    i18n::t(self.locale, TextKey::MenuAddFavorite).to_string(),
                    Some(Message::MenuFavoritesAddCurrent),
                );
                if self.config.favorites.is_empty() {
                    push_item(
                        i18n::t(self.locale, TextKey::MenuNoFavorites).to_string(),
                        None,
                    );
                } else {
                    for fav in &self.config.favorites {
                        push_item(
                            fav.name.clone(),
                            Some(Message::MenuFavoritesOpen(fav.path.clone())),
                        );
                    }
                    push_item(
                        i18n::t(self.locale, TextKey::MenuOrganizeFavorites).to_string(),
                        Some(Message::MenuFavoritesClear),
                    );
                }
            }
            TextKey::MenuOptions => {
                push_item(
                    i18n::t(self.locale, TextKey::MenuSettings).to_string(),
                    Some(Message::MenuOptionsOpenSettings),
                );
                push_item(
                    i18n::t(self.locale, TextKey::MenuShowToolbarLabels).to_string(),
                    Some(Message::MenuOptionsToggleToolbarLabels),
                );
                push_item(
                    i18n::t(self.locale, TextKey::MenuShowFolderTree).to_string(),
                    Some(Message::MenuOptionsToggleFolderTree),
                );
            }
            TextKey::MenuHelp => {
                push_item(
                    i18n::t(self.locale, TextKey::MenuKeyboardShortcuts).to_string(),
                    Some(Message::MenuHelpShortcuts),
                );
                push_item(
                    i18n::t(self.locale, TextKey::MenuAbout).to_string(),
                    Some(Message::MenuHelpAbout),
                );
            }
            _ => {}
        }

        for (label, msg) in menu_entries {
            let mut btn = button(text(label).size(12).color(theme::TEXT_PRIMARY))
                .width(Length::Fill)
                .padding([5, 10])
                .style(theme::file_row_button_style(false));
            if let Some(m) = msg {
                btn = btn.on_press(m);
            }
            items = items.push(btn);
        }

        let card = container(items)
            .width(Length::Fixed(240.0))
            .padding(6)
            .style(theme::modal_card_style);

        let overlay = mouse_area(
            container(opaque(card))
                .width(Length::Fill)
                .height(Length::Fill)
                .padding(Padding {
                    top: 32.0,
                    right: 12.0,
                    bottom: 12.0,
                    left: left_offset,
                }),
        )
        .on_press(Message::DismissMenus);

        stack![base, overlay].into()
    }

    fn handle_extract_dialog_message(&mut self, msg: ExtractDialogMessage) {
        let Some(ActiveModal::Extract(state)) = &mut self.modal else {
            return;
        };

        match msg {
            ExtractDialogMessage::DestChanged(dest) => state.set_dest_dir(dest),
            ExtractDialogMessage::RecentSelected(dest) => state.set_dest_dir(dest),
            ExtractDialogMessage::ToggleSubdir(v) => state.set_extract_to_subdir(v),
            ExtractDialogMessage::PolicySelected(policy) => state.set_overwrite_policy(policy),
            ExtractDialogMessage::TogglePreserveMtime(v) => state.set_preserve_mtime(v),
            ExtractDialogMessage::TogglePreservePermissions(v) => {
                state.set_preserve_permissions(v);
            }
            ExtractDialogMessage::ToggleKeepBroken(v) => state.set_keep_broken_files(v),
            ExtractDialogMessage::Confirm => self.confirm_active_modal(),
            ExtractDialogMessage::Cancel => self.modal = None,
        }
    }

    fn handle_test_report_message(&mut self, msg: TestReportDialogMessage) -> Task<Message> {
        match msg {
            TestReportDialogMessage::CopyLog => {
                if let Some(ActiveModal::TestReport(state)) = &mut self.modal {
                    state.copied_notice = true;
                    return clipboard::write(state.report.format_plain_log());
                }
                Task::none()
            }
            TestReportDialogMessage::Close => {
                self.modal = None;
                Task::none()
            }
        }
    }

    fn handle_view_dialog_message(&mut self, msg: ViewDialogMessage) -> Task<Message> {
        match msg {
            ViewDialogMessage::SetMode(mode) => {
                if let Some(ActiveModal::View(state)) = &mut self.modal {
                    state.set_mode(mode);
                }
                Task::none()
            }
            ViewDialogMessage::SearchChanged(query) => {
                if let Some(ActiveModal::View(state)) = &mut self.modal {
                    state.set_search_query(query);
                }
                Task::none()
            }
            ViewDialogMessage::NextMatch => {
                if let Some(ActiveModal::View(state)) = &mut self.modal {
                    state.next_match();
                }
                Task::none()
            }
            ViewDialogMessage::PrevMatch => {
                if let Some(ActiveModal::View(state)) = &mut self.modal {
                    state.prev_match();
                }
                Task::none()
            }
            ViewDialogMessage::NextHexPage => {
                if let Some(ActiveModal::View(state)) = &mut self.modal {
                    state.next_hex_page();
                }
                Task::none()
            }
            ViewDialogMessage::PrevHexPage => {
                if let Some(ActiveModal::View(state)) = &mut self.modal {
                    state.prev_hex_page();
                }
                Task::none()
            }
            ViewDialogMessage::CopyContent => {
                if let Some(ActiveModal::View(state)) = &mut self.modal {
                    state.copied_notice = true;
                    return clipboard::write(state.clipboard_text());
                }
                Task::none()
            }
            ViewDialogMessage::Close => {
                self.modal = None;
                Task::none()
            }
        }
    }

    fn handle_delete_dialog_message(&mut self, msg: DeleteDialogMessage) {
        let Some(ActiveModal::Delete(state)) = &mut self.modal else {
            return;
        };

        match msg {
            DeleteDialogMessage::TogglePermanent(v) => state.set_permanent(v),
            DeleteDialogMessage::Confirm => self.confirm_active_modal(),
            DeleteDialogMessage::Cancel => self.modal = None,
        }
    }

    fn handle_find_dialog_message(&mut self, msg: FindDialogMessage) {
        let Some(ActiveModal::Find(state)) = &mut self.modal else {
            return;
        };

        match msg {
            FindDialogMessage::RootChanged(v) => state.set_root_dir(v),
            FindDialogMessage::NamePatternChanged(v) => state.set_name_pattern(v),
            FindDialogMessage::MatchModeSelected(m) => state.set_match_mode(m),
            FindDialogMessage::ToggleCaseSensitive(v) => state.set_case_sensitive(v),
            FindDialogMessage::ToggleInArchives(v) => state.set_search_in_archives(v),
            FindDialogMessage::ContentChanged(v) => state.set_content_pattern(v),
            FindDialogMessage::MinBytesChanged(v) => state.set_min_bytes(v),
            FindDialogMessage::MaxBytesChanged(v) => state.set_max_bytes(v),
            FindDialogMessage::Confirm => self.confirm_active_modal(),
            FindDialogMessage::Cancel => self.modal = None,
        }
    }

    fn handle_info_dialog_message(&mut self, msg: InfoDialogMessage) -> Task<Message> {
        match msg {
            InfoDialogMessage::SelectTab(tab) => {
                if let Some(ActiveModal::Info(state)) = &mut self.modal {
                    state.set_tab(tab);
                }
                Task::none()
            }
            InfoDialogMessage::ComputeChecksums => {
                let Some(ActiveModal::Info(state)) = self.modal.take() else {
                    return Task::none();
                };
                if state.report.disk.is_dir {
                    self.modal = Some(ActiveModal::Info(state));
                    return Task::none();
                }
                let path = state.report.disk.path.clone();
                let title = format!(
                    "{} — {}",
                    i18n::t(self.locale, TextKey::TabInfoChecksums),
                    state.report.disk.name
                );
                let handle = WorkerHandle::spawn(move |ctx, reporter| {
                    run_checksums_job(path, ctx, reporter)
                });
                let progress = ProgressDialogState::new(title, TextKey::PhaseComputingChecksums);
                self.active_job = Some(ActiveJob::Checksums {
                    handle,
                    progress,
                    info_state: state,
                });
                Task::none()
            }
            InfoDialogMessage::CopyChecksums => {
                if let Some(ActiveModal::Info(state)) = &mut self.modal {
                    let clip = state.format_checksums_clipboard();
                    if !clip.is_empty() {
                        state.copied_notice = true;
                        return clipboard::write(clip);
                    }
                }
                Task::none()
            }
            InfoDialogMessage::Close => {
                self.modal = None;
                Task::none()
            }
        }
    }

    fn confirm_active_modal(&mut self) {
        match &mut self.modal {
            Some(ActiveModal::Add(state)) => {
                if let Ok(spec) = state.validate(self.locale) {
                    let title = i18n::creating_title(self.locale, spec.format.display_name());
                    let handle =
                        WorkerHandle::spawn(move |ctx, reporter| run_add_job(spec, ctx, reporter));
                    let progress = ProgressDialogState::new(title, TextKey::ProgressPreparing);
                    self.modal = None;
                    self.active_job = Some(ActiveJob::Add { handle, progress });
                }
            }
            Some(ActiveModal::Extract(state)) => {
                if let Ok(mut spec) = state.validate() {
                    let dest_str = spec.dest_dir.display().to_string();
                    self.push_recent_extract_path(dest_str);
                    if spec.options.password.is_none()
                        && let EntrySource::Archive { archive_path, .. } = &self.source
                        && archive_path == &spec.archive_path
                    {
                        spec.options.password = self.archive_password.clone();
                    }
                    let archive_name = spec
                        .archive_path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| spec.archive_path.display().to_string());
                    let title = i18n::extracting_title(self.locale, &archive_name);
                    self.modal = None;
                    if spec.options.password.is_none()
                        && archive_requires_password(&spec.archive_path)
                    {
                        self.request_password(
                            TextKey::PasswordPromptExtract,
                            PendingPasswordAction::Extract { spec, title },
                            None,
                        );
                    } else {
                        self.spawn_extract_job(spec, title);
                    }
                }
            }
            Some(ActiveModal::TestReport(_)) => {
                self.modal = None;
            }
            Some(ActiveModal::View(_)) => {
                // Keep Enter free for search input inside View dialog; Close/Esc closes it.
            }
            Some(ActiveModal::Delete(state)) => {
                let target = state.to_target();
                let prev_selected_idx = self.selection.first_selected();
                let title = if state.is_archive() {
                    i18n::t(self.locale, TextKey::DeleteArchiveDialogTitle).to_string()
                } else {
                    i18n::t(self.locale, TextKey::DeleteDialogTitle).to_string()
                };
                let handle =
                    WorkerHandle::spawn(move |ctx, reporter| run_delete_job(target, ctx, reporter));
                let progress = ProgressDialogState::new(title, TextKey::PhaseDeletingItems);
                self.modal = None;
                self.active_job = Some(ActiveJob::Delete {
                    handle,
                    progress,
                    prev_selected_idx,
                });
            }
            Some(ActiveModal::Find(state)) => {
                if let Ok(query) = state.validate() {
                    if let Some(prev_worker) = self.search_worker.take() {
                        prev_worker.cancel();
                    }
                    let origin_dir = self.current_disk_dir();
                    let label = if query.name_pattern.is_empty() {
                        "*".to_string()
                    } else {
                        query.name_pattern.clone()
                    };
                    let query_label =
                        format!("{}: {label}", i18n::t(self.locale, TextKey::ActionFind));
                    self.source = EntrySource::SearchResults {
                        origin_dir,
                        query_label,
                        hits: Vec::new(),
                    };
                    self.entries = vec![FileEntry {
                        name: "..".to_string(),
                        path: PathBuf::from(".."),
                        kind: EntryKind::ParentDir,
                        size: None,
                        type_label: String::new(),
                        modified: String::new(),
                    }];
                    self.archive_row_meta.clear();
                    self.search_locations = vec![String::new()];
                    self.total_files = 0;
                    self.total_bytes = 0;
                    self.selection.reset_for_entries(&self.entries);
                    self.last_click = None;
                    self.status_note = None;
                    self.modal = None;
                    self.scroll_offset = 0.0;
                    self.scroll_reset_pending = true;
                    self.sync_address_from_source();
                    self.search_worker = Some(SearchWorkerHandle::spawn(query));
                }
            }
            Some(ActiveModal::Password(_)) => {
                self.confirm_password_dialog();
            }
            Some(ActiveModal::Info(_))
            | Some(ActiveModal::Settings(_))
            | Some(ActiveModal::Wizard(_))
            | Some(ActiveModal::TextNotice { .. }) => {
                self.modal = None;
            }
            None => {}
        }
    }

    fn push_recent_extract_path(&mut self, path: String) {
        self.recent_extract_paths.retain(|p| p != &path);
        self.recent_extract_paths.insert(0, path);
        self.recent_extract_paths.truncate(8);
    }

    fn poll_active_job(&mut self) {
        match &mut self.active_job {
            Some(ActiveJob::Add { handle, progress }) => {
                if let Some(outcome) = drain_worker_events(handle, progress) {
                    self.active_job = None;
                    if let EntrySource::Filesystem(dir) = &self.source {
                        self.load_directory(dir.clone());
                    }
                    self.status_note = Some(match outcome {
                        WorkerOutcome::Completed(res) => {
                            let archive_name = res
                                .output_path
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_else(|| res.output_path.display().to_string());
                            let verified = res.test_report.map(|r| r.entries_tested);
                            i18n::created_note(
                                self.locale,
                                &archive_name,
                                verified,
                                res.deleted_sources,
                            )
                        }
                        WorkerOutcome::Cancelled => {
                            i18n::t(self.locale, TextKey::StatusCancelled).to_string()
                        }
                        WorkerOutcome::Failed(err) => {
                            i18n::archive_failed_note_core(self.locale, &err)
                        }
                    });
                }
            }
            Some(ActiveJob::Extract {
                handle,
                progress,
                spec,
                title,
            }) => {
                if let Some(outcome) = drain_worker_events(handle, progress) {
                    let spec = spec.clone();
                    let title = title.clone();
                    self.active_job = None;
                    if let EntrySource::Filesystem(dir) = &self.source {
                        self.load_directory(dir.clone());
                    }
                    match outcome {
                        WorkerOutcome::Completed(res) => {
                            let archive_name = res
                                .archive_path
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_else(|| res.archive_path.display().to_string());
                            self.status_note = Some(i18n::extracted_note(
                                self.locale,
                                &archive_name,
                                res.report.extracted_files,
                                res.report.skipped_conflicts,
                                res.report.renamed_conflicts,
                            ));
                        }
                        WorkerOutcome::Cancelled => {
                            self.status_note =
                                Some(i18n::t(self.locale, TextKey::StatusCancelled).to_string());
                        }
                        WorkerOutcome::Failed(err)
                            if matches!(
                                err,
                                DiriangenError::PasswordRequired(_)
                                    | DiriangenError::InvalidPassword(_)
                            ) =>
                        {
                            let error = i18n::format_core_error(self.locale, &err);
                            self.status_note = Some(error.clone());
                            self.request_password(
                                TextKey::PasswordPromptExtract,
                                PendingPasswordAction::Extract { spec, title },
                                Some(error),
                            );
                        }
                        WorkerOutcome::Failed(err) => {
                            self.status_note = Some(i18n::extract_failed_note(self.locale, &err));
                        }
                    }
                }
            }
            Some(ActiveJob::Test {
                handle,
                progress,
                spec,
                title,
            }) => {
                if let Some(outcome) = drain_worker_events(handle, progress) {
                    let spec = spec.clone();
                    let title = title.clone();
                    self.active_job = None;
                    match outcome {
                        WorkerOutcome::Completed(report) => {
                            self.status_note = Some(i18n::test_summary_note(
                                self.locale,
                                report.ok_count(),
                                report.failed_count(),
                                report.total_entries(),
                            ));
                            self.modal =
                                Some(ActiveModal::TestReport(TestReportDialogState::new(report)));
                        }
                        WorkerOutcome::Cancelled => {
                            self.status_note =
                                Some(i18n::t(self.locale, TextKey::StatusCancelled).to_string());
                        }
                        WorkerOutcome::Failed(err)
                            if matches!(
                                err,
                                DiriangenError::PasswordRequired(_)
                                    | DiriangenError::InvalidPassword(_)
                            ) =>
                        {
                            let error = i18n::format_core_error(self.locale, &err);
                            self.status_note = Some(error.clone());
                            self.request_password(
                                TextKey::PasswordPromptTest,
                                PendingPasswordAction::Test { spec, title },
                                Some(error),
                            );
                        }
                        WorkerOutcome::Failed(err) => {
                            self.status_note = Some(i18n::test_failed_note(self.locale, &err));
                        }
                    }
                }
            }
            Some(ActiveJob::Repair { handle, progress }) => {
                if let Some(outcome) = drain_worker_events(handle, progress) {
                    self.active_job = None;
                    match outcome {
                        WorkerOutcome::Completed(report) => {
                            let note = i18n::repair_success_note(self.locale, &report);
                            self.status_note = Some(note.clone());
                            self.modal = Some(ActiveModal::text_notice(
                                i18n::t(self.locale, TextKey::RepairDialogTitle).to_string(),
                                note,
                            ));
                        }
                        WorkerOutcome::Cancelled => {
                            self.status_note =
                                Some(i18n::t(self.locale, TextKey::StatusCancelled).to_string());
                        }
                        WorkerOutcome::Failed(err) => {
                            let note = i18n::repair_failed_note(self.locale, &err);
                            self.status_note = Some(note.clone());
                            self.modal = Some(ActiveModal::text_notice(
                                i18n::t(self.locale, TextKey::RepairDialogTitle).to_string(),
                                note,
                            ));
                        }
                    }
                }
            }
            Some(ActiveJob::View { handle, progress }) => {
                if let Some(outcome) = drain_worker_events(handle, progress) {
                    self.active_job = None;
                    match outcome {
                        WorkerOutcome::Completed(preview) => {
                            self.modal =
                                Some(ActiveModal::View(ViewDialogState::from_preview(preview)));
                        }
                        WorkerOutcome::Cancelled => {
                            self.status_note =
                                Some(i18n::t(self.locale, TextKey::StatusCancelled).to_string());
                        }
                        WorkerOutcome::Failed(err) => {
                            self.status_note = Some(i18n::format_core_error(self.locale, &err));
                        }
                    }
                }
            }
            Some(ActiveJob::Delete {
                handle,
                progress,
                prev_selected_idx,
            }) => {
                if let Some(outcome) = drain_worker_events(handle, progress) {
                    let restore_idx = *prev_selected_idx;
                    self.active_job = None;
                    self.refresh_current_source(Some(restore_idx));

                    self.status_note = Some(match outcome {
                        WorkerOutcome::Completed(DeleteJobResult::Disk { report, mode }) => {
                            i18n::delete_disk_result_note(
                                self.locale,
                                report.deleted_files,
                                report.deleted_dirs,
                                report.failures.len(),
                                mode == DeleteMode::Permanent,
                            )
                        }
                        WorkerOutcome::Completed(DeleteJobResult::Archive {
                            archive_path,
                            deleted_count,
                        }) => {
                            let archive_name = archive_path
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_else(|| archive_path.display().to_string());
                            i18n::delete_archive_result_note(
                                self.locale,
                                &archive_name,
                                deleted_count,
                            )
                        }
                        WorkerOutcome::Cancelled => {
                            i18n::t(self.locale, TextKey::StatusCancelled).to_string()
                        }
                        WorkerOutcome::Failed(err) => i18n::delete_failed_note(self.locale, &err),
                    });
                }
            }
            Some(ActiveJob::Inspect { handle, progress }) => {
                if let Some(outcome) = drain_worker_events(handle, progress) {
                    self.active_job = None;
                    match outcome {
                        WorkerOutcome::Completed(report) => {
                            self.modal =
                                Some(ActiveModal::Info(Box::new(InfoDialogState::new(report))));
                        }
                        WorkerOutcome::Cancelled => {
                            self.status_note =
                                Some(i18n::t(self.locale, TextKey::StatusCancelled).to_string());
                        }
                        WorkerOutcome::Failed(err) => {
                            self.status_note = Some(i18n::format_core_error(self.locale, &err));
                        }
                    }
                }
            }
            Some(ActiveJob::Checksums {
                handle, progress, ..
            }) => {
                if let Some(outcome) = drain_worker_events(handle, progress)
                    && let Some(ActiveJob::Checksums { mut info_state, .. }) =
                        self.active_job.take()
                {
                    match outcome {
                        WorkerOutcome::Completed(digests) => {
                            info_state.set_digests(digests);
                            self.modal = Some(ActiveModal::Info(info_state));
                        }
                        WorkerOutcome::Cancelled => {
                            self.modal = Some(ActiveModal::Info(info_state));
                            self.status_note =
                                Some(i18n::t(self.locale, TextKey::StatusCancelled).to_string());
                        }
                        WorkerOutcome::Failed(err) => {
                            self.modal = Some(ActiveModal::Info(info_state));
                            self.status_note = Some(i18n::format_core_error(self.locale, &err));
                        }
                    }
                }
            }
            None => {}
        }
    }

    fn poll_search_worker(&mut self) {
        let Some(worker) = &mut self.search_worker else {
            return;
        };

        let events = worker.drain_events();
        let mut finished_outcome = None;

        for ev in events {
            match ev {
                SearchEvent::Hit(hit) => {
                    if let EntrySource::SearchResults { hits, .. } = &mut self.source {
                        let kind = if hit.is_dir {
                            EntryKind::Directory
                        } else {
                            match &hit.origin {
                                SearchOrigin::Archive { .. } => EntryKind::Archive,
                                SearchOrigin::Disk(p) => {
                                    if FormatId::from_path(p).is_some() {
                                        EntryKind::Archive
                                    } else {
                                        EntryKind::File
                                    }
                                }
                            }
                        };
                        let path = match &hit.origin {
                            SearchOrigin::Disk(p) => p.clone(),
                            SearchOrigin::Archive { inner_path, .. } => PathBuf::from(inner_path),
                        };
                        let loc = hit.display_location();
                        self.entries.push(FileEntry {
                            name: hit.name.clone(),
                            path,
                            kind,
                            size: if hit.is_dir { None } else { Some(hit.size) },
                            type_label: String::new(),
                            modified: hit.modified.clone(),
                        });
                        self.search_locations.push(loc);
                        if !hit.is_dir {
                            self.total_files = self.total_files.saturating_add(1);
                            self.total_bytes = self.total_bytes.saturating_add(hit.size);
                        }
                        hits.push(hit);
                    }
                }
                SearchEvent::Finished(outcome) => {
                    finished_outcome = Some(outcome);
                }
            }
        }

        if let Some(outcome) = finished_outcome {
            self.search_worker = None;
            self.apply_sort(false);
            self.status_note = Some(match outcome {
                WorkerOutcome::Completed(report) => i18n::find_finished_note(
                    self.locale,
                    report.hits_count,
                    report.scanned_files,
                    report.scanned_archives,
                    report.warnings.len(),
                ),
                WorkerOutcome::Cancelled => {
                    i18n::t(self.locale, TextKey::StatusCancelled).to_string()
                }
                WorkerOutcome::Failed(err) => i18n::find_failed_note(self.locale, &err),
            });
        }
    }

    fn activate_entry(&mut self, idx: usize, entry: FileEntry) {
        if entry.kind == EntryKind::ParentDir {
            self.navigate_up();
            return;
        }

        if let EntrySource::SearchResults { hits, .. } = &self.source {
            let Some(hit) = idx.checked_sub(1).and_then(|hi| hits.get(hi)).cloned() else {
                return;
            };
            if let Some(worker) = self.search_worker.take() {
                worker.cancel();
            }
            match hit.origin {
                SearchOrigin::Disk(path) => {
                    if hit.is_dir {
                        self.load_directory(path);
                    } else if FormatId::detect(&path).is_some() {
                        self.open_archive(path);
                    } else if let Some(parent) = path.parent().map(PathBuf::from) {
                        self.load_directory(parent);
                    }
                }
                SearchOrigin::Archive {
                    archive_path,
                    inner_path,
                } => {
                    let target_dir = if hit.is_dir {
                        inner_path
                    } else {
                        VirtualArchiveTree::parent_dir(&inner_path).unwrap_or_default()
                    };
                    self.open_archive_at(archive_path, target_dir);
                }
            }
            return;
        }

        match entry.kind {
            EntryKind::ParentDir => self.navigate_up(),
            EntryKind::Directory => match &self.source {
                EntrySource::Filesystem(_) => self.load_directory(entry.path),
                EntrySource::Archive { .. } => {
                    let next_dir = entry.path.to_string_lossy().into_owned();
                    self.enter_archive_dir(next_dir);
                }
                EntrySource::SearchResults { .. } => {}
            },
            EntryKind::Archive | EntryKind::Config | EntryKind::File => match &self.source {
                EntrySource::Filesystem(_) => {
                    if FormatId::detect(&entry.path).is_some() {
                        self.open_archive(entry.path);
                    } else {
                        self.start_view_for_entry(&entry);
                    }
                }
                EntrySource::Archive { .. } => self.start_view_for_entry(&entry),
                EntrySource::SearchResults { .. } => {}
            },
        }
    }

    fn navigate_up(&mut self) {
        match &self.source {
            EntrySource::Filesystem(dir) => {
                if let Some(parent) = dir.parent().map(PathBuf::from) {
                    self.load_directory(parent);
                }
            }
            EntrySource::Archive {
                archive_path,
                inner_dir,
                ..
            } => {
                if let Some(parent_inner) = VirtualArchiveTree::parent_dir(inner_dir) {
                    self.enter_archive_dir(parent_inner);
                } else {
                    let disk_dir = archive_path
                        .parent()
                        .map(PathBuf::from)
                        .unwrap_or_else(|| PathBuf::from("."));
                    self.load_directory(disk_dir);
                }
            }
            EntrySource::SearchResults { origin_dir, .. } => {
                let target = origin_dir.clone();
                if let Some(worker) = self.search_worker.take() {
                    worker.cancel();
                }
                self.load_directory(target);
            }
        }
    }

    fn open_archive(&mut self, archive_path: PathBuf) {
        self.archive_password = None;
        self.open_archive_at(archive_path, String::new());
    }

    fn open_archive_at(&mut self, archive_path: PathBuf, target_inner_dir: String) {
        let result = open_archive_tree_with_password(&archive_path, self.archive_password.as_ref());
        match result {
            Ok((format, tree)) => {
                let archive_name = archive_path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| archive_path.display().to_string());
                let total_files = tree.total_files();
                let inner_dir = if !target_inner_dir.is_empty()
                    && tree.list_dir(&target_inner_dir).is_empty()
                {
                    String::new()
                } else {
                    target_inner_dir
                };
                self.source = EntrySource::Archive {
                    archive_path: archive_path.clone(),
                    inner_dir,
                    format,
                    tree,
                };
                push_history(&mut self.nav_history, archive_path);
                self.config.recent_paths = self.nav_history.clone();
                let _ = self.config.save();
                self.search_locations.clear();
                self.refresh_archive_entries();
                self.status_note = Some(i18n::archive_opened_note(
                    self.locale,
                    &archive_name,
                    format.display_name(),
                    total_files,
                ));
            }
            Err(err)
                if matches!(
                    err,
                    DiriangenError::PasswordRequired(_) | DiriangenError::InvalidPassword(_)
                ) =>
            {
                let error = self
                    .archive_password
                    .is_some()
                    .then(|| i18n::format_core_error(self.locale, &err));
                self.status_note = Some(i18n::format_core_error(self.locale, &err));
                self.request_password(
                    TextKey::PasswordPromptOpen,
                    PendingPasswordAction::OpenArchive {
                        path: archive_path,
                        inner_dir: target_inner_dir,
                    },
                    error,
                );
            }
            Err(err) => {
                self.status_note = Some(i18n::format_core_error(self.locale, &err));
            }
        }
    }

    fn enter_archive_dir(&mut self, next_dir: String) {
        if let EntrySource::Archive { inner_dir, .. } = &mut self.source {
            *inner_dir = next_dir;
            self.refresh_archive_entries();
            self.status_note = None;
        }
    }

    fn refresh_archive_entries(&mut self) {
        let EntrySource::Archive {
            inner_dir, tree, ..
        } = &self.source
        else {
            return;
        };

        let children = tree.list_dir(inner_dir);
        let mut entries = Vec::with_capacity(children.len().saturating_add(1));
        let mut meta = Vec::with_capacity(children.len().saturating_add(1));

        entries.push(FileEntry {
            name: "..".to_string(),
            path: PathBuf::from(".."),
            kind: EntryKind::ParentDir,
            size: None,
            type_label: String::new(),
            modified: String::new(),
        });
        meta.push(None);

        for item in children {
            let kind = if item.is_dir {
                EntryKind::Directory
            } else if FormatId::from_path(Path::new(&item.name)).is_some() {
                EntryKind::Archive
            } else {
                EntryKind::File
            };
            entries.push(FileEntry {
                name: item.name.clone(),
                path: PathBuf::from(&item.full_path),
                kind,
                size: if item.is_dir {
                    None
                } else {
                    Some(item.uncompressed_size)
                },
                type_label: String::new(),
                modified: item.modified.clone().unwrap_or_default(),
            });
            meta.push(if item.is_dir {
                None
            } else {
                Some((item.compressed_size, item.crc32))
            });
        }

        let (total_files, total_bytes) = tree.dir_stats(inner_dir);
        self.entries = entries;
        self.archive_row_meta = meta;
        self.total_files = total_files;
        self.total_bytes = total_bytes;
        self.apply_sort(false);
        self.selection.reset_for_entries(&self.entries);
        self.last_click = None;
        self.scroll_offset = 0.0;
        self.scroll_reset_pending = true;
        self.sync_address_from_source();
        self.sync_folder_tree();
    }

    fn refresh_current_source(&mut self, restore_idx: Option<Option<usize>>) {
        match self.source.clone() {
            EntrySource::Filesystem(dir) => {
                self.load_directory(dir);
                if let Some(prev) = restore_idx {
                    self.selection.restore_index(prev, &self.entries);
                }
            }
            EntrySource::Archive {
                archive_path,
                mut inner_dir,
                ..
            } => {
                match open_archive_tree_with_password(&archive_path, self.archive_password.as_ref())
                {
                    Ok((format, tree)) => {
                        while !inner_dir.is_empty() && tree.list_dir(&inner_dir).is_empty() {
                            inner_dir =
                                VirtualArchiveTree::parent_dir(&inner_dir).unwrap_or_default();
                        }
                        self.source = EntrySource::Archive {
                            archive_path,
                            inner_dir,
                            format,
                            tree,
                        };
                        self.refresh_archive_entries();
                        if let Some(prev) = restore_idx {
                            self.selection.restore_index(prev, &self.entries);
                        }
                    }
                    Err(_) => {
                        let parent = archive_path
                            .parent()
                            .map(PathBuf::from)
                            .unwrap_or_else(|| PathBuf::from("."));
                        self.load_directory(parent);
                    }
                }
            }
            EntrySource::SearchResults { .. } => {}
        }
    }

    fn start_view_for_entry(&mut self, entry: &FileEntry) {
        let preview_source = match &self.source {
            EntrySource::Filesystem(_) => PreviewSource::Filesystem(entry.path.clone()),
            EntrySource::Archive { archive_path, .. } => PreviewSource::Archive {
                archive_path: archive_path.clone(),
                entry_path: entry.path.to_string_lossy().into_owned(),
            },
            EntrySource::SearchResults { .. } => return,
        };
        self.spawn_view_job(&entry.name, preview_source);
    }

    fn start_view_for_search_hit(&mut self, hit: &SearchHit) {
        let preview_source = match &hit.origin {
            SearchOrigin::Disk(path) => PreviewSource::Filesystem(path.clone()),
            SearchOrigin::Archive {
                archive_path,
                inner_path,
            } => PreviewSource::Archive {
                archive_path: archive_path.clone(),
                entry_path: inner_path.clone(),
            },
        };
        self.spawn_view_job(&hit.name, preview_source);
    }

    fn spawn_view_job(&mut self, entry_name: &str, preview_source: PreviewSource) {
        let title = format!(
            "{} — {}",
            i18n::t(self.locale, TextKey::ViewTitle),
            entry_name
        );
        let spec = ViewJobSpec {
            source: preview_source,
            max_bytes: MAX_PREVIEW_BYTES,
            password: self.archive_password.clone(),
        };
        let handle = WorkerHandle::spawn(move |ctx, reporter| run_view_job(spec, ctx, reporter));
        let progress = ProgressDialogState::new(title, TextKey::PhaseLoadingPreview);
        self.active_job = Some(ActiveJob::View { handle, progress });
    }

    fn load_directory(&mut self, dir: PathBuf) {
        match list_directory(&dir) {
            Ok(listing) => {
                let current = listing.current_dir.clone();
                self.source = EntrySource::Filesystem(current.clone());
                self.archive_password = None;
                self.pending_password_action = None;
                self.entries = listing.entries;
                self.archive_row_meta.clear();
                self.search_locations.clear();
                self.total_files = listing.total_files;
                self.total_bytes = listing.total_bytes;
                self.apply_sort(false);
                self.selection.reset_for_entries(&self.entries);
                self.last_click = None;
                self.status_note = None;
                push_history(&mut self.nav_history, current.clone());
                self.config.recent_paths = self.nav_history.clone();
                let _ = self.config.save();
                self.address_input = current.display().to_string();
                self.address_suggestions.clear();
                self.address_history_open = false;
                self.scroll_offset = 0.0;
                self.scroll_reset_pending = true;
                self.sync_folder_tree();
            }
            Err(err) => {
                self.status_note = Some(i18n::format_core_error(self.locale, &err));
            }
        }
    }

    fn view_live_search_banner(&self) -> Option<Element<'_, Message>> {
        self.search_worker.as_ref()?;
        let hits_count = match &self.source {
            EntrySource::SearchResults { hits, .. } => hits.len(),
            _ => 0,
        };
        let label = i18n::find_running_banner(self.locale, hits_count);
        let cancel_btn = button(text(i18n::t(self.locale, TextKey::BtnCancel)).size(12))
            .padding([3, 10])
            .style(theme::tool_button_style)
            .on_press(Message::CancelSearch);

        Some(
            container(
                row![
                    text(label).size(12).color(theme::TEXT_PRIMARY),
                    Space::with_width(Length::Fill),
                    cancel_btn,
                ]
                .align_y(Alignment::Center),
            )
            .width(Length::Fill)
            .padding([5, 10])
            .style(theme::info_banner_style)
            .into(),
        )
    }

    fn view_menubar(&self) -> Element<'_, Message> {
        let items = [
            TextKey::MenuFile,
            TextKey::MenuCommands,
            TextKey::MenuTools,
            TextKey::MenuFavorites,
            TextKey::MenuOptions,
            TextKey::MenuHelp,
        ];
        let mut bar = row![].spacing(17).align_y(Alignment::Center);

        for key in items {
            bar = bar.push(
                button(text(i18n::t(self.locale, key)).size(13))
                    .padding([3, 4])
                    .style(theme::menu_button_style)
                    .on_press(Message::MenuAction(key)),
            );
        }

        bar = bar.push(Space::with_width(Length::Fill));
        bar = bar.push(
            button(text(self.locale.code()).size(12))
                .padding([2, 8])
                .style(theme::tool_button_style)
                .on_press(Message::ToggleLocale),
        );

        container(bar)
            .width(Length::Fill)
            .height(Length::Fixed(31.0))
            .padding(Padding {
                top: 0.0,
                right: 12.0,
                bottom: 0.0,
                left: 8.0,
            })
            .align_y(Vertical::Center)
            .style(theme::menubar_style)
            .into()
    }

    fn view_about_banner(&self) -> Element<'_, Message> {
        let banner = row![
            image(icons::logo_handle())
                .height(Length::Fixed(42.0))
                .width(Length::Shrink),
            Space::with_width(Length::Fixed(16.0)),
            column![
                text(i18n::t(self.locale, TextKey::AboutTitle))
                    .size(14)
                    .color(theme::TEXT_PRIMARY),
                text(i18n::t(self.locale, TextKey::AboutSubtitle))
                    .size(12)
                    .color(theme::TEXT_MUTED),
            ]
            .spacing(2),
            Space::with_width(Length::Fill),
            button(text(i18n::t(self.locale, TextKey::BtnClose)).size(13))
                .padding([4, 12])
                .style(theme::tool_button_style)
                .on_press(Message::CloseAbout),
        ]
        .align_y(Alignment::Center);

        container(banner)
            .width(Length::Fill)
            .padding([10, 14])
            .style(theme::modal_card_style)
            .into()
    }

    fn view_toolbar(&self) -> Element<'_, Message> {
        let ctx = self.action_context();
        let separator = container(Space::with_width(Length::Fixed(1.0)))
            .width(Length::Fixed(1.0))
            .height(Length::Fill)
            .style(theme::v_divider(theme::BORDER_TOOL_SEP));

        let show_labels = self.config.show_toolbar_labels;
        let bar = row![
            tool_button(Action::Add, icons::add(), &ctx, self.locale, show_labels),
            tool_button(
                Action::ExtractTo,
                icons::extract_to(),
                &ctx,
                self.locale,
                show_labels,
            ),
            tool_button(
                Action::Test,
                icons::test_archive(),
                &ctx,
                self.locale,
                show_labels,
            ),
            tool_button(
                Action::View,
                icons::view_file(),
                &ctx,
                self.locale,
                show_labels,
            ),
            tool_button(
                Action::Delete,
                icons::delete(),
                &ctx,
                self.locale,
                show_labels,
            ),
            tool_button(Action::Find, icons::find(), &ctx, self.locale, show_labels),
            tool_button(
                Action::Wizard,
                icons::wizard(),
                &ctx,
                self.locale,
                show_labels,
            ),
            tool_button(Action::Info, icons::info(), &ctx, self.locale, show_labels),
            container(separator).padding([6, 5]).height(Length::Fill),
            tool_button(
                Action::Repair,
                icons::repair(),
                &ctx,
                self.locale,
                show_labels,
            ),
        ]
        .spacing(7)
        .height(Length::Fill)
        .align_y(Alignment::Center);

        container(bar)
            .width(Length::Fill)
            .height(Length::Fixed(105.0))
            .padding(Padding {
                top: 7.0,
                right: 10.0,
                bottom: 5.0,
                left: 10.0,
            })
            .style(theme::toolbar_style)
            .into()
    }

    fn view_address_row(&self) -> Element<'_, Message> {
        let up_btn = button(
            svg(icons::path_arrow_up())
                .width(Length::Fixed(18.0))
                .height(Length::Fixed(18.0)),
        )
        .width(Length::Fixed(29.0))
        .height(Length::Fixed(31.0))
        .padding([5, 5])
        .style(theme::menu_button_style)
        .on_press(Message::NavigateUp);

        let path_input = text_input(
            i18n::t(self.locale, TextKey::AddressPlaceholder),
            &self.address_input,
        )
        .size(14)
        .padding([5, 8])
        .width(Length::Fill)
        .on_input(Message::AddressChanged)
        .on_submit(Message::AddressSubmitted);

        let history_btn = button(text("v").size(13).color(theme::TEXT_MUTED))
            .width(Length::Fixed(26.0))
            .height(Length::Fixed(29.0))
            .padding(0)
            .style(theme::menu_button_style)
            .on_press(Message::AddressHistoryToggle);

        let path_box = container(
            row![path_input, history_btn,]
                .spacing(6)
                .align_y(Alignment::Center),
        )
        .width(Length::Fill)
        .height(Length::Fixed(31.0))
        .padding([0, 4])
        .align_y(Vertical::Center)
        .style(theme::path_box_style);

        let top_row = container(row![up_btn, path_box].spacing(7).align_y(Alignment::Center))
            .width(Length::Fill)
            .height(Length::Fixed(42.0))
            .padding([4, 8])
            .align_y(Vertical::Center);

        let mut col = column![top_row].width(Length::Fill);
        if let Some(dropdown) = self.view_address_dropdown() {
            col = col.push(container(dropdown).padding(Padding {
                top: 0.0,
                right: 8.0,
                bottom: 6.0,
                left: 44.0,
            }));
        }

        container(col)
            .width(Length::Fill)
            .style(theme::address_row_style)
            .into()
    }

    fn view_address_dropdown(&self) -> Option<Element<'_, Message>> {
        let showing_history = self.address_history_open;
        if !showing_history && self.address_suggestions.is_empty() {
            return None;
        }
        let mut list = Column::new().width(Length::Fill);
        let mut count = 0usize;
        if showing_history {
            if self.nav_history.is_empty() {
                list = list.push(
                    container(
                        text(i18n::t(self.locale, TextKey::AddressHistoryEmpty))
                            .size(12)
                            .color(theme::TEXT_MUTED),
                    )
                    .padding([5, 8]),
                );
                count = 1;
            } else {
                for path in self.nav_history.iter().take(12) {
                    list = list.push(
                        button(text(path.display().to_string()).size(12))
                            .width(Length::Fill)
                            .padding([4, 8])
                            .style(theme::menu_button_style)
                            .on_press(Message::AddressPicked(path.clone())),
                    );
                    count += 1;
                }
            }
        } else {
            for path in &self.address_suggestions {
                list = list.push(
                    button(text(path.display().to_string()).size(12))
                        .width(Length::Fill)
                        .padding([4, 8])
                        .style(theme::menu_button_style)
                        .on_press(Message::AddressPicked(path.clone())),
                );
                count += 1;
            }
        }
        let height = (count as f32 * 27.0).clamp(27.0, 200.0);
        Some(
            container(scrollable(list).height(Length::Fixed(height)))
                .width(Length::Fill)
                .style(theme::group_box_style)
                .into(),
        )
    }

    fn view_drop_overlay(&self) -> Element<'_, Message> {
        let hint_key = if self.in_archive() {
            TextKey::DropHintArchive
        } else {
            TextKey::DropHintDisk
        };
        let card = container(
            column![
                text(i18n::t(self.locale, TextKey::DropOverlayTitle))
                    .size(20)
                    .color(theme::TEXT_PRIMARY),
                text(i18n::t(self.locale, hint_key))
                    .size(13)
                    .color(theme::TEXT_SECONDARY),
            ]
            .spacing(8)
            .align_x(Alignment::Center),
        )
        .padding([24, 36])
        .style(theme::drop_card_style);

        container(card)
            .width(Length::Fill)
            .height(Length::Fill)
            .align_x(Alignment::Center)
            .align_y(Alignment::Center)
            .style(theme::drop_overlay_style)
            .into()
    }

    fn view_file_area(&self) -> Element<'_, Message> {
        let mode = self.table_mode();
        let layout = self.layout_for(mode);
        let total = self.entries.len();
        let window = visible_window(total, self.scroll_offset, self.viewport_height);

        let mut header_row = Row::new()
            .width(Length::Fill)
            .height(Length::Fill)
            .align_y(Alignment::Center);
        for (idx, column) in layout.columns.iter().enumerate() {
            let label = format!(
                "{}{}",
                i18n::t(self.locale, sort_column_label_key(*column)),
                self.sort.indicator_for(*column).unwrap_or("")
            );
            let align = match column {
                SortColumn::Size | SortColumn::Packed => Horizontal::Right,
                _ => Horizontal::Left,
            };
            let label_el = container(text(label).size(14))
                .width(Length::Fill)
                .align_x(align);
            let cell_width = if idx == 0 {
                Length::Fill
            } else {
                Length::Fixed(layout.width(idx))
            };
            let cell = button(label_el)
                .width(cell_width)
                .height(Length::Fill)
                .padding([7, 4])
                .style(theme::menu_button_style)
                .on_press(Message::SortBy(*column));
            header_row = header_row.push(cell);
            if idx + 1 < layout.columns.len() {
                let divider = container(Space::with_width(Length::Fixed(1.0)))
                    .width(Length::Fixed(1.0))
                    .height(Length::Fill)
                    .style(theme::v_divider(theme::BORDER_COL_DIVIDER));
                let handle = container(divider)
                    .width(Length::Fixed(DIVIDER_HIT_WIDTH))
                    .height(Length::Fill)
                    .align_x(Horizontal::Center);
                header_row = header_row
                    .push(mouse_area(handle).on_press(Message::ColumnDividerPressed(idx)));
            }
        }

        let header = container(header_row)
            .width(Length::Fill)
            .height(Length::Fixed(34.0))
            .style(theme::columns_header_style);

        let mut rows_col = Column::new().width(Length::Fill);
        let top_padding = window.top_padding();
        if top_padding > 0.0 {
            rows_col = rows_col.push(Space::with_height(Length::Fixed(top_padding)));
        }
        for idx in window.start..window.end {
            let Some(entry) = self.entries.get(idx) else {
                continue;
            };
            let selected = self.selection.is_selected(idx);
            let row_meta = if mode == TableMode::Archive {
                self.archive_row_meta.get(idx).copied().flatten()
            } else {
                None
            };
            let search_loc = if mode == TableMode::SearchResults {
                self.search_locations.get(idx).map(String::as_str)
            } else {
                None
            };
            rows_col = rows_col.push(view_file_row(
                idx,
                entry,
                selected,
                self.locale,
                layout,
                row_meta,
                search_loc,
            ));
        }
        let bottom_padding = window.bottom_padding(total);
        if bottom_padding > 0.0 {
            rows_col = rows_col.push(Space::with_height(Length::Fixed(bottom_padding)));
        }

        let list = scrollable(rows_col)
            .id(table_scroll_id())
            .on_scroll(Message::TableScrolled)
            .width(Length::Fill)
            .height(Length::Fill);

        let table: Element<'_, Message> =
            container(column![header, h_line(theme::BORDER_TOOLBAR), list])
                .width(Length::Fill)
                .height(Length::Fill)
                .style(theme::file_area_style)
                .into();

        if self.config.show_folder_tree {
            row![self.view_folder_tree(), self.view_tree_splitter(), table,]
                .width(Length::Fill)
                .height(Length::Fill)
                .into()
        } else {
            table
        }
    }

    fn view_folder_tree(&self) -> Element<'_, Message> {
        let rows = self.folder_tree.visible_rows();
        let mut col = Column::new().width(Length::Fill);
        for row in rows {
            col = col.push(view_tree_row(row));
        }
        let body = scrollable(col).width(Length::Fill).height(Length::Fill);
        let mut title_row = row![
            text(i18n::t(self.locale, TextKey::FolderTreeTitle))
                .size(12)
                .color(theme::TEXT_SECONDARY),
        ]
        .spacing(6)
        .align_y(Alignment::Center);
        if self.tree_loads_in_flight > 0 {
            title_row = title_row.push(
                text(i18n::t(self.locale, TextKey::FolderTreeLoading))
                    .size(11)
                    .color(theme::TEXT_MUTED),
            );
        }
        let title = container(title_row)
            .width(Length::Fill)
            .padding([7, 10])
            .style(theme::columns_header_style);

        container(column![title, h_line(theme::BORDER_TOOLBAR), body])
            .width(Length::Fixed(self.tree_width))
            .height(Length::Fill)
            .style(theme::tree_panel_style)
            .into()
    }

    fn view_tree_splitter(&self) -> Element<'_, Message> {
        let line = container(Space::with_width(Length::Fixed(1.0)))
            .width(Length::Fixed(1.0))
            .height(Length::Fill)
            .style(theme::v_divider(theme::BORDER_TOOLBAR));
        let handle = container(line)
            .width(Length::Fixed(DIVIDER_HIT_WIDTH))
            .height(Length::Fill)
            .align_x(Horizontal::Center);
        mouse_area(handle)
            .on_press(Message::TreeSplitterPressed)
            .into()
    }

    fn view_statusbar(&self) -> Element<'_, Message> {
        let left_icons = container(
            row![
                svg(icons::status_drive_icon())
                    .width(Length::Fixed(14.0))
                    .height(Length::Fixed(14.0)),
                svg(icons::status_key_icon())
                    .width(Length::Fixed(14.0))
                    .height(Length::Fixed(14.0)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        )
        .width(Length::Fixed(75.0))
        .height(Length::Fill)
        .padding(Padding {
            top: 0.0,
            right: 0.0,
            bottom: 0.0,
            left: 8.0,
        })
        .align_y(Vertical::Center);

        let divider = container(Space::with_width(Length::Fixed(1.0)))
            .width(Length::Fixed(1.0))
            .height(Length::Fill)
            .style(theme::v_divider(theme::BORDER_STATUS_DIV));

        let middle_note = self.status_note.as_deref().unwrap_or("");
        let sel = self.selection.summary(&self.entries);
        let summary = if sel.count > 0 {
            i18n::status_selected_and_total(
                self.locale,
                sel.bytes,
                sel.count,
                self.total_bytes,
                self.total_files,
            )
        } else {
            i18n::status_total(self.locale, self.total_bytes, self.total_files)
        };

        let bar = row![
            left_icons,
            divider,
            container(text(middle_note).size(12).color(theme::TEXT_MUTED))
                .width(Length::FillPortion(48))
                .padding([0, 10])
                .align_y(Vertical::Center),
            container(text(summary).size(13).color(theme::TEXT_SECONDARY))
                .width(Length::FillPortion(52))
                .padding([0, 10])
                .align_y(Vertical::Center),
        ]
        .height(Length::Fill)
        .align_y(Alignment::Center);

        container(bar)
            .width(Length::Fill)
            .height(Length::Fixed(31.0))
            .style(theme::statusbar_style)
            .into()
    }
}

fn tool_button(
    action: Action,
    icon: svg::Handle,
    ctx: &ActionContext,
    locale: Locale,
    show_labels: bool,
) -> Element<'static, Message> {
    let mut inner = column![
        svg(icon)
            .width(Length::Fixed(48.0))
            .height(Length::Fixed(48.0)),
    ]
    .spacing(4)
    .align_x(Alignment::Center);
    if show_labels {
        inner = inner.push(
            text(i18n::t(locale, action.label_key()))
                .size(13)
                .align_x(Horizontal::Center),
        );
    }
    let content = container(inner)
        .width(Length::Fill)
        .height(Length::Fill)
        .align_x(Horizontal::Center)
        .align_y(Vertical::Center);

    let mut btn = button(content)
        .width(Length::Fixed(83.0))
        .height(Length::Fill)
        .padding([4, 2])
        .style(theme::tool_button_style);

    if action.is_enabled(ctx) {
        btn = btn.on_press(Message::DispatchAction(action));
    }

    btn.into()
}

fn sort_column_label_key(column: SortColumn) -> TextKey {
    match column {
        SortColumn::Name => TextKey::ColName,
        SortColumn::Size => TextKey::ColSize,
        SortColumn::Packed => TextKey::ColPacked,
        SortColumn::Type => TextKey::ColType,
        SortColumn::Modified => TextKey::ColModified,
        SortColumn::Crc => TextKey::ColCrc32,
        SortColumn::Location => TextKey::ColLocation,
    }
}

fn view_tree_row(row: TreeRow) -> Element<'static, Message> {
    let path = row.path;
    let indent = Space::with_width(Length::Fixed(row.depth as f32 * 14.0));
    let arrow: Element<'static, Message> = if row.expandable {
        let glyph = if row.loading {
            "…"
        } else if row.expanded {
            "▾"
        } else {
            "▸"
        };
        let mut btn = button(text(glyph).size(12))
            .width(Length::Fixed(18.0))
            .height(Length::Fixed(22.0))
            .padding(0)
            .style(theme::menu_button_style);
        if !row.loading {
            btn = btn.on_press(Message::TreeToggle(path.clone()));
        }
        btn.into()
    } else {
        container(Space::with_width(Length::Fixed(18.0)))
            .width(Length::Fixed(18.0))
            .into()
    };
    let label_btn = button(text(row.label).size(12).align_x(Horizontal::Left))
        .width(Length::Fill)
        .height(Length::Fixed(24.0))
        .padding([2, 4])
        .style(theme::file_row_button_style(row.is_current))
        .on_press(Message::TreeSelect(path));
    row![indent, arrow, label_btn]
        .spacing(2)
        .height(Length::Fixed(24.0))
        .align_y(Alignment::Center)
        .into()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TableMode {
    Disk,
    Archive,
    SearchResults,
}

fn view_file_row<'a>(
    idx: usize,
    entry: &'a FileEntry,
    selected: bool,
    locale: Locale,
    layout: &'a ColumnLayout,
    row_meta: Option<(Option<u64>, Option<u32>)>,
    search_location: Option<&'a str>,
) -> Element<'a, Message> {
    let icon_handle = match entry.kind {
        EntryKind::ParentDir | EntryKind::Directory => icons::folder(),
        EntryKind::Archive => icons::archive(),
        EntryKind::Config | EntryKind::File => icons::config_file(),
    };

    let size_text = entry.size.map(format_size_with_commas).unwrap_or_default();
    let type_label = i18n::entry_type_label(locale, entry);
    let (packed_opt, crc_opt) = row_meta.unwrap_or((None, None));
    let packed_text = packed_opt.map(format_size_with_commas).unwrap_or_default();
    let crc_text = crc_opt.map(|crc| format!("{crc:08X}")).unwrap_or_default();

    let mut content = Row::new()
        .width(Length::Fill)
        .height(Length::Fill)
        .align_y(Alignment::Center);
    for (ci, column) in layout.columns.iter().enumerate() {
        let width = if matches!(column, SortColumn::Name) {
            Length::Fill
        } else {
            Length::Fixed(layout.width(ci))
        };
        let cell: Element<'a, Message> = match column {
            SortColumn::Name => container(
                row![
                    svg(icon_handle.clone())
                        .width(Length::Fixed(20.0))
                        .height(Length::Fixed(20.0)),
                    text(&entry.name).size(14),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            )
            .width(width)
            .padding([3, 8])
            .align_y(Vertical::Center)
            .into(),
            SortColumn::Size => {
                container(text(size_text.clone()).size(14).align_x(Horizontal::Right))
                    .width(width)
                    .padding(Padding {
                        top: 3.0,
                        right: 15.0,
                        bottom: 3.0,
                        left: 8.0,
                    })
                    .align_x(Horizontal::Right)
                    .align_y(Vertical::Center)
                    .into()
            }
            SortColumn::Packed => container(
                text(packed_text.clone())
                    .size(14)
                    .align_x(Horizontal::Right),
            )
            .width(width)
            .padding(Padding {
                top: 3.0,
                right: 15.0,
                bottom: 3.0,
                left: 8.0,
            })
            .align_x(Horizontal::Right)
            .align_y(Vertical::Center)
            .into(),
            SortColumn::Type => container(text(type_label.clone()).size(13))
                .width(width)
                .padding([3, 8])
                .align_y(Vertical::Center)
                .into(),
            SortColumn::Modified => container(text(&entry.modified).size(14))
                .width(width)
                .padding([3, 8])
                .align_y(Vertical::Center)
                .into(),
            SortColumn::Crc => container(text(crc_text.clone()).size(13))
                .width(width)
                .padding([3, 8])
                .align_y(Vertical::Center)
                .into(),
            SortColumn::Location => container(text(search_location.unwrap_or("")).size(13))
                .width(width)
                .padding([3, 8])
                .align_y(Vertical::Center)
                .into(),
        };
        content = content.push(cell);
        if ci + 1 < layout.columns.len() {
            content = content.push(Space::with_width(Length::Fixed(DIVIDER_HIT_WIDTH)));
        }
    }

    let row_btn = button(content)
        .width(Length::Fill)
        .height(Length::Fixed(ROW_HEIGHT))
        .padding(0)
        .style(theme::file_row_button_style(selected))
        .on_press(Message::SelectRow(idx));

    mouse_area(row_btn)
        .on_right_press(Message::RowRightClicked(idx))
        .into()
}

fn h_line<'a>(color: iced::Color) -> Element<'a, Message> {
    container(Space::with_height(Length::Fixed(1.0)))
        .width(Length::Fill)
        .height(Length::Fixed(1.0))
        .style(theme::h_divider(color))
        .into()
}

fn drain_worker_events<R: Send + 'static>(
    handle: &mut WorkerHandle<R>,
    progress: &mut ProgressDialogState,
) -> Option<WorkerOutcome<R>> {
    let mut terminal = None;
    for ev in handle.drain_events() {
        match ev {
            WorkerEvent::Finished(outcome) => terminal = Some(outcome),
            other => progress.apply_event(&other),
        }
    }
    terminal
}

fn default_start_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        let downloads = PathBuf::from(&home).join("Downloads");
        if downloads.is_dir() {
            return downloads;
        }
        let home_path = PathBuf::from(home);
        if home_path.is_dir() {
            return home_path;
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn archive_requires_password(path: &Path) -> bool {
    matches!(
        list_archive_with_password(path, None),
        Err(DiriangenError::PasswordRequired(_))
    )
}

#[cfg(test)]
mod launch_tests {
    use super::*;

    #[test]
    fn parses_desktop_and_context_menu_launch_args() {
        assert_eq!(
            LaunchCommand::parse_args(["diriangen-gui"]),
            LaunchCommand::Normal
        );
        assert_eq!(
            LaunchCommand::parse_args(["diriangen-gui", "--add", "a.txt", "dir"]),
            LaunchCommand::Add(vec![PathBuf::from("a.txt"), PathBuf::from("dir")])
        );
        assert_eq!(
            LaunchCommand::parse_args(["diriangen-gui", "--add"]),
            LaunchCommand::Normal
        );
        assert_eq!(
            LaunchCommand::parse_args(["diriangen-gui", "--extract", "bundle.7z"]),
            LaunchCommand::Extract(PathBuf::from("bundle.7z"))
        );
        assert_eq!(
            LaunchCommand::parse_args(["diriangen-gui", "archive.rar"]),
            LaunchCommand::Open(PathBuf::from("archive.rar"))
        );
    }
}
