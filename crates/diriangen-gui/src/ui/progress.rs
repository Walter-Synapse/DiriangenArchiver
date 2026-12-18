use std::time::{Duration, Instant};

use diriangen_core::{ProgressUpdate, format_size_with_commas};
use iced::widget::{Space, button, column, container, progress_bar, row, text};
use iced::{Alignment, Element, Length};

use crate::i18n::{self, Locale, TextKey};
use crate::theme;
use crate::ui::modal::modal_overlay;
use crate::worker::WorkerEvent;

/// State backing the reusable cancelable `ProgressDialog`.
#[derive(Debug, Clone)]
pub struct ProgressDialogState {
    pub title: String,
    pub phase: TextKey,
    pub current_entry: String,
    pub bytes_processed: u64,
    pub total_bytes: Option<u64>,
    pub entries_processed: usize,
    pub total_entries: Option<usize>,
    pub bytes_per_sec: u64,
    pub eta_seconds: Option<u64>,
    pub started_at: Instant,
    pub cancelling: bool,
}

impl ProgressDialogState {
    /// Creates a new progress dialog state for an operation.
    pub fn new(title: impl Into<String>, initial_phase: TextKey) -> Self {
        Self {
            title: title.into(),
            phase: initial_phase,
            current_entry: String::new(),
            bytes_processed: 0,
            total_bytes: None,
            entries_processed: 0,
            total_entries: None,
            bytes_per_sec: 0,
            eta_seconds: None,
            started_at: Instant::now(),
            cancelling: false,
        }
    }

    /// Applies a `WorkerEvent` (Phase or Progress) to update the dialog state.
    pub fn apply_event<R>(&mut self, event: &WorkerEvent<R>) {
        match event {
            WorkerEvent::Phase(phase) => {
                self.phase = *phase;
            }
            WorkerEvent::Progress(update) => {
                self.apply_progress(update);
            }
            WorkerEvent::Finished(_) => {}
        }
    }

    fn apply_progress(&mut self, update: &ProgressUpdate) {
        self.current_entry.clone_from(&update.current_entry);
        self.bytes_processed = update.bytes_processed;
        self.total_bytes = update.total_bytes;
        self.entries_processed = update.entries_processed;
        self.total_entries = update.total_entries;
        self.bytes_per_sec = update.bytes_per_sec;
        self.eta_seconds = update.eta_seconds;
    }

    /// Returns progress fraction in `0.0..=1.0`, or `None` when total size is unknown.
    pub fn fraction(&self) -> Option<f32> {
        let total = self.total_bytes?;
        if total == 0 {
            return Some(1.0);
        }
        let ratio = (self.bytes_processed.min(total) as f64 / total as f64) as f32;
        Some(ratio.clamp(0.0, 1.0))
    }

    /// Returns elapsed wall-clock time since the dialog started.
    pub fn elapsed(&self) -> Duration {
        self.started_at.elapsed()
    }
}

/// Renders `ProgressDialog` inside `modal_overlay`.
pub fn view_progress_dialog<'a, Message: Clone + 'a>(
    base: Element<'a, Message>,
    state: &'a ProgressDialogState,
    locale: Locale,
    on_cancel: Message,
) -> Element<'a, Message> {
    let phase_label = if state.cancelling {
        i18n::t(locale, TextKey::ProgressCancelling)
    } else {
        i18n::t(locale, state.phase)
    };

    let entry_label = if state.current_entry.is_empty() {
        i18n::t(locale, TextKey::ProgressPreparing).to_string()
    } else {
        state.current_entry.clone()
    };

    let bar_value = match state.fraction() {
        Some(f) => f * 100.0,
        None => 35.0,
    };
    let bar = progress_bar(0.0..=100.0, bar_value)
        .width(Length::Fill)
        .height(Length::Fixed(18.0));

    let percent_text = match state.fraction() {
        Some(f) => format!("{:.0}%", f * 100.0),
        None => i18n::t(locale, TextKey::ProgressWorking).to_string(),
    };

    let bytes_text = match state.total_bytes {
        Some(total) => format!(
            "{} / {} ({} / {} bytes)",
            format_bytes_human(state.bytes_processed),
            format_bytes_human(total),
            format_size_with_commas(state.bytes_processed),
            format_size_with_commas(total),
        ),
        None => format!(
            "{} ({} bytes)",
            format_bytes_human(state.bytes_processed),
            format_size_with_commas(state.bytes_processed),
        ),
    };

    let entries_label = i18n::t(locale, TextKey::ProgressEntries);
    let entries_text = match state.total_entries {
        Some(total) => format!("{entries_label}: {} / {total}", state.entries_processed),
        None => format!("{entries_label}: {}", state.entries_processed),
    };

    let speed_text = format!(
        "{}: {}",
        i18n::t(locale, TextKey::ProgressSpeed),
        format_speed_human(state.bytes_per_sec)
    );
    let elapsed_text = format!(
        "{}: {}",
        i18n::t(locale, TextKey::ProgressElapsed),
        format_duration(state.elapsed().as_secs())
    );
    let eta_label = i18n::t(locale, TextKey::ProgressEta);
    let eta_text = match state.eta_seconds {
        Some(secs) => format!("{eta_label}: {}", format_duration(secs)),
        None => format!("{eta_label}: --:--"),
    };

    let body = column![
        text(phase_label).size(14).color(theme::TEXT_PRIMARY),
        text(entry_label).size(12).color(theme::TEXT_MUTED),
        bar,
        row![
            text(bytes_text).size(12).color(theme::TEXT_SECONDARY),
            Space::with_width(Length::Fill),
            text(percent_text).size(12).color(theme::TEXT_PRIMARY),
        ]
        .align_y(Alignment::Center),
        container(
            row![
                text(entries_text).size(12).color(theme::TEXT_MUTED),
                Space::with_width(Length::Fill),
                text(speed_text).size(12).color(theme::TEXT_MUTED),
            ]
            .align_y(Alignment::Center)
        )
        .width(Length::Fill),
        row![
            text(elapsed_text).size(12).color(theme::TEXT_MUTED),
            Space::with_width(Length::Fill),
            text(eta_text).size(12).color(theme::TEXT_MUTED),
        ]
        .align_y(Alignment::Center),
    ]
    .spacing(8)
    .width(Length::Fill);

    let mut cancel_btn = button(
        text(if state.cancelling {
            i18n::t(locale, TextKey::BtnCancelling)
        } else {
            i18n::t(locale, TextKey::BtnCancel)
        })
        .size(13),
    )
    .padding([6, 16])
    .style(theme::tool_button_style);

    if !state.cancelling {
        cancel_btn = cancel_btn.on_press(on_cancel);
    }

    let footer = row![cancel_btn].align_y(Alignment::Center);

    modal_overlay(
        base,
        &state.title,
        480.0,
        body.into(),
        None,
        footer.into(),
        None,
    )
}

/// Formats a byte count into human-readable units (`B`, `KB`, `MB`, `GB`).
pub fn format_bytes_human(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;

    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

/// Formats throughput in `MB/s` or `KB/s`.
pub fn format_speed_human(bytes_per_sec: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;

    let rate = bytes_per_sec as f64;
    if rate >= MB {
        format!("{:.2} MB/s", rate / MB)
    } else if rate >= KB {
        format!("{:.1} KB/s", rate / KB)
    } else {
        format!("{bytes_per_sec} B/s")
    }
}

/// Formats seconds as `MM:SS` or `HH:MM:SS`.
pub fn format_duration(total_secs: u64) -> String {
    let hours = total_secs / 3600;
    let mins = (total_secs % 3600) / 60;
    let secs = total_secs % 60;
    if hours > 0 {
        format!("{hours:02}:{mins:02}:{secs:02}")
    } else {
        format!("{mins:02}:{secs:02}")
    }
}
