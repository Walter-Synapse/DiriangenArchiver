#![forbid(unsafe_code)]

mod action;
mod address_bar;
mod app;
mod drop_router;
mod file_table;
mod folder_tree;
mod i18n;
mod icons;
mod selection;
mod theme;
mod ui;
mod worker;

use iced::{Size, window};

use crate::app::{DiriangenApp, LaunchCommand};

fn main() -> iced::Result {
    let launch = LaunchCommand::parse_args(std::env::args_os());

    let mut window_settings = window::Settings {
        size: Size::new(1120.0, 720.0),
        min_size: Some(Size::new(650.0, 500.0)),
        decorations: true,
        icon: icons::window_icon(),
        ..Default::default()
    };

    #[cfg(target_os = "linux")]
    {
        window_settings.platform_specific.application_id = "diriangen-archiver".to_string();
    }

    iced::daemon(
        DiriangenApp::title,
        DiriangenApp::update,
        DiriangenApp::view,
    )
    .subscription(DiriangenApp::subscription)
    .run_with(move || DiriangenApp::boot(launch, window_settings))
}
