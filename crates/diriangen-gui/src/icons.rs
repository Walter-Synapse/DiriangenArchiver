use iced::widget::{image as iced_image, svg};
use iced::window;

/// Official Diriangen Archiver horizontal banner PNG logo embedded at compile time.
pub const LOGO_PNG: &[u8] = include_bytes!("../../../assets/diriangen-archiver-logo.png");

/// Official Mesoamerican warrior emblem PNG (256x256) used as the window/app icon.
pub const APP_ICON_PNG: &[u8] = include_bytes!("../../../assets/diriangen-icon.png");

pub fn logo_handle() -> iced_image::Handle {
    iced_image::Handle::from_bytes(LOGO_PNG)
}

/// Decodes the square warrior emblem into an `iced::window::Icon` using pure-Rust `image`.
pub fn window_icon() -> Option<window::Icon> {
    let decoded = ::image::load_from_memory(APP_ICON_PNG).ok()?;
    let resized = decoded.resize_exact(64, 64, ::image::imageops::FilterType::Lanczos3);
    let rgba = resized.to_rgba8();
    let (width, height) = rgba.dimensions();
    window::icon::from_rgba(rgba.into_raw(), width, height).ok()
}

pub fn add() -> svg::Handle {
    svg::Handle::from_memory(
        br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <rect x="8" y="10" width="44" height="44" rx="6" fill="#2581d4" stroke="#155a9c" stroke-width="2.5"/>
  <path d="M8 22h44" stroke="#155a9c" stroke-width="2.5"/>
  <rect x="26" y="10" width="8" height="44" fill="#e4bd52" stroke="#98752b" stroke-width="1.5"/>
  <path d="M26 16h4M30 20h4M26 26h4M30 30h4M26 36h4M30 40h4M26 46h4" stroke="#7a5b1b" stroke-width="2"/>
  <circle cx="48" cy="48" r="12" fill="#2e9e44" stroke="#186628" stroke-width="2"/>
  <path d="M48 42v12M42 48h12" stroke="#fff" stroke-width="3" stroke-linecap="round"/>
</svg>"##
            .as_slice(),
    )
}

pub fn extract_to() -> svg::Handle {
    svg::Handle::from_memory(
        br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <path d="M8 18h48v34H8z" fill="#258ee4" stroke="#1764aa" stroke-width="2"/>
  <path d="M12 18l8-10h23l9 10" fill="#64b6f5" stroke="#1764aa" stroke-width="2"/>
  <path d="M15 29h34v18H15z" fill="#d7edff"/>
  <path d="M32 26v19m-7-7 7 7 7-7" fill="none" stroke="#1264a8" stroke-width="3"/>
</svg>"##
            .as_slice(),
    )
}

pub fn test_archive() -> svg::Handle {
    svg::Handle::from_memory(
        br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <rect x="11" y="5" width="42" height="54" rx="4" fill="#e8e8e8" stroke="#8b2525" stroke-width="3"/>
  <rect x="19" y="2" width="26" height="9" rx="2" fill="#aaa" stroke="#555" stroke-width="2"/>
  <path d="M19 24l5 5 9-10M19 40l5 5 9-10" fill="none" stroke="#238b3a" stroke-width="4"/>
  <path d="M36 25h10M36 41h10" stroke="#555" stroke-width="3"/>
</svg>"##
            .as_slice(),
    )
}

pub fn view_file() -> svg::Handle {
    svg::Handle::from_memory(
        br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <path d="M5 13Q18 7 31 15v43Q18 50 5 56z" fill="#f4f4f4" stroke="#338c4b" stroke-width="3"/>
  <path d="M59 13Q46 7 33 15v43q13-8 26-2z" fill="#fff" stroke="#338c4b" stroke-width="3"/>
  <path d="M31 15v43M12 23h13M12 31h13M12 39h13M39 23h13M39 31h13M39 39h13" stroke="#9a9a9a" stroke-width="1.5"/>
  <path d="M43 7h10v17l-5-4-5 4z" fill="#b32f35"/>
</svg>"##
            .as_slice(),
    )
}

pub fn delete() -> svg::Handle {
    svg::Handle::from_memory(
        br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <path d="M13 17h38l-3 40H16z" fill="#aebbc7" stroke="#52616d" stroke-width="3"/>
  <path d="M10 17h44v7H10zM23 8h18v9H23z" fill="#d5dfe8" stroke="#52616d" stroke-width="2"/>
  <path d="M24 29v19M32 29v19M40 29v19" stroke="#71808d" stroke-width="2"/>
</svg>"##
            .as_slice(),
    )
}

pub fn find() -> svg::Handle {
    svg::Handle::from_memory(
        br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <circle cx="27" cy="26" r="19" fill="#e9f5ff" stroke="#596b7d" stroke-width="3"/>
  <circle cx="27" cy="26" r="14" fill="#1684df" stroke="#07539a" stroke-width="2"/>
  <path d="M41 40l16 17-6 5-17-17z" fill="#b9c2cc" stroke="#555" stroke-width="2"/>
  <ellipse cx="22" cy="18" rx="8" ry="4" fill="#9bd6ff" opacity=".65"/>
</svg>"##
            .as_slice(),
    )
}

pub fn wizard() -> svg::Handle {
    svg::Handle::from_memory(
        br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <path d="M37 7l5 12 12 5-12 5-5 12-5-12-12-5 12-5z" fill="#d9f36c" stroke="#8eaa27" stroke-width="2"/>
  <path d="M24 34l26 26" stroke="#555" stroke-width="6"/>
  <path d="M22 31l8 8" stroke="#bbb" stroke-width="3"/>
  <path d="M53 4l2 6 6 2-6 2-2 6-2-6-6-2 6-2z" fill="#eaa6ef"/>
</svg>"##
            .as_slice(),
    )
}

pub fn info() -> svg::Handle {
    svg::Handle::from_memory(
        br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <circle cx="32" cy="32" r="26" fill="#f4f8fc" stroke="#687d93" stroke-width="3"/>
  <circle cx="32" cy="32" r="20" fill="#147ed3" stroke="#07539b" stroke-width="2"/>
  <path d="M32 28v19" stroke="#fff" stroke-width="5"/>
  <circle cx="32" cy="19" r="3" fill="#fff"/>
</svg>"##
            .as_slice(),
    )
}

pub fn repair() -> svg::Handle {
    svg::Handle::from_memory(
        br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <rect x="8" y="6" width="48" height="52" rx="3" fill="#27b63f" stroke="#147c2a" stroke-width="3"/>
  <path d="M15 16h34M15 23h34" stroke="#a5f5a9" stroke-width="2"/>
  <path d="M22 48l22-22 7 7-22 22-9 2z" fill="#c7cbd0" stroke="#555" stroke-width="2"/>
</svg>"##
            .as_slice(),
    )
}

// Address bar & file row SVGs (22x22)

pub fn path_arrow_up() -> svg::Handle {
    svg::Handle::from_memory(
        br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
  <path d="M12 1L22 11h-6v12H8V11H2z" fill="#2695e8" stroke="#1262a6" stroke-width="1.2"/>
</svg>"##
            .as_slice(),
    )
}

pub fn folder() -> svg::Handle {
    svg::Handle::from_memory(
        br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
  <path d="M2 7h8l2 2h10v12H2z" fill="#53b9f6" stroke="#1765a5"/>
  <path d="M2 7V4h8l2 3" fill="#8bd5ff" stroke="#1765a5"/>
</svg>"##
            .as_slice(),
    )
}

pub fn archive() -> svg::Handle {
    svg::Handle::from_memory(
        br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
  <rect x="2" y="3" width="20" height="18" rx="2.5" fill="#2581d4" stroke="#155a9c" stroke-width="1.2"/>
  <path d="M2 8h20" stroke="#155a9c" stroke-width="1.2"/>
  <rect x="10" y="3" width="4" height="18" fill="#e4bd52" stroke="#98752b" stroke-width="0.8"/>
  <path d="M10 6h2M12 8.5h2M10 11h2M12 13.5h2M10 16h2M12 18.5h2" stroke="#7a5b1b" stroke-width="1"/>
</svg>"##
            .as_slice(),
    )
}

pub fn config_file() -> svg::Handle {
    svg::Handle::from_memory(
        br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
  <path d="M5 1h10l5 5v17H5z" fill="#f4f4f4" stroke="#888"/>
  <path d="M15 1v6h5" fill="none" stroke="#888"/>
  <circle cx="11" cy="14" r="5" fill="#b8c0c8" stroke="#6e747b"/>
  <path d="M11 10v8M7 14h8" stroke="#fff" stroke-width="1.5"/>
</svg>"##
            .as_slice(),
    )
}

pub fn status_drive_icon() -> svg::Handle {
    svg::Handle::from_memory(
        br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16">
  <rect x="2" y="4" width="12" height="8" rx="1.5" fill="none" stroke="#666" stroke-width="1.4"/>
  <line x1="2" y1="9" x2="14" y2="9" stroke="#666" stroke-width="1.2"/>
  <circle cx="11.5" cy="10.8" r="0.9" fill="#666"/>
</svg>"##
            .as_slice(),
    )
}

pub fn status_key_icon() -> svg::Handle {
    svg::Handle::from_memory(
        br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16">
  <circle cx="5.5" cy="8" r="3" fill="none" stroke="#666" stroke-width="1.4"/>
  <path d="M8.5 8h5.5M12 8v2.5M14 8v2" fill="none" stroke="#666" stroke-width="1.4" stroke-linecap="round"/>
</svg>"##
            .as_slice(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_warrior_emblem_window_icon() {
        assert!(window_icon().is_some());
    }
}
