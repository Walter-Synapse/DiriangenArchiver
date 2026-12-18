use std::f32::consts::PI;

use iced::gradient::Linear;
use iced::widget::{button, container};
use iced::{Background, Border, Color, Gradient, Theme};

pub const TEXT_PRIMARY: Color = Color::from_rgb(0.090, 0.090, 0.090); // #171717
pub const TEXT_SECONDARY: Color = Color::from_rgb(0.200, 0.200, 0.200); // #333333
pub const TEXT_MUTED: Color = Color::from_rgb(0.333, 0.333, 0.333); // #555555
pub const TEXT_DISABLED: Color = Color::from_rgb(0.620, 0.620, 0.620); // #9e9e9e
pub const WARNING_TEXT: Color = Color::from_rgb(0.494, 0.322, 0.0); // #7e5200
pub const ERROR_TEXT: Color = Color::from_rgb(0.698, 0.118, 0.118); // #b21e1e

pub const BORDER_MENU: Color = Color::from_rgb(0.867, 0.867, 0.867); // #dddddd
pub const BORDER_TOOLBAR: Color = Color::from_rgb(0.788, 0.788, 0.788); // #c9c9c9
pub const BORDER_ADDRESS: Color = Color::from_rgb(0.737, 0.737, 0.737); // #bcbcbc
pub const BORDER_COL_DIVIDER: Color = Color::from_rgb(0.835, 0.835, 0.835); // #d5d5d5
pub const BORDER_TOOL_SEP: Color = Color::from_rgb(0.741, 0.741, 0.741); // #bdbdbd
pub const BORDER_STATUS_DIV: Color = Color::from_rgb(0.784, 0.784, 0.784); // #c8c8c8

fn vertical_gradient(top: Color, bottom: Color) -> Background {
    Background::Gradient(Gradient::Linear(
        Linear::new(PI).add_stop(0.0, top).add_stop(1.0, bottom),
    ))
}

pub fn menubar_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(vertical_gradient(
            Color::WHITE,
            Color::from_rgb(0.969, 0.969, 0.969), // #f7f7f7
        )),
        text_color: Some(TEXT_PRIMARY),
        ..Default::default()
    }
}

pub fn toolbar_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(vertical_gradient(
            Color::from_rgb(0.980, 0.980, 0.980), // #fafafa
            Color::from_rgb(0.945, 0.945, 0.945), // #f1f1f1
        )),
        text_color: Some(TEXT_PRIMARY),
        ..Default::default()
    }
}

pub fn address_row_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(Color::from_rgb(0.969, 0.969, 0.969))), // #f7f7f7
        text_color: Some(TEXT_PRIMARY),
        ..Default::default()
    }
}

pub fn path_box_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(vertical_gradient(
            Color::WHITE,
            Color::from_rgb(0.984, 0.984, 0.984), // #fbfbfb
        )),
        border: Border {
            color: Color::from_rgb(0.667, 0.667, 0.667), // #aaaaaa
            width: 1.0,
            radius: 2.0.into(),
        },
        text_color: Some(TEXT_PRIMARY),
        ..Default::default()
    }
}

pub fn columns_header_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(vertical_gradient(
            Color::WHITE,
            Color::from_rgb(0.961, 0.961, 0.961), // #f5f5f5
        )),
        text_color: Some(TEXT_PRIMARY),
        ..Default::default()
    }
}

pub fn file_area_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(Color::WHITE)),
        text_color: Some(TEXT_PRIMARY),
        ..Default::default()
    }
}

pub fn tree_panel_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(Color::from_rgb(0.988, 0.988, 0.988))),
        text_color: Some(TEXT_PRIMARY),
        ..Default::default()
    }
}

pub fn drop_overlay_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(Color::from_rgba(
            0.086, 0.506, 0.875, 0.20,
        ))),
        border: Border {
            color: Color::from_rgb(0.086, 0.506, 0.875),
            width: 2.0,
            radius: 0.0.into(),
        },
        ..Default::default()
    }
}

pub fn drop_card_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(Color::WHITE)),
        border: Border {
            color: Color::from_rgb(0.086, 0.506, 0.875),
            width: 2.0,
            radius: 6.0.into(),
        },
        text_color: Some(TEXT_PRIMARY),
        ..Default::default()
    }
}

pub fn statusbar_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(vertical_gradient(
            Color::from_rgb(0.969, 0.969, 0.969), // #f7f7f7
            Color::from_rgb(0.914, 0.914, 0.914), // #e9e9e9
        )),
        text_color: Some(TEXT_SECONDARY),
        ..Default::default()
    }
}

pub fn modal_card_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(Color::WHITE)),
        border: Border {
            color: Color::from_rgb(0.522, 0.522, 0.522),
            width: 1.0,
            radius: 4.0.into(),
        },
        text_color: Some(TEXT_PRIMARY),
        ..Default::default()
    }
}

pub fn warning_banner_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(Color::from_rgb(1.0, 0.969, 0.878))),
        border: Border {
            color: Color::from_rgb(0.902, 0.722, 0.267),
            width: 1.0,
            radius: 3.0.into(),
        },
        text_color: Some(WARNING_TEXT),
        ..Default::default()
    }
}

pub fn error_banner_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(Color::from_rgb(0.996, 0.929, 0.929))),
        border: Border {
            color: Color::from_rgb(0.863, 0.392, 0.392),
            width: 1.0,
            radius: 3.0.into(),
        },
        text_color: Some(ERROR_TEXT),
        ..Default::default()
    }
}

pub fn info_banner_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(Color::from_rgb(0.933, 0.965, 0.996))),
        border: Border {
            color: Color::from_rgb(0.651, 0.796, 0.933),
            width: 1.0,
            radius: 3.0.into(),
        },
        text_color: Some(TEXT_SECONDARY),
        ..Default::default()
    }
}

pub fn group_box_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(Color::from_rgb(0.984, 0.984, 0.984))),
        border: Border {
            color: BORDER_TOOLBAR,
            width: 1.0,
            radius: 3.0.into(),
        },
        text_color: Some(TEXT_PRIMARY),
        ..Default::default()
    }
}

pub fn tab_button_style(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme, status| {
        let background = if active {
            Some(Background::Color(Color::WHITE))
        } else {
            match status {
                button::Status::Hovered => {
                    Some(Background::Color(Color::from_rgb(0.925, 0.953, 0.988)))
                }
                _ => Some(Background::Color(Color::from_rgb(0.945, 0.945, 0.945))),
            }
        };
        let border_color = if active {
            Color::from_rgb(0.451, 0.678, 0.890)
        } else {
            BORDER_TOOLBAR
        };
        button::Style {
            background,
            text_color: TEXT_PRIMARY,
            border: Border {
                color: border_color,
                width: 1.0,
                radius: 3.0.into(),
            },
            ..Default::default()
        }
    }
}

pub fn h_divider(color: Color) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(color)),
        ..Default::default()
    }
}

pub fn v_divider(color: Color) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(color)),
        ..Default::default()
    }
}

pub fn menu_button_style(_theme: &Theme, status: button::Status) -> button::Style {
    let background = match status {
        button::Status::Hovered => Some(Background::Color(Color::from_rgb(0.898, 0.945, 0.988))),
        button::Status::Pressed => Some(Background::Color(Color::from_rgb(0.800, 0.894, 0.976))),
        _ => None,
    };
    button::Style {
        background,
        text_color: TEXT_PRIMARY,
        border: Border {
            radius: 2.0.into(),
            ..Default::default()
        },
        ..Default::default()
    }
}

pub fn tool_button_style(_theme: &Theme, status: button::Status) -> button::Style {
    let (background, border_color, text_color) = match status {
        button::Status::Hovered => (
            Some(Background::Color(Color::from_rgb(0.910, 0.949, 0.988))),
            Color::from_rgb(0.651, 0.796, 0.933),
            TEXT_PRIMARY,
        ),
        button::Status::Pressed => (
            Some(Background::Color(Color::from_rgb(0.824, 0.902, 0.976))),
            Color::from_rgb(0.451, 0.678, 0.890),
            TEXT_PRIMARY,
        ),
        button::Status::Disabled => (None, Color::TRANSPARENT, TEXT_DISABLED),
        _ => (None, Color::TRANSPARENT, TEXT_PRIMARY),
    };
    button::Style {
        background,
        text_color,
        border: Border {
            color: border_color,
            width: 1.0,
            radius: 3.0.into(),
        },
        ..Default::default()
    }
}

pub fn primary_button_style(_theme: &Theme, status: button::Status) -> button::Style {
    let (background, border_color) = match status {
        button::Status::Hovered => (
            vertical_gradient(
                Color::from_rgb(0.114, 0.545, 0.922),
                Color::from_rgb(0.055, 0.478, 0.855),
            ),
            Color::from_rgb(0.0, 0.380, 0.745),
        ),
        button::Status::Pressed => (
            vertical_gradient(
                Color::from_rgb(0.039, 0.431, 0.788),
                Color::from_rgb(0.024, 0.380, 0.722),
            ),
            Color::from_rgb(0.0, 0.320, 0.640),
        ),
        _ => (
            vertical_gradient(
                Color::from_rgb(0.086, 0.506, 0.875),
                Color::from_rgb(0.031, 0.447, 0.808),
            ),
            Color::from_rgb(0.0, 0.400, 0.773),
        ),
    };
    button::Style {
        background: Some(background),
        text_color: Color::WHITE,
        border: Border {
            color: border_color,
            width: 1.0,
            radius: 3.0.into(),
        },
        ..Default::default()
    }
}

pub fn file_row_button_style(selected: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme, status| {
        if selected {
            button::Style {
                background: Some(vertical_gradient(
                    Color::from_rgb(0.086, 0.506, 0.875), // #1681df
                    Color::from_rgb(0.031, 0.447, 0.808), // #0872ce
                )),
                text_color: Color::WHITE,
                border: Border {
                    color: Color::from_rgb(0.0, 0.400, 0.773), // #0066c5
                    width: 1.0,
                    radius: 0.0.into(),
                },
                ..Default::default()
            }
        } else {
            let background = match status {
                button::Status::Hovered => {
                    Some(Background::Color(Color::from_rgb(0.933, 0.965, 0.996)))
                }
                _ => Some(Background::Color(Color::WHITE)),
            };
            button::Style {
                background,
                text_color: TEXT_PRIMARY,
                border: Border::default(),
                ..Default::default()
            }
        }
    }
}
