use iced::alignment::Horizontal;
use iced::widget::{Space, column, container, scrollable, text};
use iced::{Element, Length, Padding};

use crate::theme;

/// Renders a standalone dialog inside its own native OS popup window.
///
/// Clicking inside the dialog never dismisses it; it only closes via its
/// explicit footer buttons or the OS window close button.
pub fn modal_overlay<'a, Message: Clone + 'a>(
    _base: Element<'a, Message>,
    _title: &'a str,
    _width: f32,
    content: Element<'a, Message>,
    error_banner: Option<&'a str>,
    footer: Element<'a, Message>,
    _on_close: Option<Message>,
) -> Element<'a, Message> {
    let body = scrollable(container(content).width(Length::Fill).padding(Padding {
        top: 14.0,
        right: 16.0,
        bottom: 10.0,
        left: 16.0,
    }))
    .width(Length::Fill)
    .height(Length::Fill);

    modal_shell(body.into(), error_banner, footer)
}

/// Renders a standalone dialog whose content manages its own internal scrolling
/// and expands to fill the available window height when resized.
pub fn modal_fill_overlay<'a, Message: Clone + 'a>(
    content: Element<'a, Message>,
    error_banner: Option<&'a str>,
    footer: Element<'a, Message>,
) -> Element<'a, Message> {
    let body = container(content)
        .width(Length::Fill)
        .height(Length::Fill)
        .padding(Padding {
            top: 14.0,
            right: 16.0,
            bottom: 10.0,
            left: 16.0,
        });

    modal_shell(body.into(), error_banner, footer)
}

fn modal_shell<'a, Message: Clone + 'a>(
    body: Element<'a, Message>,
    error_banner: Option<&'a str>,
    footer: Element<'a, Message>,
) -> Element<'a, Message> {
    let mut card_col = column![body].width(Length::Fill).height(Length::Fill);

    if let Some(err) = error_banner {
        card_col = card_col.push(
            container(
                container(text(err).size(12).color(theme::ERROR_TEXT))
                    .width(Length::Fill)
                    .padding([8, 10])
                    .style(theme::error_banner_style),
            )
            .width(Length::Fill)
            .padding([0, 16]),
        );
    }

    card_col = card_col
        .push(
            container(Space::with_height(Length::Fixed(1.0)))
                .width(Length::Fill)
                .height(Length::Fixed(1.0))
                .style(theme::h_divider(theme::BORDER_MENU)),
        )
        .push(
            container(footer)
                .width(Length::Fill)
                .padding(Padding {
                    top: 10.0,
                    right: 16.0,
                    bottom: 12.0,
                    left: 16.0,
                })
                .align_x(Horizontal::Right),
        );

    container(card_col)
        .width(Length::Fill)
        .height(Length::Fill)
        .style(theme::modal_card_style)
        .into()
}
