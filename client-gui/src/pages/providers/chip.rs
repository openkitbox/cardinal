//! Display labels and selectable chips for the account page.

use gpui::{App, Div, ElementId, InteractiveElement, ParentElement, SharedString, Styled, px};
use gpui_kit::component::ActiveTheme;

/// A compact, unfilled account label. Size to the text, truncating only when
/// the row or column cannot fit it.
pub(super) fn account_badge(text: impl Into<SharedString>, cx: &App) -> Div {
    gpui::div()
        .flex_initial()
        .max_w_full()
        .truncate()
        .rounded_md()
        .border_1()
        .px_1p5()
        .text_size(px(10.))
        .border_color(cx.theme().accent)
        .text_color(cx.theme().muted_foreground)
        .child(text.into())
}

/// A bordered toggle chip: accent-filled when selected, hover-highlighted
/// otherwise. Shared by the model whitelist and the group pickers.
pub(super) fn selectable_chip(
    text: String,
    selected: bool,
    id: ElementId,
    cx: &App,
) -> gpui::Stateful<Div> {
    let chip = gpui::div()
        .id(id)
        .cursor_pointer()
        .border_1()
        .rounded_md()
        .px_2()
        .py_0p5()
        .text_size(px(12.))
        .child(text);
    if selected {
        chip.border_color(cx.theme().accent)
            .bg(cx.theme().accent)
            .text_color(cx.theme().accent_foreground)
    } else {
        chip.border_color(cx.theme().border)
            .text_color(cx.theme().foreground)
            .hover(|this| this.bg(cx.theme().accent))
    }
}
