//! Status page: the single view of the application. Its views (概览, 账号,
//! 路由, 请求, 用户, Key, 设置) switch via a top tab bar. Tab
//! selection lives in `AppState::status_tab` (single source of truth), so
//! the tab bar highlight and this page stay in sync without cross-entity
//! calls; this container only renders whichever child is active.

use std::time::Duration;

use gpui::{
    AppContext as _, Context, Entity, InteractiveElement, IntoElement, ParentElement, Render,
    Styled, Window, prelude::FluentBuilder as _, px,
};
use gpui_kit::base::{Presence, Transition};
use gpui_kit::component::tab::{Tab, TabBar};

use crate::app::{AppState, StatusTab};
use crate::pages::users::ShowUserKeys;
use crate::pages::{
    GatewayKeysPage, ProvidersPage, RequestsPage, RoutesPage, SettingsPage, UsagePage, UsersPage,
};

/// Container for the four status views. Owns their entities (created eagerly,
/// like the other routes) and renders the active one under the tab bar; each
/// child keeps its own load state and kicks off its first fetch on first
/// render.
pub struct StatusPage {
    state: Entity<AppState>,
    providers: Entity<ProvidersPage>,
    routes: Entity<RoutesPage>,
    requests: Entity<RequestsPage>,
    usage: Entity<UsagePage>,
    users: Entity<UsersPage>,
    keys: Entity<GatewayKeysPage>,
    settings: Entity<SettingsPage>,
    /// The status tab currently showing; a change activates a child: its
    /// snapshot reloads silently (`begin_load` keeps the old data on screen —
    /// no flicker) so a freshly shown tab is never stale.
    active_tab: Option<StatusTab>,
    content_epoch: u64,
}

impl StatusPage {
    /// Handle to the providers page, used by the offscreen screenshot tool to
    /// open the add/edit account forms before capture.
    #[cfg(feature = "screenshot-test")]
    #[doc(hidden)]
    pub(crate) fn providers_entity(&self) -> Entity<ProvidersPage> {
        self.providers.clone()
    }

    #[cfg(feature = "screenshot-test")]
    #[doc(hidden)]
    pub(crate) fn settings_entity(&self) -> Entity<SettingsPage> {
        self.settings.clone()
    }

    /// Screenshot-only readiness check for the active scene's page. The
    /// headless tool gates the form action on the owning page's load state so
    /// it never clicks into a still-loading page.
    #[cfg(feature = "screenshot-test")]
    #[doc(hidden)]
    pub(crate) fn page_loaded_for_screenshot(&self, tab: StatusTab, cx: &gpui::App) -> bool {
        match tab {
            StatusTab::Providers => self.providers.read(cx).is_loaded_for_screenshot(),
            StatusTab::Routes => self.routes.read(cx).is_loaded_for_screenshot(),
            StatusTab::Usage => self.usage.read(cx).is_loaded_for_screenshot(),
            StatusTab::Users => self.users.read(cx).is_loaded_for_screenshot(),
            StatusTab::Requests | StatusTab::Keys | StatusTab::Settings => true,
        }
    }

    #[cfg(feature = "screenshot-test")]
    #[doc(hidden)]
    pub(crate) fn screenshot_debug(&self, cx: &gpui::App) -> String {
        format!(
            "active_tab={:?} providers={} editor={} routes={} usage={} users={}",
            self.active_tab,
            self.providers.read(cx).is_loaded_for_screenshot(),
            self.providers.read(cx).screenshot_editor_state(),
            self.routes.read(cx).screenshot_state(),
            self.usage.read(cx).is_loaded_for_screenshot(),
            self.users.read(cx).screenshot_state(),
        )
    }

    /// Drive tab activation and its reload directly. The normal path relies
    /// on the `AppState` observer, whose delivery relative to a headless
    /// dispatcher's frame pump is not deterministic; the tool calls this so a
    /// scene's reload is issued on demand and can be waited on explicitly.
    #[cfg(feature = "screenshot-test")]
    #[doc(hidden)]
    pub(crate) fn activate_tab_for_screenshot(&mut self, tab: StatusTab, cx: &mut Context<Self>) {
        if self.active_tab != Some(tab) {
            self.content_epoch = self.content_epoch.wrapping_add(1);
        }
        self.active_tab = Some(tab);
        self.set_child_active(tab, cx);
        self.refresh_child(tab, cx);
    }

    pub(crate) fn new(
        state: Entity<AppState>,
        feed: Entity<crate::activity::ActivityFeed>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        // Re-render on AppState changes; a tab activation silently refreshes
        // the newly shown child.
        cx.observe(&state, |page, state, cx| {
            let active = Some(state.read(cx).status_tab);
            if page.active_tab != active {
                page.active_tab = active;
                page.content_epoch = page.content_epoch.wrapping_add(1);
                if let Some(tab) = active {
                    page.set_child_active(tab, cx);
                    page.refresh_child(tab, cx);
                }
                cx.notify();
            }
        })
        .detach();
        let users = cx.new(|cx| UsersPage::new(window, cx));
        let keys = cx.new(|cx| GatewayKeysPage::new(window, cx));
        // 用户 → 「查看该用户的 key」: preset the Key tab's user filter, then
        // switch to it (the tab activation reloads the keys).
        cx.subscribe(&users, |page, _, event: &ShowUserKeys, cx| {
            let ShowUserKeys(user_id) = *event;
            page.keys
                .update(cx, |keys, cx| keys.set_user_filter(Some(user_id), cx));
            page.state
                .update(cx, |state, cx| state.set_status_tab(StatusTab::Keys, cx));
        })
        .detach();
        let mut this = Self {
            providers: cx.new(|cx| ProvidersPage::new(feed.clone(), cx)),
            routes: cx.new(|cx| RoutesPage::new(feed.clone(), cx)),
            requests: cx.new(|cx| RequestsPage::new(feed.clone(), window, cx)),
            usage: cx.new(|cx| UsagePage::new(feed.clone(), window, cx)),
            users,
            keys,
            settings: cx.new(|cx| SettingsPage::new(window, cx)),
            state,
            active_tab: None,
            content_epoch: 0,
        };
        this.active_tab = Some(StatusTab::Usage);
        this.set_child_active(StatusTab::Usage, cx);
        this.refresh_child(StatusTab::Usage, cx);
        this
    }

    fn set_child_active(&mut self, active: StatusTab, cx: &mut Context<Self>) {
        self.providers.update(cx, |page, _| {
            page.set_active(active == StatusTab::Providers)
        });
        self.routes
            .update(cx, |page, _| page.set_active(active == StatusTab::Routes));
        self.requests
            .update(cx, |page, _| page.set_active(active == StatusTab::Requests));
        self.usage.update(cx, |page, cx| {
            page.set_active(active == StatusTab::Usage, cx)
        });
        self.users
            .update(cx, |page, _| page.set_active(active == StatusTab::Users));
    }

    /// Silently refresh the newly shown tab (switching tabs still re-reads).
    /// Construction uses this same path for the initial Usage tab. Settings
    /// is read-only with no reload — its data comes from the startup probe.
    fn refresh_child(&mut self, tab: StatusTab, cx: &mut Context<Self>) {
        match tab {
            StatusTab::Providers => self.providers.update(cx, |page, cx| page.reload(cx)),
            StatusTab::Routes => self.routes.update(cx, |page, cx| page.reload(cx)),
            StatusTab::Requests => self.requests.update(cx, |page, cx| page.reload(cx)),
            StatusTab::Usage => self.usage.update(cx, |page, cx| page.reload(cx)),
            StatusTab::Users => self.users.update(cx, |page, cx| page.reload(cx)),
            StatusTab::Keys => self.keys.update(cx, |page, cx| page.reload(cx)),
            StatusTab::Settings => {}
        }
    }
}

/// The header is app-owned (no native titlebar drag), so its blank spans move
/// the window. Both spans need a real height to be hit-testable.
fn start_window_drag(_: &gpui::MouseDownEvent, window: &mut Window, _: &mut gpui::App) {
    window.start_window_move();
}

impl Render for StatusPage {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let tab = self.state.read(cx).status_tab;
        let state = self.state.clone();
        // Per-tab actions render right-aligned in the tab row; each page
        // decides what it offers. Settings is read-only — no actions.
        let actions = match tab {
            StatusTab::Providers => self.providers.update(cx, |page, cx| page.actions(cx)),
            StatusTab::Routes => self.routes.update(cx, |page, cx| page.actions(cx)),
            StatusTab::Requests => self.requests.update(cx, |page, cx| page.actions(cx)),
            StatusTab::Usage => self.usage.update(cx, |page, cx| page.actions(cx)),
            StatusTab::Users => self.users.update(cx, |page, cx| page.actions(cx)),
            StatusTab::Keys => self.keys.update(cx, |page, cx| page.actions(cx)),
            StatusTab::Settings => Vec::new(),
        };
        // The card/list switch belongs to the account tab's tab row, between
        // the seven tabs and the right-aligned actions. Built before the tree
        // so the page entity is borrowed once, like `actions` above.
        let view_switch = (tab == StatusTab::Providers)
            .then(|| self.providers.update(cx, |page, cx| page.view_switch(cx)));
        let content = match tab {
            StatusTab::Providers => self.providers.clone().into_any_element(),
            StatusTab::Routes => self.routes.clone().into_any_element(),
            StatusTab::Requests => self.requests.clone().into_any_element(),
            StatusTab::Usage => self.usage.clone().into_any_element(),
            StatusTab::Users => self.users.clone().into_any_element(),
            StatusTab::Keys => self.keys.clone().into_any_element(),
            StatusTab::Settings => self.settings.clone().into_any_element(),
        };
        let presence = Presence::new(format!("status-content-{}", self.content_epoch), true)
            .transition(Transition::new(Duration::from_millis(120)))
            .sample(window, cx);

        gpui::div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .overflow_hidden()
            .child(
                gpui::div()
                    .pr_6()
                    .pt_4()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .child(
                        gpui::div()
                            .w(px(80.))
                            .h_full()
                            .flex_none()
                            .on_mouse_down(gpui::MouseButton::Left, start_window_drag),
                    )
                    .child(
                        TabBar::new("status-tabs")
                            .underline()
                            .selected_index(tab as usize)
                            .on_click(move |index, _, cx| {
                                if let Some(next) = StatusTab::ALL.get(*index).copied() {
                                    state.update(cx, |state, cx| state.set_status_tab(next, cx));
                                }
                            })
                            .children(StatusTab::ALL.map(|tab| Tab::new().label(tab.label())))
                            .font_weight(gpui::FontWeight::SEMIBOLD),
                    )
                    .when_some(view_switch, |this, switch| this.child(switch))
                    .child(
                        gpui::div()
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .on_mouse_down(gpui::MouseButton::Left, start_window_drag),
                    )
                    .child(
                        gpui::div()
                            .flex()
                            .min_w_0()
                            .justify_end()
                            .items_center()
                            .gap_2()
                            .children(actions),
                    ),
            )
            .child(
                gpui::div()
                    .flex()
                    .flex_1()
                    .min_h_0()
                    .overflow_hidden()
                    .child(
                        gpui::div()
                            .flex()
                            .flex_col()
                            .size_full()
                            .opacity(presence.progress)
                            .child(content),
                    ),
            )
    }
}
