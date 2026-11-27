//! Key page: gateway API key management. Each row shows the owner, the full
//! plaintext key (copyable), status, expiry and the quota spent against its
//! cap. Keys are stored in plaintext by the gateway so an administrator can
//! always read them back; this page never masks them.
//!
//! Data comes from the admin API (`users` for the owner picker and the user
//! filter, `gateway_keys` for the list), not from the pushed bootstrap
//! document; every write reloads. An expiry is picked as a calendar day and
//! submitted as 23:59:59 of that day in the GUI display timezone; a quota is
//! sent as the typed decimal USD string and parsed by the gateway — no float
//! arithmetic happens here.

use gpui::prelude::FluentBuilder as _;
use gpui::{
    AnyWindowHandle, App, AppContext as _, Context, Div, ElementId, Entity, Focusable as _,
    InteractiveElement as _, IntoElement, ParentElement, Pixels, Render,
    StatefulInteractiveElement as _, Styled, Window, px,
};
use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::calendar::{Date as PickerDate, Matcher};
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::component::date_picker::{DatePicker, DatePickerState};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::{ActiveTheme, Disableable as _, Icon, Sizable as _};
use jiff::Timestamp;
use jiff::civil::Time;

use crate::gateway_client::GatewayKeyUpdate;
use cardinal_api::store::{GatewayKeyRow, OWNER_LOGIN, UserRow};

use crate::pages::{
    LoadState, begin_load, card, empty_card, error_card, loading_card, notify_error,
    notify_success, page_frame, refresh_button,
};
use crate::runtime::GatewayRuntime;

const KEY_LABEL_WIDTH: Pixels = px(96.);
const KEY_OWNER_WIDTH: Pixels = px(64.);
const KEY_COLUMN_WIDTH: Pixels = px(360.);
const KEY_STATUS_WIDTH: Pixels = px(36.);
const KEY_EXPIRY_WIDTH: Pixels = px(72.);
const KEY_QUOTA_WIDTH: Pixels = px(132.);
const KEY_TIME_WIDTH: Pixels = px(108.);
const KEY_ACTIONS_WIDTH: Pixels = px(88.);
const KEY_TABLE_GAP: Pixels = px(4.);
const KEY_TABLE_PADDING: Pixels = px(8.);

/// The list and the users the pickers need, fetched together so a row always
/// resolves its owner against a snapshot taken at the same time.
struct KeySnapshot {
    keys: Vec<GatewayKeyRow>,
    users: Vec<UserRow>,
    aliases: Vec<String>,
}

#[derive(Clone, PartialEq, Eq)]
enum RouteAccess {
    Inherited,
    Whitelist(Vec<String>),
}

impl RouteAccess {
    fn as_update(&self) -> Option<&[String]> {
        match self {
            Self::Inherited => None,
            Self::Whitelist(aliases) => Some(aliases),
        }
    }
}

/// The create/edit form. One editor at a time; opening it resets every field
/// instead of keeping stale input from the previous key.
struct KeyEditor {
    /// `None` creates a key, `Some(id)` edits that key.
    editing: Option<i64>,
    /// The edited key's current terms, kept so a PATCH only carries fields
    /// the user actually changed (an untouched past expiry must not be
    /// revalidated, and an untouched quota must not be rewritten).
    original_expiry: Option<Timestamp>,
    original_quota: Option<i64>,
    original_enabled: bool,
    /// Owner of a new key; preselected to the `owner` user. `None` (no users
    /// loaded) leaves the choice to the gateway, which also defaults to
    /// `owner`.
    owner: Option<i64>,
    label: Entity<InputState>,
    expiry: Entity<DatePickerState>,
    quota: Entity<InputState>,
    original_route_access: RouteAccess,
    route_access: RouteAccess,
    enabled: bool,
    saving: bool,
    error: Option<String>,
    owner_list_open: bool,
}

/// The page's two user dropdowns.
#[derive(Clone, Copy, PartialEq, Eq)]
enum UserPicker {
    /// The list filter; no selection shows every user's keys.
    Filter,
    /// The create form's owner.
    Owner,
}

impl UserPicker {
    fn id(self) -> &'static str {
        match self {
            UserPicker::Filter => "keys-user-filter",
            UserPicker::Owner => "keys-owner-picker",
        }
    }

    /// Trigger text with no user selected.
    fn none_label(self) -> &'static str {
        match self {
            UserPicker::Filter => "全部用户",
            UserPicker::Owner => "owner（默认）",
        }
    }
}

/// Gateway key management page (the Key tab).
pub struct GatewayKeysPage {
    state: LoadState<KeySnapshot>,
    /// Label search; every keystroke filters the loaded rows, no new fetch.
    search: Entity<InputState>,
    query: String,
    user_filter: Option<i64>,
    user_list_open: bool,
    editor: Option<KeyEditor>,
}

impl GatewayKeysPage {
    pub(crate) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let search = cx.new(|cx| InputState::new(window, cx).placeholder("搜索 label"));
        cx.subscribe(&search, |page, _, event: &InputEvent, cx| {
            if let InputEvent::Change = event {
                page.query = page.search.read(cx).value().to_string();
                cx.notify();
            }
        })
        .detach();
        Self {
            state: LoadState::Loading,
            search,
            query: String::new(),
            user_filter: None,
            user_list_open: false,
            editor: None,
        }
    }

    /// Tab-bar actions: key filters, create, and refresh.
    pub(crate) fn actions(&mut self, cx: &mut Context<Self>) -> Vec<gpui::AnyElement> {
        let refresh = refresh_button(
            "keys-refresh",
            cx.listener(|this, _, window, cx| {
                this.reload_with_notice(cx, Some(window.window_handle()));
            }),
        );
        match &self.state {
            LoadState::Loaded(_) => {
                let filter = self.user_dropdown(UserPicker::Filter, cx);
                let filters = gpui::div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(gpui::div().w(px(130.)).child(Input::new(&self.search)))
                    .child(filter);
                vec![
                    filters.into_any_element(),
                    Button::new("key-create")
                        .icon(Icon::new(IconName::Plus).small())
                        .label("新增 Key")
                        .outline()
                        .compact()
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.open_create(window, cx);
                        }))
                        .into_any_element(),
                    refresh.into_any_element(),
                ]
            }
            _ => vec![refresh.into_any_element()],
        }
    }

    /// One date picker with past days disabled: the gateway refuses an expiry
    /// at or before now, and the picker submits the day's 23:59:59.
    fn date_picker(window: &mut Window, cx: &mut App) -> Entity<DatePickerState> {
        let today = crate::time::date(Timestamp::now(), crate::ui_tz::display_tz());
        cx.new(|cx| {
            crate::time::monday_picker(DatePickerState::new(window, cx)).disabled_matcher(
                Matcher::custom(move |day| {
                    crate::time::picker_date(PickerDate::Single(Some(*day)))
                        .is_none_or(|date| date < today)
                }),
            )
        })
    }

    fn open_create(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let owner = self.users().and_then(|users| {
            users
                .iter()
                .find(|user| user.login == OWNER_LOGIN)
                .or_else(|| users.first())
                .map(|user| user.id)
        });
        let label =
            cx.new(|cx| InputState::new(window, cx).placeholder("label（标识 key 的归属）"));
        let quota =
            cx.new(|cx| InputState::new(window, cx).placeholder("不限（USD，如 10 或 0.5）"));
        let focus = label.read(cx).focus_handle(cx);
        self.editor = Some(KeyEditor {
            editing: None,
            original_expiry: None,
            original_quota: None,
            original_enabled: true,
            owner,
            label,
            expiry: Self::date_picker(window, cx),
            quota,
            original_route_access: RouteAccess::Inherited,
            route_access: RouteAccess::Inherited,
            enabled: true,
            saving: false,
            error: None,
            owner_list_open: false,
        });
        window.focus(&focus, cx);
        cx.notify();
    }

    /// The loaded row with this id; row buttons carry only the id so a render
    /// never copies key data into its closures.
    fn key(&self, id: i64) -> Option<&GatewayKeyRow> {
        match &self.state {
            LoadState::Loaded(snapshot) => snapshot.keys.iter().find(|key| key.id == id),
            _ => None,
        }
    }

    /// Put the full plaintext key on the clipboard.
    fn copy_key(&self, id: i64, cx: &mut Context<Self>) {
        if let Some(key) = self.key(id) {
            cx.write_to_clipboard(gpui::ClipboardItem::new_string(key.key.clone()));
        }
    }

    fn open_edit(&mut self, id: i64, window: &mut Window, cx: &mut Context<Self>) {
        let Some(key) = self.key(id) else {
            return;
        };
        let label = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("label（标识 key 的归属）")
                .default_value(key.label.clone())
        });
        let quota = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("不限（USD，如 10 或 0.5）")
                .default_value(
                    key.quota_microus
                        .map_or_else(String::new, cardinal_api::billing::format_usd),
                )
        });
        let expiry = Self::date_picker(window, cx);
        let picked = key
            .expires_at
            .map(|at| crate::time::date(at, crate::ui_tz::display_tz()));
        expiry.update(cx, |state, cx| {
            state.set_date(crate::time::picker_value(picked), window, cx);
        });
        let focus = label.read(cx).focus_handle(cx);
        self.editor = Some(KeyEditor {
            editing: Some(key.id),
            original_expiry: key.expires_at,
            original_quota: key.quota_microus,
            original_enabled: key.enabled,
            owner: Some(key.user_id),
            label,
            expiry,
            quota,
            original_route_access: key
                .route_aliases
                .clone()
                .map_or(RouteAccess::Inherited, RouteAccess::Whitelist),
            route_access: key
                .route_aliases
                .clone()
                .map_or(RouteAccess::Inherited, RouteAccess::Whitelist),
            enabled: key.enabled,
            saving: false,
            error: None,
            owner_list_open: false,
        });
        window.focus(&focus, cx);
        cx.notify();
    }

    fn close_editor(&mut self, cx: &mut Context<Self>) {
        self.editor = None;
        cx.notify();
    }

    fn users(&self) -> Option<&[UserRow]> {
        match &self.state {
            LoadState::Loaded(snapshot) => Some(&snapshot.users),
            _ => None,
        }
    }

    /// The expiry the editor submits: the picked day's 23:59:59 in the display
    /// timezone, converted to UTC. `None` means never expires.
    fn picked_expiry(editor: &KeyEditor, cx: &App) -> Option<Timestamp> {
        let PickerDate::Single(Some(day)) = editor.expiry.read(cx).date() else {
            return None;
        };
        crate::time::picker_date(PickerDate::Single(Some(day))).and_then(|date| {
            crate::time::local_timestamp(
                date,
                Time::constant(23, 59, 59, 0),
                crate::ui_tz::display_tz(),
            )
        })
    }

    /// The typed quota: empty means unlimited, anything else is sent verbatim
    /// (the gateway parses the decimal USD string).
    fn typed_quota(editor: &KeyEditor, cx: &App) -> Option<String> {
        let text = editor.quota.read(cx).value().trim().to_string();
        (!text.is_empty()).then_some(text)
    }

    fn save(&mut self, cx: &mut Context<Self>) {
        let Some(editor) = &mut self.editor else {
            return;
        };
        if editor.saving {
            return;
        }
        let label = editor.label.read(cx).value().trim().to_string();
        if let Err(error) = cardinal_api::helpers::label(&label) {
            editor.error = Some(error.to_string());
            cx.notify();
            return;
        }
        let quota = Self::typed_quota(editor, cx);
        if let Err(error) = cardinal_api::helpers::quota(quota.as_deref()) {
            editor.error = Some(error.to_string());
            cx.notify();
            return;
        }
        let expires_at = Self::picked_expiry(editor, cx);
        let editing = editor.editing;
        let enabled = editor.enabled;
        let owner = editor.owner;
        // Edits send only the changed terms: the gateway neither revalidates
        // nor rewrites an untouched one. The expiry is edited as a day, so an
        // untouched day keeps its original timestamp (and an already expired
        // key can still be renamed or disabled).
        let original_day = editor
            .original_expiry
            .map(|at| crate::time::date(at, crate::ui_tz::display_tz()));
        let PickerDate::Single(picked_day) = editor.expiry.read(cx).date() else {
            return;
        };
        let expiry_changed = editing.is_none()
            || crate::time::picker_date(PickerDate::Single(picked_day)) != original_day;
        if expiry_changed && expires_at.is_some_and(|at| at <= Timestamp::now()) {
            editor.error = Some("过期时间必须晚于现在".to_string());
            cx.notify();
            return;
        }
        let parsed_quota = quota.as_deref().and_then(cardinal_api::billing::parse_usd);
        let quota_changed = parsed_quota != editor.original_quota;
        let route_access = (editing.is_none()
            || editor.route_access != editor.original_route_access)
            .then_some(editor.route_access.clone());
        let enabled_changed = enabled != editor.original_enabled;
        editor.saving = true;
        editor.error = None;
        cx.notify();
        let handle = cx.active_window();
        let action = if editing.is_some() {
            "保存 Key"
        } else {
            "创建 Key"
        };

        let call = cx
            .global::<GatewayRuntime>()
            .admin_call(move |admin| async move {
                match editing {
                    None => admin
                        .create_gateway_key(
                            owner,
                            &label,
                            expires_at,
                            quota.as_deref(),
                            route_access.as_ref().and_then(RouteAccess::as_update),
                        )
                        .await
                        .map(|_| ()),
                    Some(id) => {
                        let update = GatewayKeyUpdate {
                            label: Some(&label),
                            enabled: enabled_changed.then_some(enabled),
                            expires_at: expiry_changed.then_some(expires_at),
                            quota_usd: quota_changed.then_some(quota.as_deref()),
                            route_aliases: route_access.as_ref().map(RouteAccess::as_update),
                        };
                        admin.patch_gateway_key(id, &update).await
                    }
                }
            });
        cx.spawn(async move |this, cx| {
            let result = call.await;
            this.update(cx, |page, cx| match result {
                Ok(()) => {
                    page.editor = None;
                    page.reload(cx);
                    if let Some(handle) = handle {
                        notify_success(handle, cx, format!("{action}成功"));
                    }
                }
                Err(error) => {
                    if let Some(handle) = handle {
                        notify_error(handle, cx, format!("{action}失败：{error}"));
                    }
                    if let Some(editor) = &mut page.editor {
                        editor.saving = false;
                        editor.error = Some(error);
                    }
                    cx.notify();
                }
            })
            .ok();
        })
        .detach();
    }

    fn toggle_key(&mut self, id: i64, enabled: bool, cx: &mut Context<Self>) {
        let handle = cx.active_window();
        let action = if enabled { "启用 Key" } else { "暂停 Key" };
        let call = cx
            .global::<GatewayRuntime>()
            .admin_call(
                move |admin| async move { admin.set_gateway_key_enabled(id, enabled).await },
            );
        cx.spawn(async move |this, cx| {
            let result = call.await;
            this.update(cx, |page, cx| match result {
                Ok(()) => {
                    page.reload(cx);
                    if let Some(handle) = handle {
                        notify_success(handle, cx, format!("{action}成功"));
                    }
                }
                Err(error) => {
                    if let Some(handle) = handle {
                        notify_error(handle, cx, format!("{action}失败：{error}"));
                    }
                }
            })
            .ok();
        })
        .detach();
    }

    /// Show only `user_id`'s keys (`None` = every user's), as if picked in
    /// the filter dropdown; used by the 用户 page's jump to this tab.
    pub(crate) fn set_user_filter(&mut self, user_id: Option<i64>, cx: &mut Context<Self>) {
        self.pick_user(UserPicker::Filter, user_id, cx);
    }

    /// Pick a user in one of the two dropdowns.
    fn pick_user(&mut self, picker: UserPicker, id: Option<i64>, cx: &mut Context<Self>) {
        match picker {
            UserPicker::Filter => {
                self.user_filter = id;
                self.user_list_open = false;
            }
            UserPicker::Owner => {
                if let Some(editor) = &mut self.editor {
                    editor.owner = id;
                    editor.owner_list_open = false;
                }
            }
        }
        cx.notify();
    }

    fn pick_route_access(&mut self, inherited: bool, cx: &mut Context<Self>) {
        if let Some(editor) = &mut self.editor {
            if inherited {
                editor.route_access = RouteAccess::Inherited;
            } else if matches!(editor.route_access, RouteAccess::Inherited) {
                editor.route_access = RouteAccess::Whitelist(Vec::new());
            }
        }
        cx.notify();
    }

    fn toggle_route(&mut self, alias: String, checked: bool, cx: &mut Context<Self>) {
        if let Some(editor) = &mut self.editor
            && let RouteAccess::Whitelist(aliases) = &mut editor.route_access
        {
            aliases.retain(|item| item != &alias);
            if checked {
                aliases.push(alias);
            }
        }
        cx.notify();
    }

    fn route_access_row(&self, cx: &mut Context<Self>) -> Option<Div> {
        let editor = self.editor.as_ref()?;
        let aliases = match &self.state {
            LoadState::Loaded(snapshot) => snapshot.aliases.as_slice(),
            _ => &[],
        };
        let inherited = matches!(editor.route_access, RouteAccess::Inherited);
        let checked_aliases = match &editor.route_access {
            RouteAccess::Inherited => &[][..],
            RouteAccess::Whitelist(items) => items.as_slice(),
        };
        let mut picker = gpui::div().flex().flex_wrap().items_center().gap_2();
        for alias in aliases {
            let alias_owned = alias.clone();
            picker = picker.child(
                Checkbox::new(ElementId::from(gpui::SharedString::from(format!(
                    "key-route-{alias_owned}"
                ))))
                .label(alias.clone())
                .checked(checked_aliases.contains(alias))
                .disabled(inherited)
                .on_click(cx.listener(move |this, checked: &bool, _, cx| {
                    this.toggle_route(alias_owned.clone(), *checked, cx);
                })),
            );
        }
        let stale = checked_aliases
            .iter()
            .filter(|alias| !aliases.contains(alias));
        for alias in stale {
            let alias_owned = alias.clone();
            picker = picker.child(
                Checkbox::new(ElementId::from(gpui::SharedString::from(format!(
                    "key-route-stale-{alias_owned}"
                ))))
                .label(format!("{alias}（已删除）"))
                .checked(true)
                .on_click(cx.listener(move |this, checked: &bool, _, cx| {
                    this.toggle_route(alias_owned.clone(), *checked, cx);
                })),
            );
        }
        Some(
            gpui::div()
                .flex()
                .items_start()
                .gap_2()
                .child(field_label("可见路由", cx))
                .child(
                    gpui::div()
                        .flex()
                        .flex_col()
                        .gap_2()
                        .child(
                            gpui::div()
                                .flex()
                                .gap_2()
                                .child(
                                    Button::new("key-route-inherited")
                                        .label("继承用户权限")
                                        .compact()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.pick_route_access(true, cx);
                                        })),
                                )
                                .child(
                                    Button::new("key-route-custom")
                                        .label("自定义白名单")
                                        .compact()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.pick_route_access(false, cx);
                                        })),
                                ),
                        )
                        .child(picker)
                        .when(!inherited && checked_aliases.is_empty(), |row| {
                            row.child(
                                gpui::div()
                                    .text_size(px(12.))
                                    .text_color(cx.theme().danger)
                                    .child("该 Key 将不能调用任何路由"),
                            )
                        }),
                ),
        )
    }

    /// Whether `picker`'s option list is open, and the user it has selected.
    fn picker_state(&self, picker: UserPicker) -> (bool, Option<i64>) {
        match picker {
            UserPicker::Filter => (self.user_list_open, self.user_filter),
            UserPicker::Owner => self.editor.as_ref().map_or((false, None), |editor| {
                (editor.owner_list_open, editor.owner)
            }),
        }
    }

    /// A user dropdown: a trigger button plus a floating option list.
    fn user_dropdown(&mut self, picker: UserPicker, cx: &mut Context<Self>) -> gpui::AnyElement {
        let (open, selected) = self.picker_state(picker);
        let label = match selected {
            None => picker.none_label().to_string(),
            Some(id) => self
                .users()
                .and_then(|users| users.iter().find(|user| user.id == id))
                .map_or_else(|| format!("#{id}"), |user| user.login.clone()),
        };
        let trigger = Button::new(picker.id())
            .label(label)
            .outline()
            .compact()
            .on_click(cx.listener(move |this, _, _, cx| {
                match picker {
                    UserPicker::Filter => this.user_list_open = !this.user_list_open,
                    UserPicker::Owner => {
                        if let Some(editor) = &mut this.editor {
                            editor.owner_list_open = !editor.owner_list_open;
                        }
                    }
                }
                cx.notify();
            }));
        if !open {
            return trigger.into_any_element();
        }
        let mut options = gpui::div()
            .id(ElementId::NamedInteger(picker.id().into(), 0))
            .flex()
            .flex_col()
            .border_1()
            .rounded_md()
            .border_color(cx.theme().border)
            .bg(cx.theme().popover)
            .shadow_lg()
            .max_h(px(240.))
            .overflow_y_scroll();
        if picker == UserPicker::Filter {
            options = options.child(self.user_option(picker, None, picker.none_label(), cx));
        }
        if let Some(users) = self.users() {
            for user in users {
                options = options.child(self.user_option(picker, Some(user.id), &user.login, cx));
            }
        }
        // `absolute` takes the list out of document flow; `deferred` draws it
        // after all ancestors so it floats above page content.
        let floating = gpui::deferred(
            gpui::div()
                .absolute()
                .top(px(24.))
                .left(px(0.))
                .w(px(180.))
                .child(options),
        )
        .with_priority(1);
        gpui::div()
            .relative()
            .child(trigger)
            .child(floating)
            .into_any_element()
    }

    /// One clickable line in a user dropdown.
    fn user_option(
        &self,
        picker: UserPicker,
        id: Option<i64>,
        text: &str,
        cx: &mut Context<Self>,
    ) -> gpui::Stateful<Div> {
        let selected = self.picker_state(picker).1 == id;
        let option_id = ElementId::from(gpui::SharedString::from(format!(
            "{}-{}",
            picker.id(),
            id.map_or_else(|| "all".to_string(), |id| id.to_string())
        )));
        gpui::div()
            .id(option_id)
            .cursor_pointer()
            .px_2()
            .py_1()
            .text_size(px(12.))
            .text_color(if selected {
                cx.theme().foreground
            } else {
                cx.theme().muted_foreground
            })
            .when(selected, |this| {
                this.font_weight(gpui::FontWeight::SEMIBOLD)
            })
            .hover(|this| this.bg(cx.theme().accent))
            .child(if selected {
                format!("✓ {text}")
            } else {
                text.to_string()
            })
            .on_click(cx.listener(move |this, _, _, cx| this.pick_user(picker, id, cx)))
    }

    /// The create/edit card: owner (create only), label, expiry day, quota and
    /// the enabled switch.
    fn editor_card(&mut self, cx: &mut Context<Self>) -> Option<Div> {
        let editor = self.editor.as_ref()?;
        let creating = editor.editing.is_none();
        let title = if creating { "新增 Key" } else { "编辑 Key" };
        let saving = editor.saving;
        let label = editor.label.clone();
        let quota = editor.quota.clone();
        let expiry = editor.expiry.clone();
        let enabled = editor.enabled;
        let error = editor.error.clone();

        let mut form = card(cx).gap_3().child(
            gpui::div()
                .font_weight(gpui::FontWeight::MEDIUM)
                .text_color(cx.theme().foreground)
                .child(title),
        );
        if creating {
            form = form.child(
                gpui::div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(field_label("归属用户", cx))
                    .child(self.user_dropdown(UserPicker::Owner, cx)),
            );
        }
        form = form
            .child(editor_row("Label", Input::new(&label), None, cx))
            .when_some(self.route_access_row(cx), |form, row| form.child(row))
            .child(
                gpui::div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(field_label("过期时间", cx))
                    .child(
                        DatePicker::new(&expiry)
                            .placeholder("永不过期")
                            .cleanable(true)
                            .small()
                            .w(px(200.)),
                    )
                    .child(
                        gpui::div()
                            .text_size(px(12.))
                            .text_color(cx.theme().muted_foreground)
                            .child("所选日期 23:59:59（界面时区）"),
                    ),
            )
            .child(editor_row("额度 USD", Input::new(&quota), Some(200.), cx));
        if !creating {
            form = form.child(
                gpui::div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(field_label("状态", cx))
                    .child(
                        Checkbox::new("key-editor-enabled")
                            .label("启用")
                            .checked(enabled)
                            .on_click(cx.listener(|this, checked, _, cx| {
                                if let Some(editor) = &mut this.editor {
                                    editor.enabled = *checked;
                                }
                                cx.notify();
                            })),
                    ),
            );
        }
        if let Some(error) = error {
            form = form.child(
                gpui::div()
                    .text_size(px(12.))
                    .text_color(cx.theme().danger)
                    .child(error),
            );
        }
        Some(
            form.child(
                gpui::div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        Button::new("key-editor-save")
                            .primary()
                            .compact()
                            .label(if saving { "保存中…" } else { "保存" })
                            .disabled(saving)
                            .on_click(cx.listener(|this, _, _, cx| this.save(cx))),
                    )
                    .child(
                        Button::new("key-editor-cancel")
                            .ghost()
                            .compact()
                            .label("取消")
                            .on_click(cx.listener(|this, _, _, cx| this.close_editor(cx))),
                    ),
            ),
        )
    }

    /// The key table: label, owner, full key, status, expiry, quota, created,
    /// last used and the row actions.
    fn key_table(&self, keys: &[&GatewayKeyRow], cx: &mut Context<Self>) -> Div {
        let mut table = gpui::div()
            .flex()
            .flex_col()
            .rounded_md()
            .border_1()
            .border_color(cx.theme().border);
        table = table.child(
            gpui::div()
                .flex()
                .items_center()
                .gap(KEY_TABLE_GAP)
                .px(KEY_TABLE_PADDING)
                .py_2()
                .border_b_1()
                .border_color(cx.theme().border)
                .text_size(px(12.))
                .text_color(cx.theme().muted_foreground)
                .child(gpui::div().w(KEY_LABEL_WIDTH).flex_none().child("Label"))
                .child(gpui::div().w(KEY_OWNER_WIDTH).flex_none().child("归属"))
                .child(gpui::div().w(KEY_COLUMN_WIDTH).flex_none().child("Key"))
                .child(gpui::div().w(KEY_STATUS_WIDTH).flex_none().child("状态"))
                .child(
                    gpui::div()
                        .w(KEY_EXPIRY_WIDTH)
                        .flex_none()
                        .child("过期时间"),
                )
                .child(
                    gpui::div()
                        .w(KEY_QUOTA_WIDTH)
                        .flex_none()
                        .child("已用 / 额度"),
                )
                .child(gpui::div().w(KEY_TIME_WIDTH).flex_none().child("创建时间"))
                .child(gpui::div().w(KEY_TIME_WIDTH).flex_none().child("最后使用"))
                .child(gpui::div().w(KEY_ACTIONS_WIDTH).flex_none().child("操作")),
        );
        for key in keys {
            table = table.child(self.key_row(key, cx));
        }
        table
    }

    fn key_row(&self, key: &GatewayKeyRow, cx: &mut Context<Self>) -> Div {
        let now = Timestamp::now();
        let expired = key.expires_at.is_some_and(|at| at <= now);
        let used_up = key
            .quota_microus
            .is_some_and(|cap| key.spent_microus >= cap);
        let (status_text, status_color) = if key.enabled {
            ("启用", gpui::green())
        } else {
            ("暂停", gpui::red())
        };
        let toggle_label = if key.enabled { "暂停" } else { "启用" };
        let key_id = key.id;
        let enabled = !key.enabled;
        let index = key.id as u64;

        gpui::div()
            .flex()
            .items_center()
            .gap(KEY_TABLE_GAP)
            .px(KEY_TABLE_PADDING)
            .py_2()
            .border_b_1()
            .border_color(cx.theme().border.opacity(0.5))
            .text_size(px(12.))
            .child(
                gpui::div()
                    .w(KEY_LABEL_WIDTH)
                    .flex_none()
                    .text_color(cx.theme().foreground)
                    .child(key.label.clone()),
            )
            .child(
                gpui::div()
                    .w(KEY_OWNER_WIDTH)
                    .flex_none()
                    .text_color(cx.theme().muted_foreground)
                    .child(key.login.clone()),
            )
            .child(
                gpui::div()
                    .w(KEY_COLUMN_WIDTH)
                    .flex_none()
                    .font_family("monospace")
                    .text_size(px(11.))
                    .text_color(cx.theme().muted_foreground)
                    .truncate()
                    .child(key.key.clone()),
            )
            .child(
                gpui::div()
                    .w(KEY_STATUS_WIDTH)
                    .flex_none()
                    .text_color(status_color)
                    .child(status_text),
            )
            .child(
                gpui::div()
                    .w(KEY_EXPIRY_WIDTH)
                    .flex_none()
                    .text_color(if expired {
                        cx.theme().danger
                    } else {
                        cx.theme().muted_foreground
                    })
                    .child(key.expires_at.map_or_else(
                        || "永不过期".to_string(),
                        |at| crate::time::format(at, crate::ui_tz::display_tz(), "%Y-%m-%d"),
                    )),
            )
            .child(
                gpui::div()
                    .w(KEY_QUOTA_WIDTH)
                    .flex_none()
                    .text_color(if used_up {
                        cx.theme().danger
                    } else {
                        cx.theme().muted_foreground
                    })
                    .child(quota_text(key)),
            )
            .child(
                gpui::div()
                    .w(KEY_TIME_WIDTH)
                    .flex_none()
                    .text_color(cx.theme().muted_foreground)
                    .child(display_time(key.created_at)),
            )
            .child(
                gpui::div()
                    .w(KEY_TIME_WIDTH)
                    .flex_none()
                    .text_color(cx.theme().muted_foreground)
                    .child(
                        key.last_used_at
                            .map_or_else(|| "—".to_string(), display_time),
                    ),
            )
            .child(
                gpui::div()
                    .w(KEY_ACTIONS_WIDTH)
                    .flex_none()
                    .flex()
                    .items_center()
                    .gap_1()
                    .child(icon_button(
                        ElementId::NamedInteger("copy-key-btn".into(), index),
                        IconName::Copy,
                        "复制完整 Key",
                        cx.listener(move |this, _, _, cx| this.copy_key(key_id, cx)),
                    ))
                    .child(icon_button(
                        ElementId::NamedInteger("edit-key-btn".into(), index),
                        IconName::Pencil,
                        "编辑",
                        cx.listener(move |this, _, window, cx| this.open_edit(key_id, window, cx)),
                    ))
                    .child(icon_button(
                        ElementId::NamedInteger("toggle-key-btn".into(), index),
                        if key.enabled {
                            IconName::Pause
                        } else {
                            IconName::Play
                        },
                        toggle_label,
                        cx.listener(move |this, _, _, cx| this.toggle_key(key_id, enabled, cx)),
                    )),
            )
    }
}

impl GatewayKeysPage {
    /// Silent reload for tab switches and write follow-ups.
    pub(super) fn reload(&mut self, cx: &mut Context<Self>) {
        self.reload_with_notice(cx, None);
    }

    /// Same load as [`Self::reload`], but toasts the outcome of an explicit
    /// refresh from the tab row. Write follow-ups pass `None` and stay silent.
    fn reload_with_notice(&mut self, cx: &mut Context<Self>, handle: Option<AnyWindowHandle>) {
        begin_load(&mut self.state);
        let call = cx
            .global::<GatewayRuntime>()
            .admin_call(|admin| async move {
                // Both reads happen on the same connection; the owner names and
                // the picker options describe the same snapshot as the rows.
                let keys = admin.gateway_keys(None).await?;
                let users = admin.users().await?;
                let aliases = admin
                    .routes()
                    .await?
                    .into_iter()
                    .map(|route| route.alias)
                    .collect();
                Ok(KeySnapshot {
                    keys,
                    users,
                    aliases,
                })
            });
        cx.spawn(async move |this, cx| {
            let result = call.await;
            this.update(cx, |page, cx| {
                match result {
                    Ok(snapshot) => {
                        page.state = LoadState::Loaded(snapshot);
                        if let Some(handle) = handle {
                            notify_success(handle, cx, "刷新成功");
                        }
                    }
                    Err(error) => {
                        if let Some(handle) = handle {
                            notify_error(handle, cx, format!("刷新失败：{error}"));
                        }
                        page.state = LoadState::Failed(error);
                    }
                };
                cx.notify();
            })
            .ok();
        })
        .detach();
    }
}

impl Render for GatewayKeysPage {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let mut content = gpui::div().flex().flex_col().gap_4();

        if let Some(editor) = self.editor_card(cx) {
            content = content.child(editor);
        }

        match &self.state {
            LoadState::Loading => {
                content = content.child(loading_card(cx));
            }
            LoadState::Failed(error) => {
                content = content.child(error_card(error, cx));
            }
            LoadState::Loaded(snapshot) => {
                let query = self.query.trim();
                let visible: Vec<&GatewayKeyRow> = snapshot
                    .keys
                    .iter()
                    .filter(|key| self.user_filter.is_none_or(|id| key.user_id == id))
                    .filter(|key| query.is_empty() || key.label.contains(query))
                    .collect();
                if snapshot.keys.is_empty() {
                    content =
                        content.child(empty_card("暂无 Key", "点右上角「新增 Key」创建。", cx));
                } else if visible.is_empty() {
                    content =
                        content.child(empty_card("没有匹配的 Key", "换个用户或搜索词试试。", cx));
                } else {
                    content = content.child(self.key_table(&visible, cx));
                }
            }
        }

        // GPUI otherwise remaps horizontal wheel input to vertical scrolling.
        page_frame("", "", cx)
            .restrict_scroll_to_axis()
            .child(content)
    }
}

/// `$spent / $cap`; a key without a cap shows its spend against 不限.
fn quota_text(key: &GatewayKeyRow) -> String {
    let spent = crate::fmt::usd_exact(key.spent_microus);
    match key.quota_microus {
        Some(cap) => format!("{spent} / {}", crate::fmt::usd_exact(cap)),
        None => format!("{spent} / 不限"),
    }
}

fn display_time(at: Timestamp) -> String {
    crate::pages::display_time(at)
}

fn field_label(label: &'static str, cx: &App) -> Div {
    gpui::div()
        .w(px(72.))
        .flex_shrink_0()
        .text_color(cx.theme().muted_foreground)
        .child(label)
}

/// One labeled row of the editor card; `width` sizes the input to its content.
fn editor_row(label: &'static str, input: Input, width: Option<f32>, cx: &App) -> Div {
    let row = gpui::div()
        .flex()
        .items_center()
        .gap_2()
        .child(field_label(label, cx));
    match width {
        Some(width) => row.child(input.w(px(width))),
        None => row.child(gpui::div().flex_1().child(input.w_full())),
    }
}

/// A ghost icon button with a tooltip (copy / edit / pause-play).
fn icon_button(
    id: impl Into<ElementId>,
    icon: IconName,
    tooltip: &'static str,
    on_click: impl Fn(&gpui::ClickEvent, &mut Window, &mut App) + 'static,
) -> Button {
    Button::new(id)
        .icon(Icon::new(icon).small())
        .ghost()
        .compact()
        .tooltip(tooltip)
        .on_click(on_click)
}
