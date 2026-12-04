//! The account cards: add-form, display and edit modes are one card swapping
//! contents — they share [`KEY_CARD_WIDTH`] (an edit card narrower than the
//! card it replaced reads as a layout jump). One display shape: one card per
//! account, whatever the filter. Pure rendering; all behavior lives in
//! `super` (the page impl).

use std::collections::HashMap;
use std::sync::Arc;

use gpui::{
    Anchor, App, AppContext as _, Context, Div, ElementId, Entity, Image, ImageFormat,
    InteractiveElement, IntoElement, ParentElement, Render, SharedString,
    StatefulInteractiveElement, Styled, WeakEntity, Window, img, prelude::FluentBuilder as _, px,
    relative,
};
use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::combobox::{Caret, Combobox};
use gpui_kit::component::input::{Input, InputState, Textarea};
use gpui_kit::component::menu::{DropdownMenu, PopupMenu, PopupMenuItem};
use gpui_kit::component::searchable_list::SearchableListItem;
use gpui_kit::component::{ActiveTheme, Disableable, Icon, Sizable};
use jiff::Timestamp;

use crate::gateway_client::KeyUpdate;
use cardinal_api::catalog::ClientKind;
use cardinal_api::catalog::Dns;
use cardinal_api::catalog::ProbeModel;
use cardinal_api::store::{KeyGroupView, ProviderKeyView};
use cardinal_api::store::{ProviderRow, RestRow};

use super::balance::balance_row;
use super::catalog::{
    AccountLogin, PROTOCOL_CHOICES, PROVIDER_SPECS, ProviderIcon, ProviderSpec, Region,
    ZcodeFamily, ZcodePlan, imported_logo, spec_for, variant_of_row, variants_of,
};
use super::chip::{account_badge, selectable_chip};
use super::groups::{group_chips, group_tags};
use super::kiro_import;
use super::order::DropSide;
use super::quota::{codex_reset_row, quota_row, quota_summary};
use super::trend;
use super::{
    AccountLoginForm, AntigravityImportForm, CredentialMode, FormSource, KeyCardData, KeyEditor,
    KeyForm, KiroImportForm, LoginProgress, ProvidersPage,
};
use crate::app::StatusTip;
use crate::fmt::mask_api_key;
use crate::pages::{LoadState, card};

/// The one width every account card takes — display and edit modes alike.
/// Sized for exactly 4 cards per row in the fixed 1380px window:
/// (1380 − sidebar 220 − page padding 2×24 − 3× gap 20) / 4 = 263.
const KEY_CARD_WIDTH: f32 = 268.;

/// Fixed column widths of the compact account table. The 977px of cells plus
/// eight 12px gaps stay inside the fixed window's ~1112px content area (1380 −
/// sidebar 220 − page padding 48), so no column stretches and long values
/// ellipsize in place.
const LIST_COL_ACCOUNT: f32 = 165.;
const LIST_COL_PROVIDER: f32 = 95.;
const LIST_COL_IDENTITY: f32 = 175.;
const LIST_COL_GROUP: f32 = 105.;
const LIST_COL_CONCURRENCY: f32 = 72.;
const LIST_COL_QUOTA: f32 = 175.;
const LIST_COL_STATUS: f32 = 80.;
const LIST_COL_PROBE: f32 = 70.;
const LIST_COL_ACTION: f32 = 40.;

/// Width of the add-form Provider trigger; the dropdown menu is pinned to it
/// so opening the picker does not stretch across the whole card.
const PROVIDER_PICKER_WIDTH: f32 = 240.;

/// Model rows shown outright on a key card; the rest fold into an
/// 「其他模型 N 个」 hint line.
const KEY_MODEL_ROWS: usize = 2;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct ProviderPickerItem {
    pub(super) source: FormSource,
}

pub(super) fn provider_picker_items() -> Vec<ProviderPickerItem> {
    PROVIDER_SPECS
        .iter()
        .enumerate()
        .map(|(index, _)| ProviderPickerItem {
            source: FormSource::Catalog(index),
        })
        .chain(std::iter::once(ProviderPickerItem {
            source: FormSource::Custom {
                protocol: PROTOCOL_CHOICES[0],
            },
        }))
        .collect()
}

pub(super) fn provider_picker_selection(source: FormSource) -> FormSource {
    match source {
        FormSource::Catalog(index) => FormSource::Catalog(index),
        FormSource::Custom { .. } => FormSource::Custom {
            protocol: PROTOCOL_CHOICES[0],
        },
    }
}

impl SearchableListItem for ProviderPickerItem {
    type Value = FormSource;

    fn title(&self) -> SharedString {
        match self.source {
            FormSource::Catalog(index) => PROVIDER_SPECS[index].display.into(),
            FormSource::Custom { .. } => "自定义".into(),
        }
    }

    fn value(&self) -> &Self::Value {
        &self.source
    }

    fn render(&self, _: &mut Window, cx: &mut App) -> impl IntoElement {
        provider_picker_item(self, 16., cx)
    }
}

fn provider_picker_item(item: &ProviderPickerItem, height: f32, cx: &App) -> Div {
    let icon = match item.source {
        FormSource::Catalog(index) => provider_icon(&PROVIDER_SPECS[index], height, cx),
        FormSource::Custom { .. } => letter_tile("自", height, cx),
    };
    gpui::div()
        .flex()
        .items_center()
        .gap_2()
        .child(icon)
        .child(item.title())
}

impl ProvidersPage {
    /// The add-key form card: provider picker (catalog), label, credential,
    /// concurrency cap.
    pub(super) fn key_form_card(&self, form: &KeyForm, cx: &mut Context<Self>) -> Div {
        let catalog_spec = match form.source {
            FormSource::Catalog(index) => Some(&PROVIDER_SPECS[index]),
            FormSource::Custom { .. } => None,
        };
        let is_kiro = form.source.is_kiro();
        let is_antigravity = form
            .source
            .spec()
            .is_some_and(|spec| spec.name == "antigravity");
        // The vendor whose credential is normally a console login: it offers
        // both, so the picker shows either way.
        // Codex and ZCode accounts have no pasted-key alternative, so neither
        // shows the picker.
        let offers_login = form.source.is_account_login()
            && !matches!(
                form.source.account_login(),
                Some(AccountLogin::OpenaiDevice | AccountLogin::ZcodeBrowser)
            );
        // ... and this form picked it, so its one write is the device flow.
        let account_login = form.uses_account_login();
        // Only a pasted credential can be probed or whitelisted while adding:
        // Kiro parses its import locally and a login has no key to probe.
        let has_pasted_key = !is_kiro && !account_login && !is_antigravity;
        card(cx)
            .child(
                gpui::div()
                    .font_weight(gpui::FontWeight::MEDIUM)
                    .text_color(cx.theme().foreground)
                    .child("添加账号"),
            )
            .child(
                gpui::div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(field_label("Provider", cx))
                    .child(
                        Combobox::new(&form.provider_picker)
                            .placeholder("选择 Provider")
                            .search_placeholder("搜索 Provider")
                            .menu_width(px(PROVIDER_PICKER_WIDTH))
                            .disabled(form.saving)
                            .render_trigger(|trigger, _, cx| {
                                let selected = trigger.selection().first().map(|(_, item)| item);
                                gpui::div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .w_full()
                                    .when_some(selected, |this, item| {
                                        this.child(provider_picker_item(item, 16., cx))
                                    })
                                    .when(selected.is_none(), |this| {
                                        this.text_color(cx.theme().muted_foreground)
                                            .child("选择 Provider")
                                    })
                                    .child(Caret::new(trigger.size()))
                                    .into_any_element()
                            })
                            .w(px(PROVIDER_PICKER_WIDTH)),
                    ),
            )
            // 自定义 provider：协议/DNS 单选 + base_url；label 兼作 provider 名。
            .when_some(
                match form.source {
                    FormSource::Custom { protocol } => Some(protocol),
                    FormSource::Catalog(_) => None,
                },
                |this, current| {
                    this.child(
                        gpui::div()
                            .flex()
                            .items_center()
                            .flex_wrap()
                            .gap_1()
                            .child(field_label("协议", cx))
                            .children(PROTOCOL_CHOICES.iter().enumerate().map(
                                |(index, choice)| {
                                    let choice = *choice;
                                    selectable_chip(
                                        choice.display.to_string(),
                                        choice == current,
                                        ElementId::from(("key-form-protocol", index)),
                                        cx,
                                    )
                                    .on_click(cx.listener(
                                        move |this, _, window, cx| {
                                            if this
                                                .key_form
                                                .as_ref()
                                                .is_some_and(|form| !form.saving)
                                            {
                                                this.select_form_provider(
                                                    FormSource::Custom { protocol: choice },
                                                    window,
                                                    cx,
                                                );
                                            }
                                        },
                                    ))
                                },
                            )),
                    )
                    .child(editor_field(
                        "Base URL",
                        Input::new(&form.base_url).disabled(form.saving),
                        None,
                        cx,
                    ))
                    .child(
                        gpui::div()
                            .flex()
                            .items_center()
                            .flex_wrap()
                            .gap_1()
                            .child(field_label("DNS 区域", cx))
                            .children(DNS_CHOICES.into_iter().enumerate().map(|(index, dns)| {
                                selectable_chip(
                                    dns_label(dns).to_string(),
                                    dns == form.dns,
                                    ElementId::from(("key-form-dns", index)),
                                    cx,
                                )
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.select_form_dns(dns, cx)
                                }))
                            })),
                    )
                    .child(
                        gpui::div()
                            .text_size(px(12.))
                            .text_color(cx.theme().muted_foreground)
                            .child("Label 同时作为 provider 名（直连前缀 <label>/<model>），不能包含 /"),
                    )
                },
            )
            // 入口变体：区域 chips，以及 kimi/glm 的 Coding Plan chip。
            .when(
                catalog_spec.is_some_and(|spec| variants_of(spec).is_some()),
                |this| {
                    this.child(
                        gpui::div()
                            .flex()
                            .items_center()
                            .flex_wrap()
                            .gap_2()
                            .child(field_label("入口", cx))
                            .children(Region::ALL.map(|region| {
                                let selected = region == form.region;
                                gpui::div()
                                    .id(("key-form-region", region as usize))
                                    .rounded_md()
                                    .border_1()
                                    .px_3()
                                    .py_1()
                                    .cursor_pointer()
                                    .border_color(if selected {
                                        cx.theme().primary
                                    } else {
                                        cx.theme().border
                                    })
                                    .when(selected, |this| this.bg(cx.theme().accent))
                                    .hover(|style| style.bg(cx.theme().secondary_hover))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if let Some(form) = &mut this.key_form
                                            && !form.saving
                                        {
                                            form.region = region;
                                            form.probed_models = None;
                                            form.selected_models.clear();
                                            form.probing = false;
                                        }
                                        cx.notify();
                                    }))
                                    .child(
                                        gpui::div()
                                            .text_color(cx.theme().foreground)
                                            .child(region.label()),
                                    )
                            }))
                            .when(
                                catalog_spec.is_some_and(|spec| spec.name != "workbuddy"),
                                |this| {
                                    this.child({
                                let selected = form.coding_plan;
                                gpui::div()
                                    .id("key-form-coding-plan")
                                    .rounded_md()
                                    .border_1()
                                    .px_3()
                                    .py_1()
                                    .cursor_pointer()
                                    .border_color(if selected {
                                        cx.theme().primary
                                    } else {
                                        cx.theme().border
                                    })
                                    .when(selected, |this| this.bg(cx.theme().accent))
                                    .hover(|style| style.bg(cx.theme().secondary_hover))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if let Some(form) = &mut this.key_form
                                            && !form.saving
                                        {
                                            form.coding_plan = !form.coding_plan;
                                            form.probed_models = None;
                                            form.selected_models.clear();
                                            form.probing = false;
                                        }
                                        cx.notify();
                                    }))
                                    .child(
                                        gpui::div()
                                            .text_color(cx.theme().foreground)
                                            .child("Coding Plan"),
                                    )
                                    })
                                },
                            ),
                    )
                },
            )
            // ZCode's login channel and purchased plan are two independent
            // choices; together they pick the provider row written on login.
            .when(
                catalog_spec.is_some_and(|spec| spec.login == Some(AccountLogin::ZcodeBrowser)),
                |this| {
                    this.child(
                        gpui::div()
                            .flex()
                            .items_center()
                            .flex_wrap()
                            .gap_2()
                            .child(field_label("登录渠道", cx))
                            .children(ZcodeFamily::ALL.into_iter().enumerate().map(
                                |(index, family)| {
                                    selectable_chip(
                                        family.label().to_owned(),
                                        family == form.zcode_family,
                                        ElementId::from(("key-form-zcode-family", index)),
                                        cx,
                                    )
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.select_zcode_family(family, cx)
                                    }))
                                },
                            )),
                    )
                    .child(
                        gpui::div()
                            .flex()
                            .items_center()
                            .flex_wrap()
                            .gap_2()
                            .child(field_label("套餐", cx))
                            .children(ZcodePlan::ALL.into_iter().enumerate().map(|(index, plan)| {
                                selectable_chip(
                                    plan.label().to_owned(),
                                    plan == form.zcode_plan,
                                    ElementId::from(("key-form-zcode-plan", index)),
                                    cx,
                                )
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.select_zcode_plan(plan, cx)
                                }))
                            })),
                    )
                    .when(form.zcode_plan == ZcodePlan::Start, |this| {
                        this.child(
                            gpui::div()
                                .text_size(px(12.))
                                .text_color(cx.theme().muted_foreground)
                                .child("Start Plan 暂未开放：需真实账号 bare-JWT 探测通过后才启用，当前 provider 行保持禁用"),
                        )
                    })
                },
            )
            .when(is_kiro, |this| match form.kiro_import.as_ref() {
                    Some(import) => this.child(self.kiro_import_fields(
                        import,
                        &form.max_concurrency,
                        form.saving,
                        cx,
                    )),
                    None => this,
                })
            .when(is_antigravity, |this| match form.antigravity_import.as_ref() {
                Some(import) => this.child(self.antigravity_import_fields(
                    import,
                    &form.label,
                    &form.max_concurrency,
                    form.saving,
                    cx,
                )),
                None => this,
            })
            // An account-login vendor (OpenCode Go, Cursor) takes two kinds of
            // credential: a dropdown picks the account login (default) or a
            // pasted API key.
            .when(offers_login, |this| {
                this.child(credential_mode_field(form, cx.weak_entity(), cx))
            })
            // The login block owns the URL (and code), and the session's
            // progress; the API-key field below replaces it in the other mode.
            .when(account_login, |this| {
                this.when_some(form.login.as_ref(), |this, login| {
                    this.child(self.account_login_fields(login, cx))
                })
            })
            .when(!is_kiro && !is_antigravity, |this| {
                this.child(editor_field(
                    "Label",
                    Input::new(&form.label).disabled(form.saving),
                    Some(240.),
                    cx,
                ))
                .when(!account_login, |this| {
                    this.child(editor_field(
                        "API Key",
                        Input::new(&form.api_key).disabled(form.saving),
                        None,
                        cx,
                    ))
                })
                .child(editor_field(
                    "并发上限",
                    Input::new(&form.max_concurrency).disabled(form.saving),
                    Some(96.),
                    cx,
                ))
            })
            // Proxy credentials are input only; the gateway never returns the
            // URL, so the form only ever holds what the operator typed now.
            .child(editor_field(
                "代理",
                Input::new(&form.proxy_url).disabled(form.saving),
                None,
                cx,
            ))
            // 普通供应商才显示模型探测；Kiro 导入必须保持纯本地解析，登录账号无 key 可探测。
            .when(has_pasted_key, |this| {
                this.child(
                    gpui::div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(field_label("模型", cx))
                        .child(
                            Button::new("key-form-probe")
                                .label(if form.probing {
                                    "获取中…"
                                } else {
                                    "获取模型"
                                })
                                .outline()
                                .compact()
                                .loading(form.probing)
                                .disabled(form.probing || form.saving)
                                .on_click(cx.listener(|this, _, _, cx| this.probe_form_models(cx))),
                        )
                        .child(
                            gpui::div()
                                .text_size(px(12.))
                                .text_color(cx.theme().muted_foreground)
                                .child("不选 = 全部模型"),
                        ),
                )
            })
            .when(has_pasted_key, |this| {
                this.when(form.probed_models.is_some(), |this| {
                    this.child(model_filter_box(&form.model_filter))
                })
            })
            .when(has_pasted_key, |this| {
                this.when_some(form.probed_models.as_ref(), |this, models| {
                    let listed: Vec<&str> = models.iter().map(|model| model.id.as_str()).collect();
                    let needle = model_needle(&form.model_filter, cx);
                    let orphans = form
                        .selected_models
                        .iter()
                        .filter(|id| !listed.contains(&id.as_str()))
                        .filter(|id| model_matches(id, needle.as_ref()));
                    let visible = models
                        .iter()
                        .filter(|model| model_matches(&model.id, needle.as_ref()));
                    // Both chip lists are lazy; settle 「matched nothing」 before
                    // they are consumed so the picker can say so.
                    let any_match = models
                        .iter()
                        .map(|model| model.id.as_str())
                        .chain(form.selected_models.iter().map(String::as_str))
                        .any(|id| model_matches(id, needle.as_ref()));
                    this.child(
                        gpui::div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_1()
                            .when(!any_match, |this| {
                                this.child(
                                    gpui::div()
                                        .text_size(px(12.))
                                        .text_color(cx.theme().muted_foreground)
                                        .child("没有匹配的模型"),
                                )
                            })
                            .children(visible.map(|model| {
                                let model_id = model.id.clone();
                                let selected = form.selected_models.contains(&model.id);
                                model_chip(
                                    model,
                                    selected,
                                    ElementId::from(gpui::SharedString::from(format!(
                                        "key-form-model-{model_id}"
                                    ))),
                                    cx,
                                )
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        this.toggle_form_model(model_id.clone(), cx)
                                    },
                                ))
                            }))
                            .children(orphans.map(|model_id| {
                                // Selected but absent from the probe list — keep it visible and
                                // removable so a whitelist can never hide its own entries.
                                let model_id = model_id.clone();
                                orphan_chip(
                                    &model_id,
                                    ElementId::from(gpui::SharedString::from(format!(
                                        "key-form-orphan-{model_id}"
                                    ))),
                                    cx,
                                )
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        this.toggle_form_model(model_id.clone(), cx)
                                    },
                                ))
                            })),
                    )
                })
            })
            .when_some(form.error.as_ref(), |this, error| {
                this.child(inline_error(error, cx))
            })
            .child(
                gpui::div()
                    .flex()
                    .justify_end()
                    .gap_2()
                    .child(
                        Button::new("key-form-cancel")
                            .label("取消")
                            .outline()
                            .compact()
                            .disabled(form.saving)
                            .on_click(cx.listener(|this, _, _, cx| {
                                if this.key_form.as_ref().is_some_and(|form| !form.saving) {
                                    this.key_form = None;
                                    cx.notify();
                                }
                            })),
                    )
                    .child(
                        Button::new("key-form-save")
                            .label(save_label(form))
                            .primary()
                            .compact()
                            // A waiting login keeps the form locked but is not a
                            // running request: no spinner for minutes on end.
                            .loading(form.saving && !login_waiting(form))
                            .disabled(form.saving)
                            .on_click(cx.listener(|this, _, window, cx| this.save_key(window, cx))),
                    ),
            )
    }

    /// The account login block: what the vendor asks of the user while a
    /// session waits, and what went wrong when one fails. Nothing here is
    /// editable — the gateway owns the session and the credential.
    fn account_login_fields(&self, login: &AccountLoginForm, cx: &mut Context<Self>) -> Div {
        let (intro, waiting_hint) = match login.kind {
            AccountLogin::OpencodeDevice => (
                "浏览器里授权 OpenCode 账号；有 API key 也可以在上方切换为填写 key",
                "已自动打开浏览器，完成授权即可（若没打开请点上面的链接，验证码已预填）",
            ),
            AccountLogin::OpenaiDevice => (
                "浏览器里授权 ChatGPT 账号（Codex 订阅，仅支持流式请求）",
                "已自动打开浏览器，请在页面输入上面的验证码完成授权（若没打开请点上面的链接）",
            ),
            AccountLogin::CursorBrowser => (
                "浏览器里登录 Cursor 账号；有 API key 也可以在上方切换为填写 key",
                "已自动打开浏览器，登录 Cursor 后回到这里即可（若没打开请点上面的链接）",
            ),
            AccountLogin::WorkbuddyBrowser => (
                "浏览器里登录 WorkBuddy 账号",
                "已自动打开浏览器，登录 WorkBuddy 后回到这里即可（若没打开请点上面的链接）",
            ),
            AccountLogin::ZcodeBrowser => (
                "浏览器里登录 ZCode 账号；家族与套餐决定使用哪个供应商，团队需再选择组织/项目",
                "已自动打开浏览器，完成 ZCode 登录后回到这里即可（若没打开请点上面的链接）",
            ),
        };
        let mut fields = gpui::div().flex().flex_col().gap_2().child(
            gpui::div()
                .text_size(px(12.))
                .text_color(cx.theme().muted_foreground)
                .child(intro),
        );
        match &login.progress {
            LoginProgress::Idle => {}
            LoginProgress::Waiting {
                user_code,
                verification_url,
                started,
                expires_in,
                ..
            } => {
                if let Some(user_code) = user_code {
                    let code = user_code.clone();
                    fields = fields.child(
                        gpui::div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(field_label("验证码", cx))
                            .child(
                                gpui::div()
                                    .font_weight(gpui::FontWeight::MEDIUM)
                                    .text_size(px(16.))
                                    .text_color(cx.theme().foreground)
                                    .child(user_code.clone()),
                            )
                            .child(
                                Button::new("account-login-copy-code")
                                    .icon(Icon::new(IconName::Copy).small())
                                    .ghost()
                                    .compact()
                                    .on_click(cx.listener(move |_, _, _, cx| {
                                        cx.write_to_clipboard(gpui::ClipboardItem::new_string(
                                            code.clone(),
                                        ));
                                    })),
                            ),
                    );
                }
                let url = verification_url.clone();
                let open_url = verification_url.clone();
                fields = fields.child(
                    gpui::div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(field_label("链接", cx))
                        .child(
                            gpui::div()
                                .id("account-login-url")
                                .cursor_pointer()
                                .text_color(cx.theme().primary)
                                .child(verification_url.clone())
                                .on_click(cx.listener(move |_, _, _, cx| {
                                    cx.open_url(&open_url);
                                })),
                        )
                        .child(
                            Button::new("account-login-copy-url")
                                .icon(Icon::new(IconName::Copy).small())
                                .ghost()
                                .compact()
                                .on_click(cx.listener(move |_, _, _, cx| {
                                    cx.write_to_clipboard(gpui::ClipboardItem::new_string(
                                        url.clone(),
                                    ));
                                })),
                        ),
                );
                let elapsed = started.elapsed().as_secs();
                if !login.zcode_candidates.is_empty() {
                    fields = fields.child(
                        gpui::div()
                            .flex()
                            .items_center()
                            .flex_wrap()
                            .gap_2()
                            .child(field_label("团队候选", cx))
                            .children(login.zcode_candidates.iter().enumerate().map(
                                |(index, candidate)| {
                                    let chosen =
                                        login.zcode_selection.as_ref().is_some_and(|selection| {
                                            selection.organization_id == candidate.organization_id
                                                && selection.project_id == candidate.project_id
                                        });
                                    selectable_chip(
                                        format!(
                                            "{}/{}",
                                            candidate
                                                .organization_name
                                                .as_deref()
                                                .unwrap_or(candidate.organization_id.as_str()),
                                            candidate
                                                .project_name
                                                .as_deref()
                                                .unwrap_or(candidate.project_id.as_str()),
                                        ),
                                        chosen,
                                        ElementId::from(("zcode-team-candidate", index)),
                                        cx,
                                    )
                                    .on_click(cx.listener(
                                        move |this, _, _, cx| {
                                            this.select_zcode_candidate(index, cx)
                                        },
                                    ))
                                },
                            ))
                            .when(login.zcode_selection.is_some(), |this| {
                                this.child(
                                    gpui::div()
                                        .text_size(px(12.))
                                        .text_color(cx.theme().muted_foreground)
                                        .child("已提交团队选择，等待授权完成"),
                                )
                            }),
                    );
                }
                fields = fields.child(
                    gpui::div()
                        .flex()
                        .items_center()
                        .gap_3()
                        .child(
                            gpui::div()
                                .text_size(px(12.))
                                .text_color(cx.theme().muted_foreground)
                                .child(format!(
                                    "{waiting_hint} · 已等待 {elapsed} 秒 · 有效期 {} 分钟",
                                    expires_in / 60
                                )),
                        )
                        .child(
                            Button::new("account-login-cancel")
                                .label("取消")
                                .outline()
                                .compact()
                                .on_click(
                                    cx.listener(|this, _, _, cx| this.cancel_account_login(cx)),
                                ),
                        ),
                );
            }
            LoginProgress::Failed(message) => {
                fields = fields.child(inline_error(message, cx));
            }
        }
        fields
    }

    fn kiro_import_fields(
        &self,
        import: &KiroImportForm,
        max_concurrency: &Entity<InputState>,
        saving: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        let (existing_keys, groups): (&[KeyCardData], &[KeyGroupView]) = match &self.state {
            LoadState::Loaded(data) => (&data.keys, &data.groups),
            LoadState::Loading | LoadState::Failed(_) => (&[], &[]),
        };
        let mut fields = gpui::div().flex().flex_col().gap_2();
        fields = fields.child(
            gpui::div()
                .flex()
                .items_center()
                .gap_2()
                .child(field_label("Provider", cx))
                .child(
                    gpui::div()
                        .w(px(240.))
                        .text_color(cx.theme().muted_foreground)
                        .child(import.provider_name.read(cx).value().to_string()),
                ),
        );
        fields = fields.child(editor_field(
            "Label",
            Input::new(&import.key_label).disabled(saving),
            Some(240.),
            cx,
        ));
        fields = fields.child(editor_field(
            "并发上限",
            Input::new(max_concurrency).disabled(saving),
            Some(96.),
            cx,
        ));
        fields = fields
            .child(
                gpui::div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(field_label("分组", cx))
                    .child(
                        gpui::div()
                            .text_size(px(12.))
                            .text_color(cx.theme().muted_foreground)
                            .child("不选 = 不属于任何分组"),
                    ),
            )
            .child(group_chips(
                &import.selected_groups,
                groups,
                "kiro-import-group",
                ProvidersPage::toggle_import_group,
                cx,
            ));
        fields = fields.child(
            gpui::div()
                .flex()
                .items_start()
                .gap_2()
                .child(field_label("JSON", cx))
                .child(
                    gpui::div()
                        .flex_1()
                        .child(Textarea::new(&import.raw_json).h(px(180.)).disabled(saving)),
                ),
        );
        fields = fields.child(
            gpui::div()
                .flex()
                .items_center()
                .gap_2()
                .child(field_label("解析", cx))
                .child(
                    Button::new("kiro-parse")
                        .label("解析 JSON")
                        .outline()
                        .compact()
                        .disabled(saving)
                        .on_click(
                            cx.listener(|this, _, window, cx| this.parse_kiro_import(window, cx)),
                        ),
                )
                .child(
                    gpui::div()
                        .text_size(px(12.))
                        .text_color(cx.theme().muted_foreground)
                        .child("解析失败不会发起网络请求"),
                ),
        );
        if let Some(parsed) = &import.parsed {
            let count = parsed.account_count();
            if count > 1 {
                // A batch: the label field is a prefix; preview the numbering
                // against every loaded key label (render-time, nothing cached).
                let prefix = import.key_label.read(cx).value();
                let prefix = prefix.trim();
                let preview = if prefix.is_empty() {
                    format!("将导入 {count} 个账号（请填写 label 前缀）")
                } else {
                    let existing = existing_keys.iter().map(|card| card.key.label.as_str());
                    match kiro_import::label_span(prefix, existing, count) {
                        Some((first, last)) => format!("将导入 {count} 个账号：{first} … {last}"),
                        None => format!("将导入 {count} 个账号"),
                    }
                };
                fields = fields.child(
                    gpui::div()
                        .text_size(px(12.))
                        .text_color(cx.theme().muted_foreground)
                        .child(preview),
                );
            } else {
                fields = fields.children(parsed.summaries().map(|summary| {
                    gpui::div()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .p_2()
                        .border_1()
                        .border_color(cx.theme().border)
                        .child(format!(
                            "region {} · API region {} · expires_at {}",
                            summary.region, summary.api_region, summary.expires_at
                        ))
                        .child(format!(
                            "endpoint {} · profile ARN {}",
                            super::catalog::kiro_endpoint(summary.api_region),
                            if summary.has_profile_arn {
                                "存在"
                            } else {
                                "缺失"
                            }
                        ))
                }));
            }
        }
        if let Some(progress) = import.progress.as_ref().filter(|_| !saving) {
            let failed = progress.failures.len();
            fields = fields.child(
                gpui::div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(format!(
                        "导入完成：成功 {}，失败 {failed}",
                        progress.total - failed
                    ))
                    .children(
                        progress
                            .failures
                            .iter()
                            .map(|(label, error)| inline_error(&format!("{label}: {error}"), cx)),
                    ),
            );
        }
        fields
    }

    fn antigravity_import_fields(
        &self,
        import: &AntigravityImportForm,
        label: &Entity<InputState>,
        max_concurrency: &Entity<InputState>,
        saving: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        let groups: &[KeyGroupView] = match &self.state {
            LoadState::Loaded(data) => data.groups.as_slice(),
            _ => &[],
        };
        gpui::div()
            .flex()
            .flex_col()
            .gap_2()
            .child(editor_field(
                "Label",
                Input::new(label).disabled(saving),
                Some(240.),
                cx,
            ))
            .child(
                gpui::div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(field_label("客户端", cx))
                    .children(
                        [ClientKind::Personal, ClientKind::Business]
                            .into_iter()
                            .map(|kind| {
                                selectable_chip(
                                    match kind {
                                        ClientKind::Personal => "个人",
                                        ClientKind::Business => "企业",
                                    }
                                    .to_string(),
                                    import.client_kind == kind,
                                    ElementId::from(("antigravity-client-kind", kind as usize)),
                                    cx,
                                )
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        if let Some(form) = &mut this.key_form
                                            && let Some(import) = &mut form.antigravity_import
                                        {
                                            import.client_kind = kind;
                                        }
                                        cx.notify();
                                    },
                                ))
                            }),
                    ),
            )
            .child(editor_field(
                "并发上限",
                Input::new(max_concurrency).disabled(saving),
                Some(96.),
                cx,
            ))
            .child(group_chips(
                &import.selected_groups,
                groups,
                "antigravity-import-group",
                ProvidersPage::toggle_antigravity_group,
                cx,
            ))
            .child(
                gpui::div()
                    .flex()
                    .items_start()
                    .gap_2()
                    .child(field_label("Refresh Token", cx))
                    .child(
                        gpui::div().flex_1().child(
                            Textarea::new(&import.refresh_token)
                                .h(px(100.))
                                .disabled(saving),
                        ),
                    ),
            )
            .child(
                gpui::div()
                    .text_size(px(12.))
                    .text_color(cx.theme().muted_foreground)
                    .child("仅保存到服务端，界面不会显示 access token、project 或代理内容"),
            )
    }

    /// One per-account key card: provider logo + label header, quota meters,
    /// model rows, status tags and row actions. `rests` are the key's active
    /// cooldowns (health info): one tag per row with a shared clear action.
    /// With [`CardDrag::Enabled`] the card is both a drag source (only from the
    /// grip dots in its top-left corner, so the card body keeps its own
    /// clicks) and a drop target — dropping on the left/right half of another
    /// card inserts before/after it. [`CardDrag::Disabled`] renders the very
    /// same card with no drag wiring at all.
    pub(super) fn key_card(
        &self,
        card_data: &KeyCardData,
        rests: &[RestRow],
        groups: &[KeyGroupView],
        now: Timestamp,
        drag: CardDrag,
        cx: &mut Context<Self>,
    ) -> Div {
        let provider = &card_data.provider;
        let key = &card_data.key;
        if let Some(editor) = self
            .key_editor
            .as_ref()
            .filter(|editor| editor.key_id == key.id)
        {
            return self.key_editor_card(editor, card_data, groups, cx);
        }
        let key_id = key.id;
        let provider_id = provider.id;
        let archived = key.archived_at.is_some();
        let spec = spec_for(&provider.name);
        let rests = live_rests(rests, now);
        let base = card(cx)
            .w(px(KEY_CARD_WIDTH))
            // Half the shared card's bottom padding: the footer spacer below
            // the model rows already holds the card's bottom edge off them.
            .pb_0()
            .pt_3()
            .when(!key.enabled || !provider.enabled, |this| this.opacity(0.6));
        // Drag visuals exist only while a drag is actually active (gpui-fast is
        // retained-mode: gating on `has_active_drag` also clears a stale
        // leftover). Both are derived from the page's single drag state, so
        // exactly one card is faded and exactly one insert line shows.
        let (dim_source, insert_side) = match (drag, &self.drag) {
            (CardDrag::Enabled, Some(state)) if cx.has_active_drag() => (
                state.dragged == key_id,
                match state.target {
                    Some((target, side)) if target == key_id && state.dragged != key_id => {
                        Some(side)
                    }
                    _ => None,
                },
            ),
            _ => (false, None),
        };
        let (surface, grip) = match drag {
            CardDrag::Disabled => (base, None),
            CardDrag::Enabled => {
                let weak_move = cx.weak_entity();
                let weak_drop = cx.weak_entity();
                let weak_grip = cx.weak_entity();
                let surface = base
                    .group("key-card")
                    .on_drag_move::<DraggedKey>(move |event, _window, cx| {
                        // The drag *origin* card's move listener fires wherever
                        // the pointer is ("as long as the drag started on this
                        // element"); only a card whose bounds actually contain
                        // the pointer may claim target status.
                        if !event.bounds.contains(&event.event.position) {
                            return;
                        }
                        // The card to the right of the halfway line lands after
                        // this one; the left half lands before it.
                        let side = if event.event.position.x >= event.bounds.center().x {
                            DropSide::After
                        } else {
                            DropSide::Before
                        };
                        weak_move
                            .update(cx, |this, cx| this.aim_card_drop(key_id, side, cx))
                            .ok();
                    })
                    .on_drop::<DraggedKey>(move |dropped, _window, cx| {
                        weak_drop
                            .update(cx, |this, cx| this.finish_card_drop(dropped.id, cx))
                            .ok();
                    })
                    .relative()
                    .when_some(insert_side, |this, side| {
                        // 2px accent line in the gap on the side the dragged
                        // card would land on (left = before, right = after).
                        let line = gpui::div()
                            .absolute()
                            .top_0()
                            .bottom_0()
                            .w(px(2.))
                            .bg(cx.theme().primary);
                        let line = match side {
                            DropSide::Before => line.left(px(-11.)),
                            DropSide::After => line.right(px(-11.)),
                        };
                        this.child(line)
                    })
                    .when(dim_source, |this| this.opacity(0.4));
                // The grip sits in the card's left padding, aligned with the
                // header logo (whose position never shifts) and hidden until
                // the card is hovered: the only grab surface on the card.
                let grip = gpui::div()
                    .id(("key-grip", key_id as u64))
                    .absolute()
                    .top(px(14.))
                    .left(px(3.5))
                    .w(px(12.))
                    .p_1()
                    .opacity(0.)
                    .group_hover("key-card", |this| this.opacity(0.5))
                    .cursor_grab()
                    .on_drag(
                        DraggedKey { id: key_id },
                        move |_dragged, _offset, _window, cx| {
                            // The label is read once, when the drag starts: the
                            // ghost needs text, but cloning it per card on every
                            // render would be a copy the drag rarely needs.
                            let label = weak_grip
                                .update(cx, |this, cx| {
                                    this.start_card_drag(provider_id, key_id, cx)
                                })
                                .unwrap_or_default();
                            cx.new(|_| DragGhost { label })
                        },
                    )
                    .flex()
                    .flex_col()
                    .gap(px(3.))
                    .children((0..3).map(|_| {
                        gpui::div()
                            .w(px(2.))
                            .h(px(2.))
                            .rounded_full()
                            .bg(cx.theme().muted_foreground)
                            .opacity(0.5)
                    }));
                (surface, Some(grip))
            }
        };
        surface
            // Header: provider icon, key label, probe age and the ⋯ menu
            // holding enable/edit/archive/delete.
            .child(
                gpui::div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(provider_icon_for(provider, spec, 18., cx))
                    .child(
                        gpui::div()
                            .flex_1()
                            .overflow_hidden()
                            .font_weight(gpui::FontWeight::MEDIUM)
                            .text_color(cx.theme().foreground)
                            .child(key.label.clone()),
                    )
                    // Concurrency is the account's, not the model's: the card
                    // carries it once, right after the label, however many
                    // models the account serves.
                    .child(concurrency_tag(key, cx))
                    .when(archived, |this| this.child(account_badge("已归档", cx)))
                    // The quota reading's probe age lives on the title row
                    // (配额 header row removed — the card is one row shorter).
                    // A single-key probe in flight replaces it with a live hint.
                    .when(self.refreshing_keys.contains(&key_id), |this| {
                        this.child(
                            gpui::div()
                                .text_size(px(11.))
                                .text_color(cx.theme().muted_foreground)
                                .child("刷新中…"),
                        )
                    })
                    .when_some(
                        card_data
                            .quota
                            .as_ref()
                            .filter(|_| !self.refreshing_keys.contains(&key_id)),
                        |this, quota| this.child(probe_age_label(quota.probed_at, cx)),
                    )
                    .child(key_menu_button(provider, key, cx.weak_entity())),
            )
            // Credential row: an account key has no key to preview, so the card
            // names the login that maintains it and the account it belongs to,
            // followed by the plan the vendor's quota probe reported.
            .when_some(
                account_row(
                    key,
                    self.revealed_accounts.contains(&key_id),
                    account_plan(
                        key,
                        card_data
                            .quota
                            .as_ref()
                            .and_then(|quota| quota.plan.as_deref()),
                    ),
                    cx,
                ),
                |this, row| this.child(row),
            )
            // Tag row: the groups this account belongs to (derived from
            // `groups` at render time), then the variant markers (kimi/glm
            // only): 区域 (国内/国际) + Coding Plan — the variant decides the
            // anthropic capability, so the card says which entry it sits on.
            // Display-only; wraps when long; no row when there is no tag.
            .when_some(
                tag_row(key_id, provider, groups, key.proxy_configured, cx),
                |this, row| this.child(row),
            )
            // Quota: one meter per probed window, and/or a balance line. A key
            // without a reading (unknown vendor, probe never succeeded) renders
            // neither — the section collapses and the card shrinks.
            .when_some(card_data.quota.as_ref(), |this, quota| {
                let mut this = this;
                if !quota.windows.is_empty() {
                    this = this.child(quota_row(&quota.windows, quota.probed_at, cx));
                }
                if let Some(balance) = &quota.balance {
                    this = this.child(balance_row(balance, quota.probed_at, cx));
                }
                // A Codex subscription date is one short line, not a meter:
                // render it only when the probe actually reported one, and let
                // the text keep its own width instead of spanning the card.
                if let Some(active_until) = quota.active_until {
                    let expiry = trend::display_datetime(active_until)
                        .strftime("%Y-%m-%d %H:%M")
                        .to_string();
                    this = this.child(
                        gpui::div().flex().justify_start().child(
                            gpui::div()
                                .flex_none()
                                .whitespace_nowrap()
                                .text_size(px(11.))
                                .text_color(cx.theme().muted_foreground)
                                .child(format!("订阅有效至 {expiry}")),
                        ),
                    );
                }
                if key.auth_kind == "openai_oauth" {
                    let summary = quota
                        .codex_resets
                        .as_ref()
                        .filter(|summary| summary.available_count > 0);
                    let retry_available = self.codex_reset_retry_available(provider_id, key_id);
                    let details_retry_available = self.codex_reset_details_retry_available(key_id);
                    let callback_label = key.label.clone();
                    if super::quota::codex_reset_row_visible(
                        summary,
                        retry_available || details_retry_available,
                    ) {
                        this = this.child(codex_reset_row(
                            summary,
                            || {
                                super::quota::codex_reset_action_available(
                                    summary,
                                    retry_available || details_retry_available,
                                )
                                .then(|| {
                                    Button::new(("codex-reset-use", key_id as u64))
                                        .label(if retry_available || details_retry_available {
                                            "重试"
                                        } else {
                                            "使用"
                                        })
                                        .outline()
                                        .compact()
                                        .disabled(self.codex_reset_busy(key_id))
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            if this.codex_reset_retry_available(provider_id, key_id)
                                            {
                                                // A failed consume keeps its request id and
                                                // credit id; retry that same consume operation.
                                                this.retry_codex_reset(provider_id, key_id, cx);
                                            } else if this
                                                .codex_reset_details_retry_available(key_id)
                                            {
                                                // Details failed before confirmation; retry the
                                                // read so the user never consumes a stale credit.
                                                this.confirm_codex_reset(
                                                    provider_id,
                                                    key_id,
                                                    callback_label.clone(),
                                                    window,
                                                    cx,
                                                );
                                            } else {
                                                // The snapshot count is authoritative even when
                                                // its credit details are stale or empty; fetch
                                                // fresh details before selecting a credit.
                                                this.confirm_codex_reset(
                                                    provider_id,
                                                    key_id,
                                                    callback_label.clone(),
                                                    window,
                                                    cx,
                                                );
                                            }
                                        }))
                                })
                            },
                            cx,
                        ));
                    }
                }
                for detail in &quota.details {
                    this = this.child(
                        gpui::div()
                            .text_size(px(12.))
                            .text_color(cx.theme().muted_foreground)
                            .child(detail.clone()),
                    );
                }
                this
            })
            .when_some(
                self.codex_reset_status(key_id)
                    .map(|(status, danger)| (status.to_string(), danger)),
                |this, (status, danger)| {
                    this.child(
                        gpui::div()
                            .text_size(px(11.))
                            .text_color(if danger {
                                cx.theme().danger
                            } else {
                                cx.theme().muted_foreground
                            })
                            .child(status),
                    )
                },
            )
            // Model rows: one line per whitelisted model (see `model_rows`),
            // pinned to the card's bottom. Cards in a grid row share the
            // tallest card's height while the quota meters above vary in row
            // count, so a flex-1 spacer here absorbs the slack — the model
            // block and footer align across sibling cards (same idiom as the
            // footer's clear-button spacer).
            .child(gpui::div().flex_1())
            .child(model_rows(key, cx))
            // Footer: cooldown tags + clear action. Without a cooldown an
            // empty spacer row keeps a grid row's card bottoms even.
            .map(|this| {
                if rests.is_empty() {
                    this.child(gpui::div().pt_1().child(gpui::div().flex_1()))
                } else {
                    this.child(rest_tags(key_id, &rests, now, cx))
                }
            })
            .when_some(grip, |this, grip| this.child(grip))
    }

    /// The compact list form of the account tab: one fixed-width table row per
    /// visible account, in the same global order as the card grid. Editing an
    /// account lifts its existing editor card above the table and leaves that
    /// account's row out, so a 268px vertical form never distorts a row. The
    /// table is read-only: no drag/drop wiring and no write path of its own.
    pub(super) fn key_list(
        &self,
        cards: &[&KeyCardData],
        rests: &HashMap<i64, Vec<RestRow>>,
        groups: &[KeyGroupView],
        now: Timestamp,
        cx: &mut Context<Self>,
    ) -> Div {
        let editing = self.key_editor.as_ref();
        let mut list = gpui::div().flex().flex_col().gap_4();
        if let Some(editor) = editing
            && let Some(&card_data) = cards.iter().find(|card| card.key.id == editor.key_id)
        {
            list = list.child(self.key_editor_card(editor, card_data, groups, cx));
        }
        let mut table = gpui::div().flex().flex_col().child(Self::list_header(cx));
        for &card_data in cards {
            if editing.is_some_and(|editor| editor.key_id == card_data.key.id) {
                continue;
            }
            let card_rests = rests
                .get(&card_data.key.id)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            table = table.child(self.key_list_row(card_data, card_rests, groups, now, cx));
        }
        list.child(table)
    }

    /// One table row. Every cell keeps its column width so all nine columns
    /// align across rows; long values ellipsize instead of widening a column.
    fn key_list_row(
        &self,
        card_data: &KeyCardData,
        rests: &[RestRow],
        groups: &[KeyGroupView],
        now: Timestamp,
        cx: &mut Context<Self>,
    ) -> Div {
        let key = &card_data.key;
        let provider = &card_data.provider;
        let spec = spec_for(&provider.name);
        let live = live_rests(rests, now);
        let plan = account_plan(
            key,
            card_data
                .quota
                .as_ref()
                .and_then(|quota| quota.plan.as_deref()),
        );
        let provider_name = match spec {
            Some(spec) => spec.display.to_string(),
            None => provider.name.clone(),
        };
        let account = gpui::div()
            .flex()
            .items_center()
            .gap_2()
            .child(provider_icon_for(provider, spec, 16., cx))
            .child(
                gpui::div()
                    .flex_1()
                    .min_w_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .font_weight(gpui::FontWeight::MEDIUM)
                    .child(key.label.clone()),
            );
        let mut status = gpui::div().flex().items_center().gap_1().child(
            gpui::div()
                .text_size(px(12.))
                .child(if key.enabled { "启用" } else { "停用" }),
        );
        if key.archived_at.is_some() {
            status = status.child(account_badge("已归档", cx));
        }
        if !live.is_empty() {
            status = status.child(account_badge(format!("冷却 {}", live.len()), cx));
        }
        let identity = account_row(key, self.revealed_accounts.contains(&key.id), plan, cx);
        let probe = card_data
            .quota
            .as_ref()
            .map(|quota| probe_age_label(quota.probed_at, cx));
        let summary = card_data
            .quota
            .as_ref()
            .map(quota_summary)
            .unwrap_or_default();

        gpui::div()
            .flex()
            .items_center()
            .gap_3()
            .py_2()
            .border_b_1()
            .border_color(cx.theme().border)
            .child(Self::list_cell(LIST_COL_ACCOUNT, account))
            .child(Self::list_cell(
                LIST_COL_PROVIDER,
                gpui::div()
                    .min_w_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .text_size(px(12.))
                    .child(provider_name),
            ))
            .child(Self::list_cell(
                LIST_COL_IDENTITY,
                gpui::div().children(identity),
            ))
            .child(Self::list_cell(
                LIST_COL_GROUP,
                gpui::div()
                    .flex()
                    .items_center()
                    .gap_1()
                    .children(group_tags(key.id, groups, cx)),
            ))
            .child(Self::list_cell(
                LIST_COL_CONCURRENCY,
                gpui::div().flex().child(concurrency_tag(key, cx)),
            ))
            .child(Self::list_cell(
                LIST_COL_QUOTA,
                gpui::div()
                    .min_w_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .text_size(px(11.))
                    .text_color(cx.theme().muted_foreground)
                    .child(summary),
            ))
            .child(Self::list_cell(LIST_COL_STATUS, status))
            .child(Self::list_cell(LIST_COL_PROBE, gpui::div().children(probe)))
            .child(Self::list_cell(
                LIST_COL_ACTION,
                key_menu_button(provider, key, cx.weak_entity()),
            ))
    }

    /// The table header: the same fixed widths as the rows, dimmed and ruled
    /// off from the data. The action column has no caption (only the ⋯ menu).
    fn list_header(cx: &App) -> Div {
        let header = |width: f32, label: &'static str| {
            Self::list_cell(
                width,
                gpui::div()
                    .text_size(px(11.))
                    .font_weight(gpui::FontWeight::MEDIUM)
                    .text_color(cx.theme().muted_foreground)
                    .child(label),
            )
        };
        gpui::div()
            .flex()
            .items_center()
            .gap_3()
            .pb_2()
            .border_b_1()
            .border_color(cx.theme().border)
            .child(header(LIST_COL_ACCOUNT, "账号"))
            .child(header(LIST_COL_PROVIDER, "供应商"))
            .child(header(LIST_COL_IDENTITY, "登录身份 / 计划"))
            .child(header(LIST_COL_GROUP, "分组"))
            .child(header(LIST_COL_CONCURRENCY, "并发"))
            .child(header(LIST_COL_QUOTA, "额度摘要"))
            .child(header(LIST_COL_STATUS, "状态"))
            .child(header(LIST_COL_PROBE, "探针时间"))
            .child(header(LIST_COL_ACTION, "操作"))
    }

    /// One fixed-width cell. `overflow_hidden` keeps a long label inside its
    /// column instead of pushing the following columns out of the viewport.
    fn list_cell(width: f32, content: impl IntoElement) -> Div {
        gpui::div()
            .w(px(width))
            .flex_shrink_0()
            .min_w_0()
            .overflow_hidden()
            .child(content)
    }

    /// The card's edit mode: label and model inputs, save/cancel. The
    /// API key itself is read-only (rotate = delete + re-add): masked by default,
    /// with a reveal toggle and a copy button. Its plaintext is fetched when the
    /// editor opens (the list shapes carry none): until that lands, or if it
    /// fails, the row shows a placeholder and the copy button is disabled.
    fn key_editor_card(
        &self,
        editor: &KeyEditor,
        card_data: &KeyCardData,
        groups: &[KeyGroupView],
        cx: &mut Context<Self>,
    ) -> Div {
        // None = the reveal has not landed (loading), or it failed. The editor
        // stays usable for label/models meanwhile.
        let api_key: Option<String> = editor.api_key.clone();
        let copy_key = api_key.clone();
        let masked = api_key.as_deref().map(mask_api_key);
        let eye = if editor.show_key {
            IconName::EyeOff
        } else {
            IconName::Eye
        };
        let key = &card_data.key;
        card(cx)
            .w(px(KEY_CARD_WIDTH))
            .child(
                gpui::div()
                    .font_weight(gpui::FontWeight::MEDIUM)
                    .text_color(cx.theme().foreground)
                    .child("编辑账号"),
            )
            // An account row has no key to reveal: its credential belongs to the
            // login that created it, and is renewed by logging in again.
            .when(key.auth_kind != "static", |this| {
                let hint = match key.auth_kind.as_str() {
                    "kiro_oidc" => "凭证由 Kiro 导入维护 · 重新导入以更新",
                    _ => "凭证由登录维护 · 重新登录以更新",
                };
                this.child(
                    gpui::div()
                        .text_size(px(12.))
                        .text_color(cx.theme().muted_foreground)
                        .child(hint),
                )
            })
            .when(key.auth_kind == "static", |this| this.child(
                gpui::div()
                    .flex()
                    .items_center()
                    .gap_1()
                    .child(
                        gpui::div()
                            .flex_1()
                            .min_w_0()
                            .text_size(px(12.))
                            .text_color(cx.theme().muted_foreground)
                            .map(|this| match (api_key.as_deref(), editor.show_key) {
                                // Not landed (or failed) yet — the reveal retries on
                                // the next open.
                                (None, _) => this.child("读取中…"),
                                // A revealed key wraps to as many lines as it needs.
                                (Some(plaintext), true) => this.child(
                                    gpui::div()
                                        .whitespace_normal()
                                        .line_height(relative(1.2))
                                        .child(plaintext.to_string()),
                                ),
                                (Some(_), false) => this.child(masked.unwrap_or_default()),
                            }),
                    )
                    .child(
                        Button::new(("key-editor-eye", card_data.key.id as u64))
                            .icon(Icon::new(eye).small())
                            .ghost()
                            .compact()
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(editor) = this.key_editor.as_mut() {
                                    editor.show_key = !editor.show_key;
                                }
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new(("key-editor-copy", card_data.key.id as u64))
                            .icon(Icon::new(IconName::Copy).small())
                            .ghost()
                            .compact()
                            .disabled(copy_key.is_none())
                            .on_click(cx.listener(move |_, _, _, cx| {
                                if let Some(plaintext) = &copy_key {
                                    cx.write_to_clipboard(gpui::ClipboardItem::new_string(
                                        plaintext.clone(),
                                    ));
                                }
                            })),
                    ),
            ))
            .child(editor_field(
                "Label",
                Input::new(&editor.label).disabled(editor.saving),
                Some(160.),
                cx,
            ))
            // 自定义 provider：协议单选 + base_url；label 兼作 provider 名。
            .when_some(editor.custom.as_ref(), |this, custom| {
                let locked = editor.saving || editor.probing;
                this.child(
                    gpui::div()
                        .flex()
                        .items_center()
                        .flex_wrap()
                        .gap_1()
                        .child(field_label("协议", cx))
                        .children(PROTOCOL_CHOICES.iter().enumerate().map(|(index, choice)| {
                            let choice = *choice;
                            selectable_chip(
                                choice.display.to_string(),
                                choice == custom.protocol,
                                ElementId::from(("key-editor-protocol", index)),
                                cx,
                            )
                            .when(!locked, |chip| {
                                chip.on_click(cx.listener(move |this, _, window, cx| {
                                    this.select_editor_protocol(choice, window, cx)
                                }))
                            })
                        })),
                )
                .child(editor_field(
                    "Base URL",
                    Input::new(&custom.base_url).disabled(locked),
                    None,
                    cx,
                ))
                .child(
                    gpui::div()
                        .flex()
                        .items_center()
                        .flex_wrap()
                        .gap_1()
                        .child(field_label("DNS 区域", cx))
                        .children(DNS_CHOICES.into_iter().enumerate().map(|(index, dns)| {
                            selectable_chip(
                                dns_label(dns).to_string(),
                                dns == custom.dns,
                                ElementId::from(("key-editor-dns", index)),
                                cx,
                            )
                            .when(!locked, |chip| {
                                chip.on_click(cx.listener(move |this, _, _, cx| {
                                    this.select_editor_dns(dns, cx)
                                }))
                            })
                        })),
                )
                .child(
                    gpui::div()
                        .text_size(px(12.))
                        .text_color(cx.theme().muted_foreground)
                        .child("Label 同时作为 provider 名；改名会改变直连前缀 <label>/<model>（路由不受影响）"),
                )
            })
            .child(editor_field(
                "并发上限",
                Input::new(&editor.max_concurrency).disabled(editor.saving),
                Some(96.),
                cx,
            ))
            // The stored proxy is a secret: only its configured state comes
            // from the bootstrap view. Typing a URL replaces it; clearing is
            // an explicit action and leaves the input disabled.
            .child(
                gpui::div()
                    .flex()
                    .items_center()
                    .flex_wrap()
                    .gap_2()
                    .child(field_label("代理", cx))
                    .child(
                        gpui::div()
                            .text_size(px(12.))
                            .text_color(cx.theme().muted_foreground)
                            .child(if key.proxy_configured {
                                "已配置（URL 与密码不回显）"
                            } else {
                                "未配置"
                            }),
                    )
                    .child(
                        Button::new("key-editor-proxy-clear")
                            .label(if editor.proxy_clear {
                                "已选择清除"
                            } else {
                                "清除代理"
                            })
                            .outline()
                            .compact()
                            .disabled(!key.proxy_configured || editor.saving)
                            .on_click(cx.listener(|this, _, window, cx| {
                                if let Some(editor) = this.key_editor.as_mut() {
                                    editor.proxy_clear = !editor.proxy_clear;
                                    if editor.proxy_clear {
                                        editor.proxy_url.update(cx, |input, cx| {
                                            input.set_value("", window, cx)
                                        });
                                    }
                                }
                                cx.notify();
                            })),
                    ),
            )
            .child(editor_field(
                "新代理",
                Input::new(&editor.proxy_url).disabled(editor.saving || editor.proxy_clear),
                None,
                cx,
            ))
            // 分组归属：点击切换，可多选；保存时只在有变化时提交。
            .child(
                gpui::div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(field_label("分组", cx))
                    .child(
                        gpui::div()
                            .text_size(px(12.))
                            .text_color(cx.theme().muted_foreground)
                            .child("不选 = 不属于任何分组"),
                    ),
            )
            .child(group_chips(
                &editor.selected_groups,
                groups,
                "key-editor-group",
                ProvidersPage::toggle_editor_group,
                cx,
            ))
            // 模型白名单：chips 来自探测快照，「重新获取」刷新；不选 = 全部模型。
            .child(
                gpui::div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(field_label("模型", cx))
                    .child(
                        Button::new("key-editor-reprobe")
                            .label(if editor.probing {
                                "获取中…"
                            } else {
                                "重新获取"
                            })
                            .outline()
                            .compact()
                            .loading(editor.probing)
                            .disabled(editor.probing || editor.saving)
                            .on_click(cx.listener(|this, _, _, cx| this.reprobe_editor_models(cx))),
                    )
                    .child(
                        gpui::div()
                            .text_size(px(12.))
                            .text_color(cx.theme().muted_foreground)
                            .child("不选 = 全部模型"),
                    ),
            )
            .when(editor.probed_models.is_some(), |this| {
                this.child(model_filter_box(&editor.model_filter))
            })
            .child(match &editor.probed_models {
                Some(models) => {
                    let listed: Vec<&str> = models.iter().map(|model| model.id.as_str()).collect();
                    let needle = model_needle(&editor.model_filter, cx);
                    let orphans = editor
                        .selected_models
                        .iter()
                        .filter(|id| !listed.contains(&id.as_str()))
                        .filter(|id| model_matches(id, needle.as_ref()));
                    let visible = models
                        .iter()
                        .filter(|model| model_matches(&model.id, needle.as_ref()));
                    // Both chip lists are lazy; settle 「matched nothing」 before
                    // they are consumed so the picker can say so.
                    let any_match = models
                        .iter()
                        .map(|model| model.id.as_str())
                        .chain(editor.selected_models.iter().map(String::as_str))
                        .any(|id| model_matches(id, needle.as_ref()));
                    gpui::div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap_1()
                        .when(!any_match, |this| {
                            this.child(
                                gpui::div()
                                    .text_size(px(12.))
                                    .text_color(cx.theme().muted_foreground)
                                    .child("没有匹配的模型"),
                            )
                        })
                        .children(visible.map(|model| {
                            let model_id = model.id.clone();
                            let selected = editor.selected_models.contains(&model.id);
                            model_chip(
                                model,
                                selected,
                                ElementId::from(gpui::SharedString::from(format!(
                                    "key-editor-model-{model_id}"
                                ))),
                                cx,
                            )
                            .on_click(cx.listener(
                                move |this, _, _, cx| {
                                    this.toggle_editor_model(model_id.clone(), cx)
                                },
                            ))
                        }))
                        .children(orphans.map(|model_id| {
                            let model_id = model_id.clone();
                            orphan_chip(
                                &model_id,
                                ElementId::from(gpui::SharedString::from(format!(
                                    "key-editor-orphan-{model_id}"
                                ))),
                                cx,
                            )
                            .on_click(cx.listener(
                                move |this, _, _, cx| {
                                    this.toggle_editor_model(model_id.clone(), cx)
                                },
                            ))
                        }))
                }
                None => {
                    let orphans = editor.selected_models.iter();
                    if editor.selected_models.is_empty() {
                        gpui::div()
                            .text_size(px(12.))
                            .text_color(cx.theme().muted_foreground)
                            .child("未探测到模型列表")
                    } else {
                        // No probe list yet, but the saved whitelist is real — show it.
                        gpui::div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_1()
                            .children(orphans.map(|model_id| {
                                let model_id = model_id.clone();
                                orphan_chip(
                                    &model_id,
                                    ElementId::from(gpui::SharedString::from(format!(
                                        "key-editor-orphan-{model_id}"
                                    ))),
                                    cx,
                                )
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        this.toggle_editor_model(model_id.clone(), cx)
                                    },
                                ))
                            }))
                    }
                }
            })
            .when_some(editor.error.as_ref(), |this, error| {
                this.child(inline_error(error, cx))
            })
            .child(
                gpui::div()
                    .flex()
                    .justify_end()
                    .gap_2()
                    .child(
                        Button::new("key-editor-cancel")
                            .label("取消")
                            .outline()
                            .compact()
                            .disabled(editor.saving)
                            .on_click(cx.listener(|this, _, _, cx| {
                                if this
                                    .key_editor
                                    .as_ref()
                                    .is_some_and(|editor| !editor.saving)
                                {
                                    this.key_editor = None;
                                    cx.notify();
                                }
                            })),
                    )
                    .child(
                        Button::new("key-editor-save")
                            .label(if editor.saving {
                                "保存中…"
                            } else {
                                "保存"
                            })
                            .primary()
                            .compact()
                            .loading(editor.saving)
                            .disabled(editor.saving || editor.probing)
                            .on_click(cx.listener(|this, _, _, cx| this.save_key_editor(cx))),
                    ),
            )
    }
}

/// Whether a card may be dragged to reorder the accounts. A two-variant enum
/// rather than a `bool`, because the call site reads `key_card(.., drag, cx)`
/// and the decision itself is [`super::groups::GroupFilter::allows_reorder`].
/// `Disabled` leaves the card a plain element: no bindings, no grip, no
/// insert line.
#[derive(Clone, Copy)]
pub(super) enum CardDrag {
    Enabled,
    Disabled,
}

/// Drag payload carried by an active card drag (the dragged account's id).
struct DraggedKey {
    id: i64,
}

/// The little chip following the cursor while a card is dragged.
struct DragGhost {
    label: String,
}

impl Render for DragGhost {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        gpui::div()
            .px_3()
            .py_1()
            .rounded_md()
            .border_1()
            .border_color(cx.theme().primary)
            .bg(cx.theme().accent)
            .text_size(px(12.))
            .text_color(cx.theme().foreground)
            .opacity(0.9)
            .child(self.label.clone())
    }
}

/// The cooldowns in `rests` still in force at `now`. The gateway drops expired
/// rows only when it builds the snapshot, and the page keeps rendering that
/// snapshot, so a cooldown that ended since must not show as resting.
#[must_use]
fn live_rests(rests: &[RestRow], now: Timestamp) -> Vec<&RestRow> {
    rests.iter().filter(|rest| rest.rest_until > now).collect()
}

/// The cooldown footer: one badge per rest row (a whole-key row omits
/// the model; the reason rides the tag's tooltip rather than the row, where a
/// long upstream message would be truncated into noise) plus the 清除 action
/// that wakes the whole key. `rests` are the [`live_rests`] at `now`; callers
/// render the footer only when there is one.
fn rest_tags(
    key_id: i64,
    rests: &[&RestRow],
    now: Timestamp,
    cx: &mut Context<ProvidersPage>,
) -> Div {
    let mut footer = gpui::div().flex().items_center().gap_1().pt_1();
    let today = trend::display_datetime(now).date();
    for (index, rest) in rests.iter().enumerate() {
        // Same calendar day shows just the clock; anything further (a monthly
        // quota reset, an 8-day cap) must carry the date.
        let until = rest
            .rest_until
            .to_zoned_datetime(crate::ui_tz::display_tz());
        let until = if until.date() == today {
            until.strftime("%H:%M").to_string()
        } else {
            until.strftime("%m-%d %H:%M").to_string()
        };
        let tag = match &rest.model {
            Some(model) => format!("冷却 {model} · {until} 恢复"),
            None => format!("冷却 · {until} 恢复"),
        };
        let id: ElementId = ("rest-tag", index as u64).into();
        let element = account_badge(tag, cx).id(id).when_some(
            rest.reason.as_ref().filter(|reason| !reason.is_empty()),
            |badge, reason| {
                let reason = reason.clone();
                badge.tooltip(move |_, cx| {
                    cx.new(|_| StatusTip {
                        text: reason.clone(),
                    })
                    .into()
                })
            },
        );
        footer = footer.child(element);
    }
    // Spacer pushes the clear button to the right edge of the footer row.
    footer.child(gpui::div().flex_1()).child(
        Button::new(("rest-clear", key_id as u64))
            .label("清除")
            .ghost()
            .compact()
            .on_click(cx.listener(move |this, _, _, cx| {
                this.write(
                    cx,
                    move |admin| async move { admin.clear_rest(key_id).await },
                );
            })),
    )
}

/// The ⋯ menu button of one account card. Only the ids and the two flags the
/// items display are captured (the menu entity is cached between opens and
/// cannot borrow the card); every click resolves the key through the page.
fn key_menu_button(
    provider: &ProviderRow,
    key: &ProviderKeyView,
    weak: WeakEntity<ProvidersPage>,
) -> impl IntoElement {
    let shown = MenuKey {
        provider_id: provider.id,
        key_id: key.id,
        enabled: key.enabled,
        archived: key.archived_at.is_some(),
        rest_on_429: key.rest_on_429,
        // The 429 switch is a Kiro setting (its 429 is an account-level rate
        // limit that clears in seconds); other accounts keep the default
        // cooldown and get no item for it.
        kiro: provider.protocol == "kiro",
        antigravity: key.auth_kind == "antigravity_oauth",
    };
    Button::new(("key-menu", key.id as u64))
        .icon(Icon::new(IconName::Ellipsis).small())
        .ghost()
        .compact()
        .dropdown_menu_with_anchor(Anchor::TopRight, move |menu, _, _| {
            key_menu(menu, shown, weak.clone())
        })
}

/// What the ⋯ menu captures of its account: the ids it acts on and the state
/// its items show. `Copy`, so a render never clones a key view for a menu.
#[derive(Clone, Copy)]
struct MenuKey {
    provider_id: i64,
    key_id: i64,
    enabled: bool,
    archived: bool,
    /// `rest_on_429` as loaded: the 429 不冷却 item shows the opposite.
    rest_on_429: bool,
    /// Whether this account's provider is Kiro, i.e. whether the 429 switch
    /// applies at all.
    kiro: bool,
    antigravity: bool,
}

/// What a toggle item (启用, 归档) writes, from the key's state read back at
/// click time: the opposite of it, or `None` when there is nothing to write —
/// the key left the list after the menu was built (`Ok(None)`) or the page is
/// gone (`Err`). Never falls back to the render-time value, which would write
/// a stale target for a dead key id.
#[must_use]
fn toggle_target<E>(read: Result<Option<bool>, E>) -> Option<bool> {
    read.ok().flatten().map(|current| !current)
}

/// The account menu: 启用/停用、429 不冷却 (Kiro accounts only)、刷新、编辑、
/// 归档/移出归档、删除. The state the items show
/// is captured at render time; every click resolves the key again through the
/// page, because the cached menu entity can outlive the snapshot it was built
/// from, and a key that left the list is a no-op in every item.
fn key_menu(mut menu: PopupMenu, shown: MenuKey, weak: WeakEntity<ProvidersPage>) -> PopupMenu {
    let MenuKey {
        provider_id,
        key_id,
        enabled,
        archived,
        rest_on_429,
        kiro,
        antigravity,
    } = shown;
    // Breadcrumb kept from the menu's first debugging round.
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open("/tmp/cardinal/card-menu.log")
    {
        use std::io::Write as _;
        let _ = writeln!(
            file,
            "[build] menu provider={provider_id} key={key_id} captured_enabled={enabled}"
        );
    }
    menu = menu.item(PopupMenuItem::new("启用").checked(enabled).on_click({
        let weak = weak.clone();
        // listener_for-style plumbing (the library's own pattern): the handler
        // carries the window itself, and Entity::update never consults the
        // entity→window map — which has no entry for this page and made
        // update_in fail with "entity has no current window".
        move |_, _window, cx| {
            // The menu entity is cached between opens, so the captured
            // `enabled` can go stale — read the key's current state at click
            // time, and write nothing for a key that left the list.
            let read = weak.read_with(cx, |page, _| page.key_enabled(provider_id, key_id));
            let Some(target) = toggle_target(read) else {
                return;
            };
            if let Err(error) = weak.update(cx, |this, cx| {
                this.write(cx, move |admin| async move {
                    admin
                        .update_key(
                            provider_id,
                            key_id,
                            &KeyUpdate {
                                enabled: Some(target),
                                ..Default::default()
                            },
                        )
                        .await
                });
            }) {
                eprintln!("card menu enable failed: {error}");
            }
        }
    }));
    // Kiro accounts only: no cooldown on a 429 — retry the account in place,
    // then fail over with the account still eligible.
    if kiro {
        menu = menu.item(
            PopupMenuItem::new("429 不冷却")
                .checked(!rest_on_429)
                .on_click({
                    let weak = weak.clone();
                    move |_, _window, cx| {
                        // Cached menu entity: read the account's current
                        // setting at click time, and write nothing for a key
                        // that left the list (as 启用).
                        let read =
                            weak.read_with(cx, |page, _| page.key_rest_on_429(provider_id, key_id));
                        let Some(target) = toggle_target(read) else {
                            return;
                        };
                        if let Err(error) = weak.update(cx, |this, cx| {
                            this.write(cx, move |admin| async move {
                                admin
                                    .update_key(
                                        provider_id,
                                        key_id,
                                        &KeyUpdate {
                                            rest_on_429: Some(target),
                                            ..Default::default()
                                        },
                                    )
                                    .await
                            });
                        }) {
                            eprintln!("card menu 429 switch failed: {error}");
                        }
                    }
                }),
        );
    }
    if antigravity {
        menu = menu.item(PopupMenuItem::new("重新导入").on_click({
            let weak = weak.clone();
            move |_, window, cx| {
                if let Err(error) = weak.update(cx, |this, cx| {
                    this.open_antigravity_reimport(provider_id, key_id, window, cx)
                }) {
                    eprintln!("card menu Antigravity reimport failed: {error}");
                }
            }
        }));
    }
    menu.separator()
        .item(
            // Re-probe this card alone, including an archived one: the
            // single-key endpoint does not filter by enabled/archived.
            PopupMenuItem::new("刷新")
                .icon(Icon::new(IconName::RefreshCw).small())
                .on_click({
                    let weak = weak.clone();
                    move |_, _window, cx| {
                        if let Err(error) =
                            weak.update(cx, |this, cx| this.refresh_key_quota(key_id, cx))
                        {
                            eprintln!("card menu refresh failed: {error}");
                        }
                    }
                }),
        )
        .item(
            PopupMenuItem::new("编辑")
                .icon(Icon::new(IconName::Pencil).small())
                .on_click({
                    let weak = weak.clone();
                    move |_, window, cx| {
                        if let Err(error) = weak.update(cx, |this, cx| {
                            this.open_key_editor(provider_id, key_id, window, cx)
                        }) {
                            eprintln!("card menu edit failed: {error}");
                        }
                    }
                }),
        )
        .item(
            PopupMenuItem::new(if archived { "移出归档" } else { "归档" })
                .icon(
                    Icon::new(if archived {
                        IconName::ArchiveRestore
                    } else {
                        IconName::Archive
                    })
                    .small(),
                )
                .on_click({
                    let weak = weak.clone();
                    move |_, _window, cx| {
                        // Cached menu entity: read the current state at click time
                        // and write nothing for a key that left the list (as 启用).
                        let read =
                            weak.read_with(cx, |page, _| page.key_archived(provider_id, key_id));
                        let Some(target) = toggle_target(read) else {
                            return;
                        };
                        if let Err(error) = weak.update(cx, |this, cx| {
                            this.set_key_archived(provider_id, key_id, target, cx)
                        }) {
                            eprintln!("card menu archive failed: {error}");
                        }
                    }
                }),
        )
        .item(
            PopupMenuItem::new("删除")
                .icon(Icon::new(IconName::Delete).small())
                .on_click({
                    let weak = weak.clone();
                    move |_, window, cx| {
                        if let Err(error) = weak.update(cx, |this, cx| {
                            // A key that left the list has nothing to delete.
                            if let Some(label) = this.key_label(provider_id, key_id) {
                                this.confirm_delete_key(provider_id, key_id, label, window, cx)
                            }
                        }) {
                            eprintln!("card menu delete failed: {error}");
                        }
                    }
                }),
        )
}

/// The quota reading's age, shown on the header row next to the label.
fn probe_age_label(probed_at: Timestamp, cx: &App) -> Div {
    let secs = (crate::time::now() - probed_at).as_secs().max(0);
    let age = if secs < 60 {
        "刚刚".to_string()
    } else if secs < 3600 {
        format!("{} 分钟前", secs / 60)
    } else if secs < 86400 {
        format!("{} 小时前", secs / 3600)
    } else {
        format!("{} 天前", secs / 86400)
    };
    gpui::div()
        .text_size(px(11.))
        .text_color(cx.theme().muted_foreground)
        .child(age)
}

/// The account's concurrency occupancy, shown once per card on the header row:
/// concurrency is a limit on the account, so every model it serves shares the
/// one figure (a per-model row would print the same tag N times).
fn concurrency_tag(key: &ProviderKeyView, cx: &App) -> Div {
    let text = match key.max_concurrency {
        Some(max) => format!("并发 {}/{}", key.inflight.unwrap_or(0), max),
        None => "并发 不限".to_string(),
    };
    account_badge(text, cx)
}

/// The key card's model rows: one line per whitelisted model (`KEY_MODEL_ROWS`
/// shown, the rest folded into an 「其他模型 N 个」 hint). A key without a
/// whitelist (= 全部模型) renders nothing — the section collapses and the card
/// shrinks. The account's concurrency sits on the header instead, because it is
/// one limit for the whole account rather than a per-model setting.
fn model_rows(key: &ProviderKeyView, cx: &App) -> Div {
    let models = key
        .allowed_models
        .as_ref()
        .filter(|models| !models.is_empty());
    let Some(models) = models else {
        return gpui::div();
    };
    let mut rows: Vec<gpui::AnyElement> = Vec::new();
    for model in models.iter().take(KEY_MODEL_ROWS) {
        rows.push(
            gpui::div()
                .flex()
                .items_center()
                .gap_1()
                .child(
                    gpui::div()
                        .flex_1()
                        .min_w(px(0.))
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .text_size(px(12.))
                        .text_color(cx.theme().foreground)
                        .child(model.clone()),
                )
                .into_any_element(),
        );
    }
    if models.len() > KEY_MODEL_ROWS {
        rows.push(
            gpui::div()
                .text_size(px(11.))
                .text_color(cx.theme().muted_foreground)
                .child(format!("其他模型 {} 个", models.len() - KEY_MODEL_ROWS))
                .into_any_element(),
        );
    }
    gpui::div().flex().flex_col().gap_1().children(rows)
}

/// Provider icon at a given render size: the embedded SVG logo, rasterized
/// full-color (gpui's `svg()` element renders monochrome alpha-masks, so
/// brand logos go through `img()` instead).
fn provider_icon(spec: &'static ProviderSpec, height: f32, cx: &App) -> Div {
    match &spec.icon {
        ProviderIcon::Svg(bytes) => logo(bytes, height, cx),
    }
}

/// A brand SVG rendered at `height` (see [`provider_icon`] for why `img()`).
fn logo(bytes: &'static [u8], height: f32, _cx: &App) -> Div {
    let image = Arc::new(Image::from_bytes(ImageFormat::Svg, bytes.to_vec()));
    gpui::div()
        .flex_shrink_0()
        .child(img(image).w(px(height)).h(px(height)))
}

/// Icon for an arbitrary provider row: catalog logo when known, the imported
/// vendor's logo when it is not in the catalog (Kiro), else a letter tile from
/// the provider's stored name.
fn provider_icon_for(
    provider: &ProviderRow,
    spec: Option<&'static ProviderSpec>,
    height: f32,
    cx: &App,
) -> Div {
    if let Some(spec) = spec {
        return provider_icon(spec, height, cx);
    }
    match imported_logo(&provider.name) {
        Some(bytes) => logo(bytes, height, cx),
        None => {
            let initial = provider
                .name
                .chars()
                .next()
                .map(|character| character.to_uppercase().collect::<String>())
                .unwrap_or_else(|| "?".to_owned());
            letter_tile(&initial, height, cx)
        }
    }
}

/// A small rounded tile showing one letter (fallback provider icon).
fn letter_tile(letter: &str, height: f32, cx: &App) -> Div {
    gpui::div()
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_center()
        .w(px(height))
        .h(px(height))
        .rounded_md()
        .bg(cx.theme().muted)
        .text_size(px(height * 0.55))
        .font_weight(gpui::FontWeight::MEDIUM)
        .text_color(cx.theme().muted_foreground)
        .child(letter.to_string())
}

/// The credential picker of a vendor that offers both an account login and a
/// pasted API key (OpenCode Go): a dropdown naming the current choice, so the
/// login block and the API-key field never render together.
fn credential_mode_field(form: &KeyForm, weak: WeakEntity<ProvidersPage>, cx: &App) -> Div {
    let current = form.credential_mode;
    // The set the menu offers, in display order (the default first).
    let modes = [CredentialMode::AccountLogin, CredentialMode::ApiKey];
    gpui::div()
        .flex()
        .items_center()
        .gap_2()
        .child(field_label("凭证方式", cx))
        .child(
            Button::new("key-form-credential-mode")
                .label(current.label())
                .outline()
                .compact()
                .disabled(form.saving)
                .dropdown_menu_with_anchor(Anchor::BottomLeft, move |menu, _, _| {
                    modes.into_iter().fold(menu, |menu, mode| {
                        let weak = weak.clone();
                        menu.item(
                            PopupMenuItem::new(mode.label())
                                .checked(mode == current)
                                .on_click(move |_, _, cx| {
                                    weak.update(cx, |this, cx| {
                                        this.set_form_credential_mode(mode, cx)
                                    })
                                    .ok();
                                }),
                        )
                    })
                }),
        )
}

/// The add form's save button text: the Kiro import counts its accounts
/// while running.
fn save_label(form: &KeyForm) -> String {
    if form
        .source
        .spec()
        .is_some_and(|spec| spec.name == "antigravity")
    {
        return "导入账号".to_string();
    }
    if form.uses_account_login() {
        return if login_waiting(form) {
            "登录中…".to_string()
        } else {
            "开始登录".to_string()
        };
    }
    let progress = form
        .kiro_import
        .as_ref()
        .and_then(|import| import.progress.as_ref());
    match progress {
        Some(progress) if form.saving => format!("导入中 {}/{}", progress.done, progress.total),
        _ if form.saving => "验证中…".to_string(),
        _ => "保存".to_string(),
    }
}

/// Whether the add form waits on an account login: the form stays locked while
/// it does, but no request is in flight.
fn login_waiting(form: &KeyForm) -> bool {
    form.login
        .as_ref()
        .is_some_and(|login| login.progress.is_waiting())
}

/// Small fixed-width field label used by the form cards.
fn field_label(label: &'static str, cx: &App) -> Div {
    gpui::div()
        .w(px(FIELD_LABEL_W))
        .flex_shrink_0()
        .text_color(cx.theme().muted_foreground)
        .child(label)
}

const DNS_CHOICES: [Dns; 2] = [Dns::Domestic, Dns::Overseas];

fn dns_label(dns: Dns) -> &'static str {
    match dns {
        Dns::Domestic => "国内",
        Dns::Overseas => "海外",
    }
}

/// The model chips sit on the line below the 「模型」 label/button row: no
/// label-column indent, so they align with the card's left edge (= the label's
/// edge), which reads cleaner than chips floating mid-card.
const FIELD_LABEL_W: f32 = 72.;

/// The active model-whitelist search needle, lowercased; `None` when the box
/// is empty. Matching is a plain case-insensitive substring test on the model
/// id — the chip's trailing limits are decoration, not something to search.
fn model_needle(filter: &Entity<InputState>, cx: &App) -> Option<String> {
    let needle = filter.read(cx).value().trim().to_lowercase();
    (!needle.is_empty()).then_some(needle)
}

/// Whether a model id survives the active needle. No needle = no filtering,
/// so every chip matches.
fn model_matches(model_id: &str, needle: Option<&String>) -> bool {
    needle.is_none_or(|needle| model_id.to_lowercase().contains(needle))
}

/// The search box that narrows a whitelist picker's chips. It takes its own
/// full-width line: the 「模型」 row above it is already full (label + 获取
/// button + hint) within the card's ~234px of content.
fn model_filter_box(filter: &Entity<InputState>) -> Div {
    gpui::div()
        .w_full()
        .child(Input::new(filter).small().cleanable(true))
}

/// One selectable model chip for the whitelist pickers (add form and key
/// editor): model id plus the numeric limits the probe list carried
/// (id · 上下文 · 输出上限 · 推理), highlighted when selected. Input modalities
/// are deliberately not rendered — a model's accepted media is not something a
/// whitelist picker has to spell out on every chip.
fn model_chip(model: &ProbeModel, selected: bool, id: ElementId, cx: &App) -> gpui::Stateful<Div> {
    let mut chip_text = model.id.clone();
    if let Some(context) = model.context {
        chip_text.push_str(&format!(
            " · {}",
            crate::fmt::humanize_count(context as i64)
        ));
    }
    if let Some(output) = model.max_output {
        chip_text.push_str(&format!(
            " · 出 {}",
            crate::fmt::humanize_count(output as i64)
        ));
    }
    if !model.effort_levels.is_empty() {
        chip_text.push_str(" · 推理");
    }
    selectable_chip(chip_text, selected, id, cx)
}

/// A selected model that is NOT in the probed list (vendor listing incomplete,
/// or the model predates the snapshot): rendered as a muted "id · 不在列表"
/// chip so the whitelist stays visible and removable — never silently dropped.
fn orphan_chip(model_id: &str, id: ElementId, cx: &App) -> gpui::Stateful<Div> {
    gpui::div()
        .id(id)
        .cursor_pointer()
        .border_1()
        .border_color(cx.theme().danger)
        .rounded_md()
        .px_2()
        .py_0p5()
        .text_size(px(12.))
        .text_color(cx.theme().danger)
        .child(format!("{model_id} · 不在列表"))
}

/// One labeled input row of a form card. `width` fixes the input width (size
/// it to the expected content, e.g. a 4-digit cap); `None` fills the row
/// (credentials and other long values).
pub(super) fn editor_field(label: &'static str, input: Input, width: Option<f32>, cx: &App) -> Div {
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

/// Inline validation/write error line inside a form card.
pub(super) fn inline_error(message: &str, cx: &App) -> Div {
    gpui::div()
        .text_size(px(12.))
        .text_color(cx.theme().danger)
        .child(message.to_string())
}

/// A card's tag row: group tags, the variant markers and the proxy marker.
/// Non-catalog rows (a manually-added provider) carry no variant markers.
/// `None` when empty. Every marker sizes to its own text; the concurrency tag
/// stays alone on the header row.
fn tag_row(
    key_id: i64,
    provider: &ProviderRow,
    groups: &[KeyGroupView],
    proxy_configured: bool,
    cx: &App,
) -> Option<Div> {
    let mut tags = group_tags(key_id, groups, cx);
    tags.extend(variant_markers(provider, cx));
    if proxy_configured {
        tags.push(account_badge("代理", cx));
    }
    if tags.is_empty() {
        return None;
    }
    Some(
        gpui::div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_1()
            .children(tags),
    )
}

/// The credential line of an account card, where a pasted key's preview would
/// otherwise sit. `None` for static-key rows — they add nothing beyond the key
/// itself. `plan` is the vendor's account plan, preferring the OAuth identity
/// plan for OpenAI Codex and otherwise using the quota reading.
fn account_row(
    key: &ProviderKeyView,
    revealed: bool,
    plan: Option<&str>,
    cx: &mut Context<ProvidersPage>,
) -> Option<Div> {
    match key.auth_kind.as_str() {
        "static" => None,
        // An OpenCode or Cursor login is identified by its email and badge;
        // Codex intentionally has no badge. The workspace/team says nothing
        // about which account is in use, and the address is masked until the
        // eye is clicked.
        "opencode_oauth" => Some(oauth_account_row(
            key,
            key.account.as_deref(),
            revealed,
            "OpenCode 账号",
            plan,
            true,
            cx,
        )),
        "cursor_oauth" => Some(oauth_account_row(
            key,
            key.account.as_deref(),
            revealed,
            "Cursor 账号",
            plan,
            true,
            cx,
        )),
        "workbuddy_oauth" => Some(oauth_account_row(
            key,
            key.account.as_deref(),
            revealed,
            "WorkBuddy 账号",
            plan,
            true,
            cx,
        )),
        "antigravity_oauth" => Some(oauth_account_row(
            key,
            key.email.as_deref(),
            revealed,
            "Antigravity 账号",
            key.plan_type.as_deref().or(plan),
            false,
            cx,
        )),
        "openai_oauth" => Some(oauth_account_row(
            key,
            key.email.as_deref(),
            revealed,
            "",
            plan,
            true,
            cx,
        )),
        // A Kiro import (and any kind this build does not know yet — shown
        // rather than hidden, so the card still says the credential is
        // login-maintained) keeps the badge, then account and organization.
        kind => {
            let kind = match kind {
                "kiro_oidc" => "Kiro 账号",
                other => other,
            };
            let mut row = gpui::div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap_1()
                .child(account_badge(kind, cx));
            if let Some(account) = key.account.as_deref() {
                row = row.child(
                    gpui::div()
                        .min_w(px(0.))
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_ellipsis()
                        .text_size(px(11.))
                        .text_color(cx.theme().muted_foreground)
                        .child(account.to_string()),
                );
            }
            if let Some(organization) = key.organization.as_deref() {
                row = row.child(account_badge(organization, cx));
            }
            if let Some(plan) = plan {
                row = row.child(account_badge(plan, cx));
            }
            Some(row)
        }
    }
}

fn account_plan<'a>(key: &'a ProviderKeyView, quota_plan: Option<&'a str>) -> Option<&'a str> {
    if matches!(key.auth_kind.as_str(), "openai_oauth" | "zcode_oauth") {
        key.plan_type.as_deref().or(quota_plan)
    } else {
        quota_plan
    }
}

/// A logged-in account's email — masked by default — and the eye that toggles
/// between the mask and the address in clear, then the organization/team tag
/// when the login recorded one and the plan tag when the account or quota read one.
/// A login that recorded no address falls back to the login badge `kind`:
/// there is nothing to reveal.
fn oauth_account_row(
    key: &ProviderKeyView,
    account: Option<&str>,
    revealed: bool,
    kind: &'static str,
    plan: Option<&str>,
    show_organization: bool,
    cx: &mut Context<ProvidersPage>,
) -> Div {
    let key_id = key.id;
    let Some(account) = account else {
        let mut row = gpui::div().flex().items_center().gap_1();
        if !kind.is_empty() {
            row = row.child(account_badge(kind, cx));
        }
        if show_organization {
            let Some(organization) = key.organization.as_deref() else {
                return row;
            };
            row = row.child(account_badge(organization, cx));
        }
        if let Some(plan) = plan {
            row = row.child(account_badge(plan, cx));
        }
        return row;
    };
    let text = if revealed {
        account.to_string()
    } else {
        crate::fmt::mask_email(account)
    };
    let eye = if revealed {
        IconName::EyeOff
    } else {
        IconName::Eye
    };
    gpui::div()
        .flex()
        .items_center()
        .gap_1()
        .min_w(px(0.))
        .child(
            gpui::div()
                .flex_1()
                .min_w(px(0.))
                .overflow_hidden()
                .whitespace_nowrap()
                .text_ellipsis()
                .text_size(px(11.))
                .text_color(cx.theme().muted_foreground)
                .child(text),
        )
        .child(
            Button::new(("account-email-eye", key_id as u64))
                .icon(Icon::new(eye).small())
                .ghost()
                .compact()
                .on_click(
                    cx.listener(move |this, _, _, cx| this.toggle_account_reveal(key_id, cx)),
                ),
        )
        .when(show_organization, |row| {
            row.when_some(key.organization.as_deref(), |row, organization| {
                row.child(account_badge(organization, cx))
            })
        })
        .when_some(plan, |row, plan| row.child(account_badge(plan, cx)))
}

/// The variant markers of a catalog variant row (kimi/glm only): 区域
/// (国内/国际), then Coding Plan when it is one. Empty for a non-catalog row
/// (a manually-added provider). Rendered on the account card's tag row.
fn variant_markers(provider: &ProviderRow, cx: &App) -> Vec<Div> {
    let Some((region, coding_plan)) = variant_of_row(&provider.name, &provider.base_url) else {
        return Vec::new();
    };
    let mut markers = vec![account_badge(region.label(), cx)];
    if coding_plan {
        markers.push(account_badge("Coding Plan", cx));
    }
    markers
}
