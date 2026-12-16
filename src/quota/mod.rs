//! Vendor quota / balance probing (admin plane), a sibling of [`crate::probe`].
//!
//! Hardcoded BY PROVIDER NAME (the `capabilities` convention): names
//! are normalized by `crate::capabilities::provider_kind` — the vendor is the
//! first '-'-segment, a "code" segment marks the Coding Plan variant, and a
//! region suffix ("-intl") only changes the base_url host, never the quota
//! knowledge. "glm" (either variant) exposes plan quota windows, "deepseek"
//! and the kimi platform expose a prepaid balance, kimi Code exposes its
//! weekly quota plus short-rate windows, opencode Go its exact console plan
//! meters and subscription validity for OAuth accounts (console status is
//! primary, `/zen/go/v1/usage` the static-key and status-failure fallback;
//! Zen is pay-as-you-go — no source), a Cursor account its plan's included
//! usage and on-demand spend (by protocol, like Kiro),
//! an openai-codex (ChatGPT subscription) account its 5-hour and weekly usage
//! windows from `wham/usage`; WorkBuddy's account credits come from its own
//! billing meter through the dedicated [`fetch_workbuddy_quota`] path (the
//! generic endpoint below deliberately does not handle it). Command Code's
//! billing period and allowance come from its account endpoints through the
//! dedicated [`fetch_commandcode_quota`] path, likewise not the generic one.
//! OpenKodo (`kodo` / `openkodo`) exposes its plan's 5-hour, 7-day and monthly
//! meters through `/api/plugin/usage`.
//! Any other name has no vendor source and falls back to a speculative sub2api
//! relay probe (`/v1/usage`) — except the official vendors (anthropic, openai,
//! gemini, kiro), whose APIs expose no key balance.
//! The endpoint URL is derived from the provider row's base_url (scheme +
//! host + port) plus the table's fixed path, so a row pointing at a mock
//! server is probed there.
//!
//! Quota is decorative information for the GUI: an unknown provider name, an
//! invalid base_url, or a failed/unparseable probe all yield `None` — never
//! an error. Failures are logged (warn) and the card simply shows no meter.

mod antigravity;
mod balance;
mod commandcode;
mod cursor;
mod deepseek;
mod endpoint;
mod glm;
mod key_quota;
mod kimi;
mod kiro;
mod openai_codex;
mod opencode;
mod openkodo;
mod sub2api;
mod workbuddy;
pub mod zcode;

pub use antigravity::fetch_antigravity_quota;
pub use balance::BalanceStep;
pub use balance::classify;
pub(crate) use commandcode::fetch_commandcode_quota;
pub use cursor::fetch_cursor_quota;
pub use endpoint::fetch_quota;
pub(crate) use endpoint::is_opencode_go;
pub use key_quota::Balance;
pub use key_quota::CodexResetDisplay;
pub use key_quota::CodexResetSummary;
pub use key_quota::KeyQuota;
pub use key_quota::QuotaWindow;
pub use kiro::fetch_kiro_quota;
pub use openai_codex::CodexResetConsumeRequest;
pub use openai_codex::CodexResetCredit;
pub use openai_codex::CodexResetDetails;
pub use openai_codex::CodexResetOutcome;
pub use openai_codex::consume_openai_codex_reset;
pub use openai_codex::fetch_openai_codex_quota;
pub use openai_codex::fetch_openai_codex_resets;
pub use openai_codex::validate_codex_reset_credit;
pub(crate) use opencode::OpencodeStatusKind;
pub(crate) use opencode::fetch_opencode_go_status;
pub use workbuddy::fetch_workbuddy_quota;
pub use zcode::fetch_zcode_quota;
