//! PostgreSQL access for providers, keys, routes and cooldowns.
//!
//! Pure data layer: no business-semantics parsing, only keeping row structures consistent with the schema.
//! The model is key-centric: providers hold no credential, every credential is a named key row,
//! cooldown identity is (key, model) with NULL meaning the whole key, and routes are named key
//! subsets exposed as client model ids.

mod account_auth;
mod balance_history;
mod billing;
mod gateway_key;
mod key;
mod key_group;
mod payment;
mod portal_settings;
mod price;
mod provider;
mod quota;
mod request;
mod rest;
mod route;
mod usage;
mod usage_source;
mod user;

pub use account_auth::{
    AccountCredential, OAuthIdentityOutcome, PortalSession, complete_password_reset,
    complete_registration, configured_group, create_account_session, create_key_session,
    find_or_create_oauth_identity, issue_password_reset_challenge, issue_registration_challenge,
    lookup_account_credential, lookup_account_credential_by_user_id, lookup_oauth_identity_user_id,
    lookup_session, normalize_email, revoke_session,
};
pub use balance_history::{BalanceHistoryPoint, balance_history_record, list_balance_history};
pub use billing::{
    Charge, CreditError, CreditKind, EntryRow, KeyReconciliation, Overflowed, ReconcileReport,
    Reconciliation, SettleReport, credit, credit_in_tx, list_entries, reconcile_user,
    settle_charges,
};
pub use gateway_key::{
    GatewayKeyPatch, GatewayKeyRow, KeyTerms, create_gateway_key, create_user_gateway_key,
    is_label_taken, is_unknown_user, list_gateway_keys, seed_gateway_key, update_gateway_key,
};
pub use key::{
    ActiveWindow, AvailabilityRule, EnabledKeyModels, KeyModels, KeyPatch, KiroUpsertError,
    KiroUpsertExpectation, LabelTaken, LimitedKeyRow, ProviderKeyRow, ProviderKeyView, RouteEntry,
    RouteRow, RouteStrategy, RuleEffect, antigravity_oauth, cursor_oauth, delete_provider_key,
    insert_antigravity_provider_key, insert_antigravity_provider_key_with_groups,
    insert_cursor_provider_key, insert_kiro_provider_key, insert_openai_provider_key,
    insert_opencode_provider_key, insert_provider_key, insert_workbuddy_provider_key,
    insert_workbuddy_provider_key_with_groups, key_api_key, kiro_oauth, kiro_upsert_expectation,
    list_all_key_models, list_all_keys, list_enabled_key_models, list_keys_by_ids,
    list_limited_keys, list_provider_keys, openai_oauth, opencode_oauth, patch_provider_key,
    provider_key_view, reorder_keys, replace_antigravity_oauth, replace_cursor_oauth,
    replace_kiro_oauth, replace_openai_oauth, replace_opencode_oauth, replace_workbuddy_oauth,
    update_key_models, update_key_models_for_oauth, update_provider_key, upsert_kiro_key_by_label,
    workbuddy_oauth,
};
pub(crate) use key::{NewKeyExtras, insert_static_provider_key};
pub use key_group::{
    KeyGroupError, KeyGroupView, create_key_group, delete_key_group, key_groups_exist,
    list_key_groups, rename_key_group,
};
pub use payment::{
    NewPaymentEvent, NewPaymentOrder, NewPaymentRefund, PaymentError, PaymentEventRow,
    PaymentOrderRow, PaymentPlacement, PaymentRefundRow, SettleOutcome, SettlePaymentInput,
    create_order, create_refund_in_tx, get_event, get_order, get_order_by_out_trade_no, get_refund,
    list_events, list_orders, list_refunds, record_event_in_tx, record_placement_in_tx,
    set_order_status_in_tx, set_refund_status_in_tx, settle_succeeded_payment_in_tx,
};
pub use portal_settings::{
    AuthProviderInput, AuthProviderRow, AuthProviderView, PortalSettingsInput, PortalSettingsRow,
    PortalSettingsView, PublicAuthProvider, SECRET_MASK, delete_auth_provider, get_auth_provider,
    get_portal_settings, get_portal_settings_masked, list_auth_providers,
    list_enabled_auth_providers, mask_secret, put_portal_settings, upsert_auth_provider,
};
pub use price::{
    ModelPrice, ModelSuccessRow, PriceTier, get_price, last_model_success,
    served_models_for_pricing, upsert_catalog_price,
};
pub use provider::{
    EmptyProviderDeleteOutcome, ProviderDeleteOutcome, ProviderInput, ProviderRow,
    default_auth_scheme, delete_provider, delete_provider_if_empty, find_or_create_kiro_provider,
    find_or_create_provider, get_provider, get_provider_by_name, insert_provider, list_providers,
    list_providers_by_ids, seed_from_config, set_provider_enabled, update_provider,
};
pub use quota::{
    QuotaHistoryPoint, list_quota_history, list_quota_snapshots, list_quota_snapshots_by_keys,
    quota_history_insert, quota_history_prune, quota_snapshot_upsert,
};
pub use request::{
    AttemptLog, RequestFilter, RequestRow, RequestStatus, insert_request_logs,
    list_recent_requests, request_row_anchor,
};
pub use rest::{
    ActiveRestRow, RestRow, active_rest_rows, clear_provider_rests, clear_rest, insert_rest,
    list_rests, prune_expired_rests,
};
pub use route::{EffortsUpdate, RouteSpec, delete_route, get_route, list_routes, put_route};
pub use usage::{
    CallerFilter, TrendRow, TrendSplit, UsageRow, UsageWindow, hourly_buckets, usage_by_day,
    usage_trend, usage_window,
};
pub use user::{
    GroupPatch, GroupRow, NewUser, OWNER_LOGIN, Principal, UserPatch, UserRow,
    authenticate_principal, create_group, create_user, get_group, get_user, is_conflict,
    is_unknown_group, list_groups, list_users, owner_user_id, patch_group, patch_user,
};
