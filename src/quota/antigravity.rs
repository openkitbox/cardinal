use super::KeyQuota;
use super::QuotaWindow;
use crate::antigravity::cloudcode::CloudCode;
use crate::store::ProviderKeyRow;
use crate::upstream::AntigravityTokens;
use crate::upstream::Dns;
use crate::upstream::ProxySpec;

pub async fn fetch_antigravity_quota(
    pool: &sqlx::PgPool,
    tokens: &AntigravityTokens,
    key: &ProviderKeyRow,
    cloudcode: &CloudCode,
    dns: Dns,
    proxy: Option<&ProxySpec>,
) -> Option<KeyQuota> {
    let bearer = tokens.resolve(pool, key.id, proxy).await.ok()?;
    let project = cloudcode
        .load_code_assist(&bearer.access_token, dns, proxy)
        .await
        .ok()?;
    let project_id = project.id.as_deref().unwrap_or(&bearer.project_id);
    let buckets = cloudcode
        .retrieve_user_quota_summary(&bearer.access_token, project_id, dns, proxy)
        .await
        .ok()?;
    let windows = buckets
        .into_iter()
        .filter_map(|bucket| {
            let remaining = bucket.remaining_fraction?;
            let used_pct = (1.0 - remaining.clamp(0.0, 1.0)) * 100.0;
            let period_minutes = bucket
                .reset_time
                .map(|_| match bucket.window.as_deref() {
                    Some(window) if window.eq_ignore_ascii_case("1h") => 60,
                    Some(window) if window.eq_ignore_ascii_case("1w") => 7 * 24 * 60,
                    _ => 0,
                })
                .filter(|minutes| *minutes > 0);
            Some(QuotaWindow {
                name: bucket.display_name,
                used_pct,
                resets_at: bucket.reset_time,
                period_minutes,
                total: None,
                used: None,
            })
        })
        .collect();
    Some(KeyQuota {
        windows,
        balance: None,
        plan: project.tier,
        details: Vec::new(),
        active_until: None,
        codex_resets: None,
        account_email: None,
    })
}
