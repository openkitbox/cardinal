pub use cardinal_api::store::{ModelPrice, ModelSuccessRow, PriceRow, PriceTier};
use sqlx::PgPool;

async fn load_price_row(
    pool: &PgPool,
    provider_id: i64,
    model: &str,
) -> anyhow::Result<Option<PriceRow>> {
    Ok(
    sqlx::query_as::<_, PriceRow>(
      "SELECT input_usd::float8, output_usd::float8, cache_read_usd::float8, cache_write_usd::float8,
            cache_write_1h_usd::float8, tiers::text
         FROM gateway_model_prices WHERE provider_id = $1 AND model = $2",
    )
    .bind(provider_id)
    .bind(model)
    .fetch_optional(pool)
    .await?,
  )
}

/// The effective price for a call to `model` through provider `provider_id`:
/// the provider-scoped row when one exists, else the global row (a relay
/// marking a model up gets its own row, everyone else shares the flat one).
pub async fn get_price(
    pool: &PgPool,
    provider_id: i64,
    model: &str,
) -> anyhow::Result<Option<ModelPrice>> {
    if let Some(row) = load_price_row(pool, provider_id, model).await? {
        return ModelPrice::parse_price_row(model, row).map(Some);
    }
    match load_price_row(pool, 0, model).await? {
        Some(row) => ModelPrice::parse_price_row(model, row).map(Some),
        None => Ok(None),
    }
}

/// Catalog sync write (prices.rs): fill or refresh the GLOBAL row for a
/// model, but only when no manual price owns it — a config-seeded price is
/// the user's word and always beats the catalog.
/// Flat prices only: models.dev lists no tiers.
pub async fn upsert_catalog_price(
    pool: &PgPool,
    model: &str,
    input_usd: f64,
    output_usd: f64,
    cache_read_usd: f64,
    cache_write_usd: f64,
) -> anyhow::Result<()> {
    sqlx::query(
    "INSERT INTO gateway_model_prices (provider_id, model, input_usd, output_usd, cache_read_usd, cache_write_usd, source)
           VALUES (0, $1, $2, $3, $4, $5, 'catalog')
           ON CONFLICT (provider_id, model) DO UPDATE SET
             input_usd = EXCLUDED.input_usd, output_usd = EXCLUDED.output_usd,
             cache_read_usd = EXCLUDED.cache_read_usd, cache_write_usd = EXCLUDED.cache_write_usd,
             cache_write_1h_usd = NULL, tiers = NULL,
             updated_at = now()
           WHERE gateway_model_prices.source = 'catalog'",
  )
  .bind(model)
  .bind(input_usd)
  .bind(output_usd)
  .bind(cache_read_usd)
  .bind(cache_write_usd)
  .execute(pool)
  .await?;
    Ok(())
}

/// The models worth pricing from the catalog: everything actually served
/// recently (so a new upstream model gets priced after its first call) plus
/// every model holding a catalog row (so its price stays fresh). Manual rows
/// are excluded nowhere — the upsert itself refuses to touch them.
pub async fn served_models_for_pricing(pool: &PgPool) -> anyhow::Result<Vec<String>> {
    let models = sqlx::query_scalar(
        "SELECT model FROM public.gateway_model_prices WHERE source = 'catalog'
           UNION
           SELECT DISTINCT served_model FROM public.gateway_model_last_ok
            WHERE last_ok > now() - interval '30 days'
           UNION
           SELECT DISTINCT served_model FROM public.gateway_usage_hourly
            WHERE hour > now() - interval '30 days'
              AND served_model IS NOT NULL AND served_model <> ''",
    )
    .fetch_all(pool)
    .await?;
    Ok(models)
}

/// Latest successful request time per (key, served model), for the routes
/// stage's "上次成功" marker on idle entries.
pub async fn last_model_success(pool: &PgPool) -> anyhow::Result<Vec<ModelSuccessRow>> {
    let rows = sqlx::query_as::<_, ModelSuccessRow>(
        "SELECT provider_key_id AS key_id, served_model, last_ok
           FROM public.gateway_model_last_ok
          WHERE last_ok > now() - interval '30 days'",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}
