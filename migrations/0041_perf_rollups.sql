-- Incremental rollup tables and gateway_keys.last_used_at backfill for
-- sub-millisecond admin/bootstrap queries without scanning gateway_requests
-- or gateway_key_quota_history.
SET LOCAL lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS public.gateway_model_last_ok (
    provider_key_id bigint NOT NULL,
    served_model text NOT NULL CHECK (served_model <> ''),
    last_ok timestamptz NOT NULL,
    PRIMARY KEY (provider_key_id, served_model)
);

INSERT INTO public.gateway_model_last_ok (provider_key_id, served_model, last_ok)
SELECT provider_key_id, served_model, MAX(ts) AS last_ok
  FROM public.gateway_requests
 WHERE error IS NULL
   AND provider_key_id IS NOT NULL
   AND served_model IS NOT NULL
   AND served_model <> ''
   AND ts > now() - interval '30 days'
 GROUP BY provider_key_id, served_model
ON CONFLICT (provider_key_id, served_model) DO UPDATE
  SET last_ok = GREATEST(public.gateway_model_last_ok.last_ok, EXCLUDED.last_ok);

CREATE TABLE IF NOT EXISTS public.gateway_key_quota_hourly (
    key_id bigint NOT NULL REFERENCES public.gateway_provider_keys(id) ON DELETE CASCADE,
    window_name text NOT NULL,
    bucket_hour timestamptz NOT NULL,
    used_pct double precision NOT NULL,
    probed_at timestamptz NOT NULL,
    PRIMARY KEY (key_id, window_name, bucket_hour)
);

CREATE INDEX IF NOT EXISTS idx_gateway_key_quota_hourly_probed_at
    ON public.gateway_key_quota_hourly (probed_at DESC);

INSERT INTO public.gateway_key_quota_hourly (key_id, window_name, bucket_hour, used_pct, probed_at)
SELECT DISTINCT ON (
           key_id,
           window_name,
           date_trunc('hour', probed_at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'
       )
       key_id,
       window_name,
       date_trunc('hour', probed_at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS bucket_hour,
       used_pct,
       probed_at
  FROM public.gateway_key_quota_history
 WHERE probed_at >= now() - interval '45 days'
 ORDER BY key_id,
          window_name,
          date_trunc('hour', probed_at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC',
          probed_at DESC,
          id DESC
ON CONFLICT (key_id, window_name, bucket_hour) DO UPDATE
  SET used_pct = EXCLUDED.used_pct,
      probed_at = EXCLUDED.probed_at
WHERE public.gateway_key_quota_hourly.probed_at < EXCLUDED.probed_at;

ALTER TABLE public.gateway_keys
    ADD COLUMN IF NOT EXISTS last_used_at timestamptz;

UPDATE public.gateway_keys k
   SET last_used_at = GREATEST(
       k.last_used_at,
       (SELECT MAX(r.ts) FROM public.gateway_requests r WHERE r.gateway_key_id = k.id)
   )
 WHERE EXISTS (SELECT 1 FROM public.gateway_requests r WHERE r.gateway_key_id = k.id);
