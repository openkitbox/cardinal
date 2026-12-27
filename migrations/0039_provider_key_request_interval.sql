ALTER TABLE public.gateway_provider_keys
    ADD COLUMN IF NOT EXISTS request_interval_ms integer;

ALTER TABLE public.gateway_provider_keys
    DROP CONSTRAINT IF EXISTS gateway_provider_keys_request_interval_ms_check;

ALTER TABLE public.gateway_provider_keys
    ADD CONSTRAINT gateway_provider_keys_request_interval_ms_check
    CHECK ((request_interval_ms IS NULL) OR (request_interval_ms > 0));
