-- 0040_key_ignore_errors.sql
-- Per-account "ignore errors" switch: replaces the Kiro-only rest_on_429
-- column with a protocol-agnostic ignore_errors flag (default FALSE).
-- When TRUE, no failure class cools the account down or advances its
-- failure/rate streaks; 429 rate limits still retry in place before failing
-- over un-rested. Existing Kiro rest_on_429 = FALSE rows migrate to
-- ignore_errors = TRUE.
ALTER TABLE public.gateway_provider_keys
    ADD COLUMN ignore_errors BOOLEAN NOT NULL DEFAULT FALSE;

UPDATE public.gateway_provider_keys
    SET ignore_errors = TRUE
    WHERE NOT rest_on_429;

ALTER TABLE public.gateway_provider_keys
    DROP COLUMN rest_on_429;
