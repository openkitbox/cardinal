ALTER TABLE public.gateway_provider_keys
    DROP CONSTRAINT IF EXISTS gateway_provider_keys_auth_kind_check;

ALTER TABLE public.gateway_provider_keys
    ADD CONSTRAINT gateway_provider_keys_auth_kind_check
    CHECK (auth_kind = ANY (ARRAY[
        'static'::text,
        'kiro_oidc'::text,
        'opencode_oauth'::text,
        'cursor_oauth'::text,
        'openai_oauth'::text,
        'workbuddy_oauth'::text,
        'antigravity_oauth'::text,
        'zcode_oauth'::text
    ]));

ALTER TABLE public.gateway_provider_keys
    DROP CONSTRAINT IF EXISTS gateway_provider_keys_oauth_check;

ALTER TABLE public.gateway_provider_keys
    ADD CONSTRAINT gateway_provider_keys_oauth_check
    CHECK (
        (auth_kind = 'static' AND oauth IS NULL)
        OR (
            auth_kind IN ('kiro_oidc', 'opencode_oauth')
            AND api_key IS NULL
            AND oauth IS NOT NULL
            AND jsonb_typeof(oauth) = 'object'
        )
        OR (
            auth_kind = 'cursor_oauth'
            AND api_key IS NULL
            AND oauth IS NOT NULL
            AND jsonb_typeof(oauth) = 'object'
            AND oauth ? 'access_token'
            AND oauth ? 'refresh_token'
            AND oauth ? 'expires_at'
        )
        OR (
            auth_kind = 'openai_oauth'
            AND api_key IS NULL
            AND oauth IS NOT NULL
            AND jsonb_typeof(oauth) = 'object'
            AND oauth ? 'access_token'
            AND oauth ? 'refresh_token'
            AND oauth ? 'expires_at'
            AND oauth ? 'account_id'
        )
        OR (
            auth_kind = 'workbuddy_oauth'
            AND api_key IS NULL
            AND oauth IS NOT NULL
            AND jsonb_typeof(oauth) = 'object'
            AND oauth ? 'access_token'
            AND oauth ? 'refresh_token'
            AND oauth ? 'expires_at'
            AND oauth ? 'uid'
        )
        OR (
            auth_kind = 'antigravity_oauth'
            AND api_key IS NULL
            AND oauth IS NOT NULL
            AND jsonb_typeof(oauth) = 'object'
            AND jsonb_typeof(oauth -> 'access_token') = 'string'
            AND length(btrim(oauth ->> 'access_token')) > 0
            AND jsonb_typeof(oauth -> 'refresh_token') = 'string'
            AND oauth ->> 'refresh_token' LIKE '1//%'
            AND length(oauth ->> 'refresh_token') > 4
            AND jsonb_typeof(oauth -> 'expires_at') = 'string'
            AND length(btrim(oauth ->> 'expires_at')) > 0
            AND oauth ->> 'client_kind' IN ('personal', 'business')
            AND jsonb_typeof(oauth -> 'project_id') = 'string'
            AND length(btrim(oauth ->> 'project_id')) > 0
        )
        OR (
            auth_kind = 'zcode_oauth'
            AND api_key IS NULL
            AND oauth IS NOT NULL
            AND jsonb_typeof(oauth) = 'object'
            AND oauth ->> 'provider' IN ('zai', 'bigmodel', 'zai_cn')
            AND oauth ->> 'family' IN ('zai', 'bigmodel')
            AND oauth ->> 'plan' IN ('individual', 'team', 'start')
            AND jsonb_typeof(oauth -> 'zcode_jwt') = 'string'
            AND length(btrim(oauth ->> 'zcode_jwt')) > 0
            AND jsonb_typeof(oauth -> 'access_token') = 'string'
            AND length(btrim(oauth ->> 'access_token')) > 0
            AND jsonb_typeof(oauth -> 'account_id') = 'string'
            AND length(btrim(oauth ->> 'account_id')) > 0
        )
    );
