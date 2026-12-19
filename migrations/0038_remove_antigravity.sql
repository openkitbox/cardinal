-- Hold the account lock through the provider emptiness check: a concurrent
-- insert must not be lost to ON DELETE CASCADE. SQLx wraps this file in one transaction.
ALTER TABLE public.gateway_provider_keys
    DROP CONSTRAINT gateway_provider_keys_auth_kind_check,
    DROP CONSTRAINT gateway_provider_keys_oauth_check;

-- Rebuild only affected aliases. JSONB equality matches numeric IDs without
-- casting malformed fields, and an emptied route keeps its alias.
LOCK TABLE public.gateway_routes IN SHARE ROW EXCLUSIVE MODE;
WITH removed AS (
    DELETE FROM public.gateway_provider_keys
     WHERE auth_kind = 'antigravity_oauth'
     RETURNING id
), rebuilt AS (
    SELECT r.alias, jsonb_agg(e.entry ORDER BY e.ord) FILTER (WHERE k.id IS NULL) AS entries
      FROM public.gateway_routes r
     CROSS JOIN LATERAL jsonb_array_elements(
         CASE WHEN jsonb_typeof(r.entries) = 'array' THEN r.entries ELSE '[]'::jsonb END
     ) WITH ORDINALITY AS e(entry, ord)
      LEFT JOIN removed k ON e.entry->'key_id' = to_jsonb(k.id)
     WHERE EXISTS (SELECT 1 FROM removed)
     GROUP BY r.alias
    HAVING count(k.id) > 0
)
UPDATE public.gateway_routes r
   SET entries = COALESCE(b.entries, '[]'::jsonb)
  FROM rebuilt b
 WHERE r.alias = b.alias;

-- Neither a shared Gemini endpoint nor the provider name alone identifies an account.
DELETE FROM public.gateway_providers p
 WHERE p.name = 'antigravity' AND p.protocol = 'gemini'
   AND NOT EXISTS (SELECT 1 FROM public.gateway_provider_keys k WHERE k.provider_id = p.id);

-- Keep the other credential shapes from 0035 unchanged.
ALTER TABLE public.gateway_provider_keys
    ADD CONSTRAINT gateway_provider_keys_auth_kind_check
    CHECK (auth_kind = ANY (ARRAY[
        'static'::text,
        'kiro_oidc'::text,
        'opencode_oauth'::text,
        'cursor_oauth'::text,
        'openai_oauth'::text,
        'workbuddy_oauth'::text,
        'zcode_oauth'::text
    ])),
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
