//! Thin HTTP client for the standalone Cardinal gateway. NSH's `fetch` does
//! the work directly, without a Rust extension.

import type { AuthProviderView, PortalSettingsView } from "./portal";

export interface Provider {
  id: number;
  name: string;
  protocol: string;
  base_url: string;
  auth_scheme: string;
  dns: string;
  enabled: boolean;
}

export interface ProviderKey {
  id: number;
  provider_id: number;
  label: string;
  enabled: boolean;
  position: number;
  auth_kind: string;
  max_concurrency?: number | null;
  inflight?: number | null;
  archived_at?: string | null;
  account?: string | null;
  email?: string | null;
  plan_type?: string | null;
  organization?: string | null;
  rest_on_429?: boolean;
  proxy_configured?: boolean;
  models?: unknown[] | null;
  allowed_models?: string[] | null;
}

export interface AccountModel {
  id: string;
  service_tiers?: string[];
}

export interface RouteEntry {
  key_id: number;
  model: string;
  weight?: number;
  label?: string | null;
  paused?: boolean;
  max_concurrency?: number | null;
  service_tier?: string;
  rules?: Array<Record<string, unknown>>;
  fallback?: boolean;
}

export interface RouteRow {
  alias: string;
  entries: RouteEntry[];
  strategy: string;
  note?: string | null;
  context_window?: number | null;
  efforts?: string[] | null;
  sticky?: boolean;
}

export interface GatewayKey {
  id: number;
  key: string;
  label: string;
  enabled: boolean;
  login: string;
  user_id: number;
  spent_microus: number;
  created_at?: string;
  created_by?: string;
  disabled_at?: string | null;
  quota_microus: number | null;
  expires_at?: string | null;
  last_used_at?: string | null;
  route_aliases?: string[] | null;
}

/** Display-only quota data from the existing admin bootstrap. */
export interface QuotaWindow {
  name: string;
  used_pct: number;
  resets_at?: string | null;
  period_minutes?: number | null;
  total?: string | null;
  used?: string | null;
}

export interface Balance {
  amount: number;
  symbol: string;
}

export interface CodexResetDisplay {
  status: string;
  reset_type?: string | null;
  granted_at?: string | null;
  expires_at?: string | null;
  title?: string | null;
  description?: string | null;
}

export interface CodexResetSummary {
  available_count: number;
  credits?: CodexResetDisplay[];
}

/** Short-lived action details, unlike the display-only quota snapshot. */
export interface OpenaiResetCredit {
  id: string;
  status: string;
  reset_type: string | null;
  granted_at: string | null;
  expires_at: string | null;
  title: string | null;
  description: string | null;
}

export interface OpenaiResetDetails {
  available_count: number;
  credits: OpenaiResetCredit[];
}

export interface OpenaiResetConsumeBody {
  redeem_request_id: string;
  credit_id?: string | null;
}

export type OpenaiResetOutcome =
  | { outcome: "reset"; windows_reset: string[] }
  | { outcome: "already_redeemed" }
  | { outcome: "nothing_to_reset" }
  | { outcome: "no_credit" }
  | { outcome: "unknown" };

export interface KeyQuota {
  windows: QuotaWindow[];
  balance?: Balance | null;
  plan?: string | null;
  details?: string[];
  codex_resets?: CodexResetSummary | null;
  active_until?: string | null;
  account_email?: string | null;
}

export interface KeyQuotaSnapshotRow {
  key_id: number;
  fetched_at: string;
  quota: KeyQuota;
}

export interface QuotaHistoryPoint {
  key_id: number;
  window_name: string;
  used_pct: number;
  probed_at: string;
}

export interface BalanceHistoryPoint {
  key_id: number;
  amount: number;
  opens_segment: boolean;
  topup?: number | null;
  probed_at: string;
}

export interface KeyGroupView {
  id: number;
  name: string;
  key_ids: number[];
}

export interface RestRow {
  key_id: number;
  provider_id?: number;
  model?: string | null;
  rest_until: string;
  reason?: string | null;
  provider_name?: string;
  key_label?: string;
}

export interface ModelSuccessRow {
  key_id: number;
  served_model: string;
  last_ok: string;
}

export interface Bootstrap {
  providers: Provider[];
  keys: ProviderKey[];
  routes: RouteRow[];
  gateway_keys: GatewayKey[];
  rests?: RestRow[];
  quota_snapshots?: KeyQuotaSnapshotRow[];
  quota_history?: QuotaHistoryPoint[];
  balance_history?: BalanceHistoryPoint[];
  model_success?: ModelSuccessRow[];
  key_groups?: KeyGroupView[];
  route_efforts?: Record<string, string[]>;
}

export interface UsageWindow {
  requests: number;
  failed: number;
  input_tokens: number;
  output_tokens: number;
  cached_input_tokens: number;
  cost_usd: number | null;
  charged_microus: number;
  timed_output: number;
  timed_ms: number;
  unpriced?: number;
  decode_ms?: number;
}

export interface RequestRow {
  id: number;
  ts: string;
  alias?: string | null;
  model?: string | null;
  served_model?: string | null;
  status: number;
  input_tokens?: number | null;
  output_tokens?: number | null;
  total_ms?: number | null;
  cost_usd?: number | null;
  error?: string | null;
  key_label?: string | null;
  caller_key?: string | null;
  request_id?: string | null;
  cached_input_tokens?: number | null;
  cache_creation_input_tokens?: number | null;
  ttft_ms?: number | null;
  protocol?: string | null;
  client_protocol?: string | null;
  effort?: string | null;
  agent?: string | null;
  login?: string | null;
  charged_microus?: number | null;
  rate_bp?: number | null;
  provider_id?: number | null;
  provider_key_id?: number | null;
  user_id?: number | null;
  gateway_key_id?: number | null;
}

export interface UserRow {
  id: number;
  login: string;
  display_name?: string | null;
  enabled: boolean;
  group_id?: number | null;
  group_name?: string | null;
  group_rate_bp?: number | null;
  rpm?: number | null;
  rate_bp?: number | null;
  max_concurrent?: number | null;
  balance_microus?: number | null;
  route_aliases?: string[] | null;
  created_at?: string;
}

export interface GroupRow {
  id: number;
  name: string;
  rate_bp?: number | null;
  route_aliases?: string[] | null;
  user_count?: number;
}

export interface Items<T> {
  items: T[];
}

export interface UsageQueryOptions {
  since?: string;
  until?: string;
  keyId?: number;
  userId?: number;
  caller?: "null";
  signal?: AbortSignal;
}

function usageParams(days: number, options: UsageQueryOptions): URLSearchParams {
  const params = new URLSearchParams({ days: String(days) });
  if (options.since !== undefined) params.set("since", options.since);
  if (options.until !== undefined) params.set("until", options.until);
  if (options.keyId !== undefined) params.set("key_id", String(options.keyId));
  if (options.userId !== undefined) params.set("user_id", String(options.userId));
  if (options.caller !== undefined) params.set("caller", options.caller);
  return params;
}

export class GatewayError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

export class Gateway {
  constructor(
    readonly baseUrl: string,
    readonly adminKey: string,
  ) {}

  private async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const headers = new Headers(init.headers);
    headers.set("Authorization", `Bearer ${this.adminKey}`);
    if (init.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
    let response: Response;
    try {
      response = await fetch(`${this.baseUrl}${path}`, { ...init, headers });
    } catch (error) {
      throw new Error(`无法连接网关 ${this.baseUrl}：${String(error)}`);
    }
    if (!response.ok) {
      const body = await response.text();
      throw new GatewayError(response.status, body || `HTTP ${response.status}`);
    }
    const body = await response.text();
    // DELETE answers 204 with no body; JSON.parse("") would turn a successful
    // write into an error.
    return (body ? JSON.parse(body) : undefined) as T;
  }

  bootstrap(): Promise<Bootstrap> {
    return this.request<Bootstrap>("/api/bootstrap");
  }

  async accountModels(keyId: number): Promise<AccountModel[]> {
    let models: unknown;
    try {
      models = await this.request<unknown>(`/api/keys/${keyId}/models`);
    } catch (cause) {
      throw new Error(cause instanceof GatewayError ? `模型读取失败 HTTP ${cause.status}` : "模型读取失败");
    }
    if (!Array.isArray(models) || !models.every(model => model && typeof model === "object" && typeof model.id === "string")) {
      throw new Error("模型列表格式错误");
    }
    return models as AccountModel[];
  }

  usageWindow(days = 1, options: UsageQueryOptions = {}): Promise<UsageWindow> {
    return this.request<UsageWindow>(`/api/usage/window?${usageParams(days, options)}`, { signal: options.signal });
  }

  usageTrend(days = 1, split = "route", options: UsageQueryOptions & { offsetSeconds?: number } = {}): Promise<Items<Record<string, unknown>>> {
    const params = usageParams(days, options);
    params.set("split", split);
    if (options.offsetSeconds !== undefined) params.set("offset_seconds", String(options.offsetSeconds));
    return this.request<Items<Record<string, unknown>>>(`/api/usage/trend?${params}`, { signal: options.signal });
  }

  requests(limit = 50, status = "all", extra: { keyId?: number; userId?: number; since?: string; until?: string; beforeId?: number } = {}): Promise<Items<RequestRow>> {
    const params = new URLSearchParams({ limit: String(limit), status });
    if (extra.keyId !== undefined) params.set("key_id", String(extra.keyId));
    if (extra.userId !== undefined) params.set("user_id", String(extra.userId));
    if (extra.since) params.set("since", extra.since);
    if (extra.until) params.set("until", extra.until);
    if (extra.beforeId !== undefined) params.set("before_id", String(extra.beforeId));
    return this.request<Items<RequestRow>>(`/api/requests?${params.toString()}`);
  }

  users(): Promise<Items<UserRow>> {
    return this.request<Items<UserRow>>("/api/users");
  }

  user(id: number): Promise<UserRow> {
    return this.request<UserRow>(`/api/users/${id}`);
  }

  gatewayKeys(userId: number): Promise<Items<GatewayKey>> {
    return this.request<Items<GatewayKey>>(`/api/gateway-keys?user_id=${userId}`);
  }

  groups(): Promise<Items<GroupRow>> {
    return this.request<Items<GroupRow>>("/api/user-groups");
  }

  requestBodies(id: number): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(`/api/requests/${id}/bodies`);
  }
  trace(requestId: string): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(`/api/traces/${encodeURIComponent(requestId)}`);
  }

  portalSettings(): Promise<PortalSettingsView> {
    return this.request<PortalSettingsView>("/api/portal/settings");
  }

  savePortalSettings(body: Omit<PortalSettingsView, "updated_at">): Promise<PortalSettingsView> {
    return this.request<PortalSettingsView>("/api/portal/settings", { method: "PUT", body: JSON.stringify(body) });
  }

  portalProviders(): Promise<AuthProviderView[]> {
    return this.request<AuthProviderView[]>("/api/portal/providers");
  }

  savePortalProvider(provider: string, body: Record<string, unknown>): Promise<AuthProviderView> {
    return this.request<AuthProviderView>(`/api/portal/providers/${encodeURIComponent(provider)}`, {
      method: "PUT",
      body: JSON.stringify(body),
    });
  }

  deletePortalProvider(provider: string): Promise<void> {
    return this.request<void>(`/api/portal/providers/${encodeURIComponent(provider)}`, { method: "DELETE" });
  }

  async setProviderEnabled(id: number, enabled: boolean): Promise<void> {
    // The wire has no enabled-only verb: PATCH replaces the endpoint config.
    const row = await this.request<Provider>(`/api/providers/${id}`);
    await this.patchProvider(id, {
      name: row.name,
      protocol: row.protocol,
      base_url: row.base_url,
      auth_scheme: row.auth_scheme,
      dns: row.dns,
      enabled,
    });
  }

  setKeyEnabled(providerId: number, keyId: number, enabled: boolean): Promise<void> {
    return this.request<void>(`/api/providers/${providerId}/keys/${keyId}`, {
      method: "PATCH",
      body: JSON.stringify({ enabled }),
    });
  }

  setGatewayKeyEnabled(id: number, enabled: boolean): Promise<void> {
    return this.patchGatewayKey(id, { enabled });
  }

  /* ---------------- users, groups and balances ---------------- */

  createUser(body: Record<string, unknown>): Promise<UserRow> {
    return this.request<UserRow>("/api/users", { method: "POST", body: JSON.stringify(body) });
  }
  patchUser(id: number, body: Record<string, unknown>): Promise<UserRow> {
    return this.request<UserRow>(`/api/users/${id}`, { method: "PATCH", body: JSON.stringify(body) });
  }
  createGroup(body: Record<string, unknown>): Promise<GroupRow> {
    return this.request<GroupRow>("/api/user-groups", { method: "POST", body: JSON.stringify(body) });
  }
  patchGroup(id: number, body: Record<string, unknown>): Promise<GroupRow> {
    return this.request<GroupRow>(`/api/user-groups/${id}`, { method: "PATCH", body: JSON.stringify(body) });
  }
  creditUser(id: number, kind: "topup" | "adjust", amountUsd: string, note: string): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(`/api/users/${id}/${kind}`, {
      method: "POST",
      body: JSON.stringify({ amount_usd: amountUsd, note }),
    });
  }
  userEntries(id: number, limit = 50, beforeId?: number): Promise<Items<Record<string, unknown>>> {
    const params = new URLSearchParams({ limit: String(limit) });
    if (beforeId !== undefined) params.set("before_id", String(beforeId));
    return this.request<Items<Record<string, unknown>>>(`/api/users/${id}/entries?${params}`);
  }
  reconcileUser(id: number): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(`/api/users/${id}/reconcile`);
  }

  /* ---------------- gateway keys ---------------- */

  createGatewayKey(body: Record<string, unknown>): Promise<{ key: string }> {
    return this.request<{ key: string }>("/api/gateway-keys", { method: "POST", body: JSON.stringify(body) });
  }
  patchGatewayKey(id: number, body: Record<string, unknown>): Promise<void> {
    return this.request<void>(`/api/gateway-keys/${id}`, { method: "PATCH", body: JSON.stringify(body) });
  }

  /* ---------------- providers and upstream keys ---------------- */

  createProvider(body: Record<string, unknown>): Promise<{ id: number }> {
    return this.request<{ id: number }>("/api/providers", { method: "POST", body: JSON.stringify(body) });
  }
  patchProvider(id: number, body: Record<string, unknown>): Promise<void> {
    return this.request<void>(`/api/providers/${id}`, { method: "PATCH", body: JSON.stringify(body) });
  }
  deleteProvider(id: number): Promise<void> {
    return this.request<void>(`/api/providers/${id}`, { method: "DELETE" });
  }
  createUpstreamKey(providerId: number, body: Record<string, unknown>): Promise<{ id: number }> {
    return this.request<{ id: number }>(`/api/providers/${providerId}/keys`, { method: "POST", body: JSON.stringify(body) });
  }
  patchUpstreamKey(providerId: number, keyId: number, body: Record<string, unknown>): Promise<void> {
    return this.request<void>(`/api/providers/${providerId}/keys/${keyId}`, { method: "PATCH", body: JSON.stringify(body) });
  }
  deleteUpstreamKey(providerId: number, keyId: number): Promise<void> {
    return this.request<void>(`/api/providers/${providerId}/keys/${keyId}`, { method: "DELETE" });
  }
  revealUpstreamKey(providerId: number, keyId: number): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(`/api/providers/${providerId}/keys/${keyId}/reveal`);
  }
  /** A saved key's model catalogue; the server re-probes the provider, so this
   *  is a write as well as a read (it refreshes the persisted snapshot). */
  probeKey(keyId: number): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(`/api/keys/${keyId}/models`);
  }
  /** Probe a not-yet-saved key against a provider spec (the server's
   *  `ProviderSpecBody` + `api_key` shape); returns the model list. */
  validateKey(
    spec: { name: string; protocol: string; base_url: string; auth_scheme?: string; dns?: string },
    apiKey: string,
    proxyUrl?: string | null,
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>("/api/keys/validate", {
      method: "POST",
      body: JSON.stringify({
        name: spec.name,
        protocol: spec.protocol,
        base_url: spec.base_url,
        auth_scheme: spec.auth_scheme ?? "bearer",
        dns: spec.dns ?? "overseas",
        enabled: true,
        api_key: apiKey,
        ...(proxyUrl ? { proxy_url: proxyUrl } : {}),
      }),
    });
  }
  keyGroups(): Promise<Items<{ id: number; name: string }>> {
    return this.request<Items<{ id: number; name: string }>>("/api/key-groups");
  }
  createKeyGroup(name: string): Promise<{ id: number }> {
    return this.request<{ id: number }>("/api/key-groups", { method: "POST", body: JSON.stringify({ name }) });
  }
  renameKeyGroup(id: number, name: string): Promise<void> {
    return this.request<void>(`/api/key-groups/${id}`, { method: "PATCH", body: JSON.stringify({ name }) });
  }
  deleteKeyGroup(id: number): Promise<void> {
    return this.request<void>(`/api/key-groups/${id}`, { method: "DELETE" });
  }
  reorderKeys(ids: number[]): Promise<void> {
    return this.request<void>("/api/keys/order", { method: "PUT", body: JSON.stringify({ ids }) });
  }
  quotas(): Promise<Items<Record<string, unknown>>> {
    return this.request<Items<Record<string, unknown>>>("/api/quotas");
  }
  refreshQuota(keyId: number): Promise<Record<string, unknown> | null> {
    return this.request<Record<string, unknown> | null>(`/api/keys/${keyId}/quota`);
  }
  openaiResetDetails(providerId: number, keyId: number): Promise<OpenaiResetDetails> {
    return this.request<OpenaiResetDetails>(`/api/providers/${providerId}/keys/${keyId}/openai-resets`);
  }
  consumeOpenaiReset(providerId: number, keyId: number, body: OpenaiResetConsumeBody): Promise<OpenaiResetOutcome> {
    return this.request<OpenaiResetOutcome>(`/api/providers/${providerId}/keys/${keyId}/openai-resets/consume`, {
      method: "POST",
      body: JSON.stringify(body),
    });
  }
  clearRest(keyId: number): Promise<void> {
    return this.request<void>(`/api/rests/keys/${keyId}`, { method: "DELETE" });
  }
  clearProviderRests(providerId: number): Promise<void> {
    return this.request<void>(`/api/rests/providers/${providerId}`, { method: "DELETE" });
  }

  /* ---------------- routes ---------------- */

  putRoute(alias: string, body: Record<string, unknown>): Promise<void> {
    return this.request<void>(`/api/routes/${encodeURIComponent(alias)}`, { method: "PUT", body: JSON.stringify(body) });
  }
  deleteRoute(alias: string): Promise<void> {
    return this.request<void>(`/api/routes/${encodeURIComponent(alias)}`, { method: "DELETE" });
  }

  /* ---------------- device / OAuth login flows ---------------- */

  /** Start a login flow. Every kind is provider-scoped except the OpenAI Codex
   *  one: its start endpoint is fixed and takes the provider in the body. */
  loginStart(kind: string, providerId: number, body: Record<string, unknown>): Promise<Record<string, unknown>> {
    if (kind === "openai")
      return this.request<Record<string, unknown>>("/api/openai-logins", {
        method: "POST",
        body: JSON.stringify({ ...body, provider_id: providerId }),
      });
    return this.request<Record<string, unknown>>(`/api/providers/${providerId}/${kind}-login`, {
      method: "POST",
      body: JSON.stringify(body),
    });
  }
  loginStatus(kind: string, session: string): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(`/api/${kind}-logins/${encodeURIComponent(session)}`);
  }
  cancelLogin(kind: string, session: string): Promise<void> {
    return this.request<void>(`/api/${kind}-logins/${encodeURIComponent(session)}`, { method: "DELETE" });
  }
  importKiro(providerId: number, body: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(`/api/providers/${providerId}/kiro-import`, { method: "POST", body: JSON.stringify(body) });
  }
  importAntigravity(providerId: number, body: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(`/api/providers/${providerId}/antigravity-import`, { method: "POST", body: JSON.stringify(body) });
  }
  selectZcodeTeam(session: string, body: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(`/api/zcode-logins/${encodeURIComponent(session)}/select`, {
      method: "POST",
      body: JSON.stringify(body),
    });
  }

  /** Live attempt feed. Returns a disposer. Callers decide when to subscribe:
   *  an open SSE stream is a deliberate choice, not a startup side effect. */
  subscribeActivity(onEvent: (event: Record<string, unknown>) => void, onError: (message: string) => void): () => void {
    const controller = new AbortController();
    let stopped = false;
    void (async () => {
      try {
        const response = await fetch(`${this.baseUrl}/api/activity`, {
          headers: { Authorization: `Bearer ${this.adminKey}`, Accept: "text/event-stream" },
          signal: controller.signal,
        });
        if (!response.ok || !response.body) {
          onError(`实时流 HTTP ${response.status}`);
          return;
        }
        const decoder = new TextDecoder();
        let pending = "";
        for await (const chunk of response.body) {
          if (stopped) break;
          pending += decoder.decode(chunk, { stream: true });
          let boundary = pending.indexOf("\n\n");
          while (boundary >= 0) {
            const frame = pending.slice(0, boundary);
            pending = pending.slice(boundary + 2);
            const data = frame
              .split("\n")
              .filter((line) => line.startsWith("data:"))
              .map((line) => line.slice(5).trimStart())
              .join("\n");
            if (data && data !== "[connected]") {
              try {
                onEvent(JSON.parse(data) as Record<string, unknown>);
              } catch {
                // Keep-alives and partial frames are not attempt events.
              }
            }
            boundary = pending.indexOf("\n\n");
          }
        }
        if (!stopped) onError("实时流已断开");
      } catch (error) {
        if (!stopped) onError(String(error));
      }
    })();
    return () => {
      stopped = true;
      controller.abort();
    };
  }
}
