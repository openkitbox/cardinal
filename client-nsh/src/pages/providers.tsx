//! Account page owns edits, account selection and gateway writes.
import {
  type JSX,
  Text,
  View,
  signal,
  windowSize,
  computed,
  keymap,
  effect,
} from "nsh";
import { Menu, MenuItem, MenuSeparator, Submenu } from "nsh/base";
import { type Bootstrap, GatewayError, type Gateway, type Provider } from "../api";
import { Button, ConfirmButton, PageBody, Segment } from "../ui";
import { usePageActions } from "../page_actions";
import { notify } from "../toast";
import type { CodexResetActions } from "./codex_reset";
import {
  accounts,
  accountGroups,
  accountWidth,
  AccountCard,
  AccountList,
  providerTitle,
  type AccountView,
} from "./account_cards";
import { useAccountDrag } from "./account_drag";
import { reorderVisible, type CardDrop } from "./account_order";
import {
  AccountForm,
  type AccountDraft,
  Chip,
  customProviderBody,
  Entry,
  Panel,
  Row,
} from "./account_forms";
import {
  loginKindForName,
  offersDualMode,
  providerBodyFromSpec,
  resolveCatalogTarget,
  vendorKey,
  zcodeChoiceForName,
  kiroEndpoint,
} from "./catalog";
import { kiroImportLabels, parseKiroExport } from "./kiro_import";

interface ProviderDraft {
  id: number | null;
  name: string;
  protocol: string;
  baseUrl: string;
  authScheme: string;
  dns: string;
  enabled: boolean;
}
interface LoginState {
  kind: string;
  session: string;
  status: string;
  /** The HTTPS page that finishes this login, when the vendor's start or
   *  status answer named one; empty once the login is over. */
  url: string;
  /** A terminal state ends the wait: nothing more will arrive for the session. */
  terminal: boolean;
  /** Deadline (epoch ms) of the login page, from the start answer's
   *  `expires_in`; null when the vendor named none. The form counts down to
   *  it and the page auto-polls until the login ends. */
  expiresAt: number | null;
  /** How often to re-check the login while it waits (epoch ms cadence). */
  pollMs: number;
  /** Short code the browser asks the user to confirm (e.g. `VCWZ-SFTC`);
   *  empty when the vendor named none. Rendered separately from `status` so
   *  it can be copied on its own. */
  code: string;
  candidates: Array<Record<string, unknown>>;
  /** A re-login re-authorizes an existing account instead of creating one. */
  relogin: boolean;
}
/** The page a login answer names: `verification_url` when the vendor prefills a
 *  code, else `login_url` / `authorize_url`. Anything but an absolute HTTPS URL
 *  is refused here, so a malformed vendor answer cannot reach the UI as an
 *  openable link. */
const loginUrl = (r: Record<string, unknown>): string =>
  [r.verification_url, r.login_url, r.authorize_url].find(
    (v): v is string => typeof v === "string" && /^https:\/\//i.test(v),
  ) ?? "";
/** Seconds a login answer allows before its page stops working, when it
 *  named one. `expires_in` is the field every started-login answer shares. */
const loginExpiresAt = (r: Record<string, unknown>): number | null => {
  const seconds = typeof r.expires_in === "number" && r.expires_in > 0 ? r.expires_in : null;
  return seconds === null ? null : Date.now() + seconds * 1000;
};
/** Re-check cadence for a waiting login, from the vendor's own poll interval
 *  when it named one, clamped so a device flow is polled about every few
 *  seconds rather than hammered or left to manual clicking. */
const loginPollMs = (r: Record<string, unknown>): number => {
  const seconds =
    (typeof r.interval === "number" && r.interval > 0 ? r.interval : null) ??
    (typeof r.poll_interval_sec === "number" && r.poll_interval_sec > 0
      ? r.poll_interval_sec
      : null);
  return Math.min(10_000, Math.max(2_000, (seconds ?? 3) * 1000));
};
/** States after which the login will not change: the form stops polling and
 *  says why, preferring the gateway's own message when it sent one. */
const LOGIN_TERMINAL: Record<string, string> = {
  failed: "登录失败",
  expired: "登录已过期，请重新发起",
  cancelled: "登录已取消",
};
const loginKind = (p?: Provider) =>
  p ? loginKindForName(p.name) : "static";
/** The login flow a saved account's credential kind re-authenticates through.
 *  Exported for the dispatch test: a wrong entry sends the re-login to another
 *  provider's endpoint. */
const KIND_BY_AUTH: Record<string, string> = {
  static: "static",
  kiro_oidc: "kiro",
  opencode_oauth: "opencode",
  cursor_oauth: "cursor",
  openai_oauth: "openai",
  workbuddy_oauth: "workbuddy",
  antigravity_oauth: "antigravity",
  zcode_oauth: "zcode",
};
export const accountKind = (authKind: string) =>
  KIND_BY_AUTH[authKind] ?? "static";
const newDraft = (providerId: number, kind = "static"): AccountDraft => ({
  id: null,
  providerId,
  catalogName: "",
  credentialMode: "login",
  region: "domestic",
  codingPlan: false,
  zcodeFamily: "zai",
  zcodePlan: "individual",
  kiroApiRegion: "",
  kiroCount: 0,
  kiroItems: [],
  label: "",
  apiKey: "",
  concurrency: "",
  proxy: "",
  proxyClear: false,
  proxyConfigured: false,
  groupIds: [],
  models: [],
  catalog: [],
  kind,
  entrance: "",
  credential: "",
  authKind: "static",
  custom: false,
  customProtocol: "openai_chat",
  customBaseUrl: "",
  customDns: "overseas",
});
const providerDraft = (p?: Provider): ProviderDraft =>
  p
    ? {
        id: p.id,
        name: p.name,
        protocol: p.protocol,
        baseUrl: p.base_url,
        authScheme: p.auth_scheme,
        dns: p.dns,
        enabled: p.enabled,
      }
    : {
        id: null,
        name: "",
        protocol: "openai_chat",
        baseUrl: "",
        authScheme: "bearer",
        dns: "overseas",
      enabled: true,
      };

type AccountFilter = "all" | "ungrouped" | "archived" | `group:${number}` | `provider:${number}`;
interface FilterOption {
  id: AccountFilter;
  label: string;
  count: number;
}

function matchesFilter(row: AccountView, filter: AccountFilter): boolean {
  if (filter === "archived") return Boolean(row.key.archived_at);
  if (row.key.archived_at) return false;
  if (filter === "all") return true;
  if (filter === "ungrouped") return row.groups.length === 0;
  return filter === `provider:${row.key.provider_id}` || row.groups.some(g => filter === `group:${g.id}`);
}

export function ProvidersPage(props: {
  gateway: Gateway;
  bootstrap: () => Bootstrap | undefined;
  reload: () => void;
  resetActions: CodexResetActions;
  timezone?: string;
}): JSX.Element {
  const list = signal(false),
    selectedFilter = signal<AccountFilter>("all"),
    filtersOpen = signal(false),
    menu = signal<number | null>(null),
    confirmDelete = signal<number | null>(null),
    manage = signal(false);
  const draft = signal<AccountDraft | null>(null),
    providerEdit = signal<ProviderDraft | null>(null),
    groupName = signal("");
  const login = signal<LoginState | null>(null),
    preview = signal(""),
    error = signal(""),
    busy = signal(false);
  const providers = () => props.bootstrap()?.providers ?? [];
  const groups = () => accountGroups(props.bootstrap());
  const clock = signal(Date.now());
  const rows = computed(() => accounts(props.bootstrap(), clock()));
  // Cooldowns expire without a server push; arm the next rest deadline so the
  // card tag drops as soon as the cooldown actually ends.
  effect(() => {
    const now = clock();
    let next = Infinity;
    for (const rest of props.bootstrap()?.rests ?? []) {
      const until = Date.parse(rest.rest_until);
      if (Number.isFinite(until) && until > now && until < next) next = until;
    }
    if (!Number.isFinite(next)) return;
    const timer = setTimeout(() => clock.set(Date.now()), Math.min(2_147_483_647, Math.max(1, next - now)));
    return () => clearTimeout(timer);
  });
  const filterSections = computed(() => {
    const accounts = rows();
    const option = (id: AccountFilter, label: string): FilterOption => ({
      id, label, count: accounts.filter(row => matchesFilter(row, id)).length,
    });
    return [
      [option("all", "全部"), option("ungrouped", "未分组")],
      groups().map(g => option(`group:${g.id}`, g.name)),
      providers().map(p => option(`provider:${p.id}`, providerTitle(p.name))),
      [option("archived", "归档")],
    ].map(section => section.filter(item => item.id === "all" || item.count > 0)).filter(section => section.length > 0);
  });
  const currentFilter = computed(() => filterSections().flat().find(item => item.id === selectedFilter()) ?? filterSections()[0]![0]!);
  const filter = () => currentFilter().id;
  const visible = () => rows().filter(row => matchesFilter(row, filter()));
  const width = () => accountWidth(windowSize().width);
  const change = (patch: Partial<AccountDraft>) => {
    // Switching a dual-mode vendor to a pasted key abandons a waiting login
    // (GPUI's set_form_credential_mode), so its session cannot complete into
    // a credential the form no longer shows.
    if (patch.credentialMode === "apiKey") {
      const l = login();
      if (l?.session && !l.terminal)
        void props.gateway.cancelLogin(l.kind, l.session).catch(() => {});
      if (l) login.set(null);
    }
    draft.update((d) => (d ? { ...d, ...patch } : d));
  };
  /** Show the gateway's own validation message when it names the bad field;
   *  keep failures opaque only for transport/unexpected errors. */
  const fail = (cause?: unknown) => {
    if (cause instanceof GatewayError && cause.status < 500) {
      const detail = (cause.message.trim().split("\n")[0] ?? "").slice(0, 200);
      if (detail) {
        error.set(detail);
        return;
      }
    }
    error.set("操作失败，请检查配置后重试");
  };
  const run = async (action: () => Promise<unknown>, success?: () => void) => {
    busy.set(true);
    error.set("");
    try {
      await action();
      success?.();
      props.reload();
    } catch (cause) {
      fail(cause);
    } finally {
      busy.set(false);
    }
  };
  const close = () => {
    const l = login();
    // A finished session has nothing left to cancel and its DELETE answers 404.
    if (l?.session && !l.terminal)
      void props.gateway.cancelLogin(l.kind, l.session).catch(fail);
    draft.set(null);
    login.set(null);
    preview.set("");
    error.set("");
  };
  const add = (kind?: string) => {
    close();
    const provider =
      (kind ? providers().find((p) => p.name === kind) : undefined) ??
      providers().find((p) => p.name === "gemini") ??
      providers()[0];
    const catalogName =
      provider?.name ?? (kind === "opencode" ? "opencode-go" : kind ?? "gemini");
    const resolvedKind = kind === "opencode" ? "opencode" : loginKind(provider);
    draft.set({
      ...newDraft(provider?.id ?? 0, resolvedKind),
      catalogName,
      credentialMode: offersDualMode(catalogName)
        ? "login"
        : resolvedKind === "static"
          ? "apiKey"
          : "login",
      region: catalogName.includes("-intl") ? "international" : "domestic",
      codingPlan: catalogName.includes("-code"),
    });
    menu.set(null);
  };
  const edit = (row: AccountView) => {
    close();
    const k = row.key;
    const providerName =
      providers().find((p) => p.id === k.provider_id)?.name ?? "";
    const zc = zcodeChoiceForName(providerName);
    draft.set({
      ...newDraft(k.provider_id),
      catalogName: providerName,
      credentialMode:
        k.auth_kind === "static" && offersDualMode(providerName) ? "apiKey" : "login",
      region: providerName.includes("-intl") ? "international" : "domestic",
      codingPlan: providerName.includes("-code"),
      zcodeFamily: zc.family,
      zcodePlan: zc.plan,
      id: k.id,
      label: k.label,
      concurrency: k.max_concurrency == null ? "" : String(k.max_concurrency),
      proxyConfigured: Boolean(k.proxy_configured),
      groupIds: row.groups.map((g) => g.id),
      models: [...(k.allowed_models ?? [])],
      catalog: k.models ?? [],
      authKind: k.auth_kind,
      kind: accountKind(k.auth_kind),
    });
    menu.set(null);
    if (k.auth_kind === "static")
      void props.gateway
        .revealUpstreamKey(k.provider_id, k.id)
        .then((r) => {
          if (draft()?.id === k.id && typeof r.api_key === "string")
            preview.set(`${r.api_key.slice(0, 5)}...${r.api_key.slice(-4)}`);
        })
        .catch(() => {});
  };
  const reveal = () => {
    const d = draft();
    if (d?.id == null || d.authKind !== "static") return;
    void props.gateway
      .revealUpstreamKey(d.providerId, d.id)
      .then((r) => {
        if (draft()?.id === d.id && typeof r.api_key === "string")
          preview.set(r.api_key);
      })
      .catch(fail);
  };
  const select = (id: number, kind?: string, catalogName?: string) => {
    const provider = providers().find((p) => p.id === id);
    const name = provider?.name ?? catalogName ?? "";
    const resolvedKind = kind ?? loginKindForName(name);
    const cur = draft();
    const zc = vendorKey(name) === "zcode" ? zcodeChoiceForName(name) : null;
    // GPUI parity: an account-login vendor labels the new key after the
    // vendor when the operator has not typed a label yet.
    const targetName = resolveCatalogTarget({
      catalogName: name,
      region: cur?.region ?? "domestic",
      codingPlan: cur?.codingPlan ?? false,
      zcodeFamily: cur?.zcodeFamily ?? "zai",
      zcodePlan: cur?.zcodePlan ?? "individual",
    }).name;
    change({
      providerId: id,
      catalogName: catalogName ?? name,
      credentialMode: offersDualMode(name)
        ? "login"
        : resolvedKind === "static"
          ? "apiKey"
          : "login",
      kind: resolvedKind,
      region: name.includes("-intl") ? "international" : (cur?.region ?? "domestic"),
      codingPlan: name.includes("-code")
        ? true
        : vendorKey(name) === "zcode"
          ? false
          : (cur?.codingPlan ?? false),
      ...(zc ? { zcodeFamily: zc.family, zcodePlan: zc.plan } : {}),
      credential: "",
      apiKey: "",
      catalog: [],
      models: [],
      entrance: "",
      custom: false,
      kiroApiRegion: "",
      kiroCount: 0,
      kiroItems: [],
      ...(!cur?.label.trim() && loginKindForName(targetName) !== "static"
        ? { label: targetName }
        : {}),
    });
    login.set(null);
    preview.set("");
  };
  const selectCustom = () => {
    close();
    draft.set({ ...newDraft(0, "static"), custom: true });
    menu.set(null);
  };
  const probe = () => {
    const d = draft();
    if (!d) return;
    if (d.id === null) {
      const isStaticCreation =
        d.kind === "static" || d.credentialMode === "apiKey";
      if (!isStaticCreation || !d.apiKey.trim()) {
        error.set("请先填写 API Key，再获取模型（保存时也会自动校验）");
        return;
      }
      void run(async () => {
        const existingRow = providers().find((p) => p.id === d.providerId);
        const spec = d.custom
          ? customProviderBody({
              name: d.label.trim(),
              protocol: d.customProtocol,
              baseUrl: d.customBaseUrl,
              dns: d.customDns,
            })
          : providerBodyFromSpec(
              resolveCatalogTarget(
                {
                  catalogName: d.catalogName || existingRow?.name || "",
                  region: d.region,
                  codingPlan: d.codingPlan,
                  zcodeFamily: d.zcodeFamily,
                  zcodePlan: d.zcodePlan,
                },
                // Chips are the current choice: resolve from them, not a
                // previously selected row.
                undefined,
              ),
            );
        const result = await props.gateway.validateKey(
          {
            name: String(spec.name),
            protocol: String(spec.protocol),
            base_url: String(spec.base_url),
            auth_scheme: String(spec.auth_scheme ?? "bearer"),
            dns: String(spec.dns ?? "overseas"),
          },
          d.apiKey.trim(),
          d.proxy.trim() || null,
        );
        const models = Array.isArray(result) ? result : result.models;
        if (Array.isArray(models) && models.length && draft()?.apiKey === d.apiKey)
          change({ catalog: models });
      });
      return;
    }
    void run(async () => {
      const result = await props.gateway.probeKey(d.id!);
      const models = Array.isArray(result) ? result : result.models;
      if (Array.isArray(models) && models.length && draft()?.id === d.id)
        change({ catalog: models });
    });
  };
  const startLogin = (
    d: AccountDraft,
    body: Record<string, unknown>,
    relogin: boolean,
  ) => {
    busy.set(true);
    error.set("");
    void props.gateway
      .loginStart(d.kind, d.providerId, body)
      .then((r) => {
        if (draft() !== d) return;
        login.set({
          kind: d.kind,
          session: String(r.session ?? ""),
          status:
            [r.user_code]
              .filter((v) => typeof v === "string")
              .join(" · ") || "等待登录",
          url: loginUrl(r),
          terminal: false,
          expiresAt: loginExpiresAt(r),
          pollMs: loginPollMs(r),
          code: typeof r.user_code === "string" ? r.user_code : "",
          candidates: [],
          relogin,
        });
      })
      .catch(() => error.set("登录失败，请重试"))
      .finally(() => busy.set(false));
  };
  /** Re-authorize an existing account: the server replaces that key's
   *  credential and leaves its label, groups and concurrency cap alone. */
  const relogin = () => {
    const d = draft();
    if (!d || d.id === null || !d.providerId) return;
    startLogin(
      d,
      {
        key_id: d.id,
        label: d.label,
        ...(d.kind === "zcode"
          ? { family: d.zcodeFamily, plan: d.zcodePlan }
          : {}),
      },
      true,
    );
  };
  /** Find-or-create the catalog provider row a creation lands on (GPUI's
   *  `target()`): a stored row wins verbatim, a missing one is created with
   *  exactly the catalog parameters. */
  const ensureProvider = async (
    specBody: Record<string, unknown>,
  ): Promise<{ id: number; created: boolean }> => {
    const existing = providers().find((p) => p.name === specBody.name);
    if (existing) return { id: existing.id, created: false };
    const created = await props.gateway.createProvider(specBody);
    return { id: created.id, created: true };
  };
  const save = () => {
    const d = draft();
    if (!d) return;
    const label = d.label.trim(),
      concurrency = d.concurrency.trim() ? Number(d.concurrency) : null;
    if (!label) {
      error.set("label 不能为空");
      return;
    }
    if (
      concurrency !== null &&
      (!Number.isInteger(concurrency) || concurrency <= 0)
    ) {
      error.set("并发上限必须为正整数");
      return;
    }
    const base = {
      label,
      max_concurrency: concurrency,
      group_ids: d.groupIds,
      proxy_url: d.proxy.trim() || null,
    };
    const completed = () => {
      draft.set(null);
      login.set(null);
      preview.set("");
      notify("账号已保存");
    };
    if (d.id !== null && d.kind === "antigravity") {
      if (!d.credential.trim()) {
        error.set("请填写 refresh token");
        return;
      }
      void run(
        () =>
          props.gateway.importAntigravity(d.providerId, {
            ...base,
            refresh_token: d.credential.trim(),
            client_kind: d.entrance || "personal",
            key_id: d.id,
          }),
        completed,
      );
      return;
    }
    if (d.id !== null) {
      const body: Record<string, unknown> = {
        label,
        max_concurrency: concurrency,
        allowed_models: d.models.length ? d.models : null,
        group_ids: d.groupIds,
      };
      if (d.proxyClear || d.proxy.trim()) body.proxy_url = base.proxy_url;
      void run(
        () => props.gateway.patchUpstreamKey(d.providerId, d.id!, body),
        completed,
      );
      return;
    }
    if (!d.custom && !d.providerId && !d.catalogName && d.kind !== "kiro") {
      error.set("请先选择供应商");
      return;
    }
    let customBody: Record<string, unknown> | null = null;
    if (d.custom) {
      try {
        customBody = customProviderBody({
          name: label,
          protocol: d.customProtocol,
          baseUrl: d.customBaseUrl,
          dns: d.customDns,
        });
      } catch (e) {
        error.set(e instanceof Error ? e.message : "自定义 endpoint 无效");
        return;
      }
    }
    const isApiKeyCreation =
      d.kind === "static" || d.credentialMode === "apiKey";
    if (isApiKeyCreation) {
      if (!d.apiKey.trim()) {
        error.set("API Key 不能为空");
        return;
      }
      void run(async () => {
        const existingRow = providers().find((p) => p.id === d.providerId);
        const specBody =
          customBody ??
          providerBodyFromSpec(
            resolveCatalogTarget(
              {
                catalogName: d.catalogName || existingRow?.name || "",
                region: d.region,
                codingPlan: d.codingPlan,
                zcodeFamily: d.zcodeFamily,
                zcodePlan: d.zcodePlan,
              },
              undefined,
            ),
          );
        // GPUI parity: validate the key against its target spec before any
        // write, so a bad key never creates a row or an account.
        await props.gateway.validateKey(
          {
            name: String(specBody.name),
            protocol: String(specBody.protocol),
            base_url: String(specBody.base_url),
            auth_scheme: String(specBody.auth_scheme ?? "bearer"),
            dns: String(specBody.dns ?? "overseas"),
          },
          d.apiKey.trim(),
          d.proxy.trim() || null,
        );
        const target = await ensureProvider(specBody);
        try {
          await props.gateway.createUpstreamKey(target.id, {
            ...base,
            api_key: d.apiKey.trim(),
            allowed_models: d.models.length ? d.models : null,
          });
        } catch (e) {
          if (target.created)
            await props.gateway.deleteProvider(target.id).catch(() => {});
          throw e;
        }
      }, completed);
      return;
    }
    if (d.kind === "antigravity") {
      if (!d.credential.trim()) {
        error.set("请填写 refresh token");
        return;
      }
      void run(async () => {
        const existingRow = providers().find((p) => p.id === d.providerId);
        const target = existingRow
          ? { id: existingRow.id, created: false }
          : await ensureProvider(
              providerBodyFromSpec(
                resolveCatalogTarget({
                  catalogName: d.catalogName || "antigravity",
                  region: d.region,
                  codingPlan: false,
                  zcodeFamily: d.zcodeFamily,
                  zcodePlan: d.zcodePlan,
                }),
              ),
            );
        await props.gateway.importAntigravity(target.id, {
          ...base,
          refresh_token: d.credential.trim(),
          client_kind: d.entrance || "personal",
        });
      }, completed);
      return;
    }
    if (d.kind === "kiro") {
      let parsed: ReturnType<typeof parseKiroExport>;
      try {
        parsed = parseKiroExport(d.credential);
      } catch (e) {
        error.set(e instanceof Error ? e.message : "Kiro JSON 无效");
        return;
      }
      let labels: string[];
      try {
        labels = kiroImportLabels(
          label,
          rows().map((r) => r.key.label),
          parsed.count,
        );
      } catch (e) {
        error.set(e instanceof Error ? e.message : "label 无效");
        return;
      }
      const providerName = `kiro-${parsed.apiRegion}`;
      void (async () => {
        busy.set(true);
        error.set("");
        try {
          let providerId = providers().find((p) => p.name === providerName)?.id;
          if (!providerId) {
            const created = await props.gateway.createProvider({
              name: providerName,
              protocol: "kiro",
              base_url: kiroEndpoint(parsed.apiRegion),
              auth_scheme: "bearer",
              dns: "overseas",
              enabled: true,
            });
            providerId = created.id;
          }
          const failures: string[] = [];
          for (let i = 0; i < parsed.items.length; i++) {
            try {
              await props.gateway.importKiro(providerId, {
                label: labels[i],
                credentials: parsed.items[i],
                group_ids: d.groupIds,
                ...(concurrency !== null ? { max_concurrency: concurrency } : {}),
                ...(d.proxy.trim() ? { proxy_url: d.proxy.trim() } : {}),
              });
            } catch {
              failures.push(labels[i]!);
            }
          }
          if (failures.length === 0) {
            completed();
            props.reload();
          } else {
            error.set(`以下账号导入失败：${failures.join("、")}`);
            if (failures.length < labels.length) props.reload();
          }
        } catch (cause) {
          fail(cause);
        } finally {
          busy.set(false);
        }
      })();
      return;
    }
    // Account-login creation: find-or-create the row first (a session needs
    // a real provider id), then start the vendor flow against it.
    void run(async () => {
      const existingRow = providers().find((p) => p.id === d.providerId);
      const specBody = providerBodyFromSpec(
        resolveCatalogTarget(
          {
            catalogName: d.catalogName || existingRow?.name || "",
            region: d.region,
            codingPlan: d.codingPlan,
            zcodeFamily: d.zcodeFamily,
            zcodePlan: d.zcodePlan,
          },
          undefined,
        ),
      );
      const target = await ensureProvider(specBody);
      if (target.id !== d.providerId) change({ providerId: target.id });
      const current = draft();
      if (!current) return;
      startLogin(
        current,
        {
          ...base,
          ...(d.kind === "zcode"
            ? { family: d.zcodeFamily, plan: d.zcodePlan }
            : {}),
        },
        false,
      );
    });
    return;
  };
  const poll = () => {
    const l = login();
    if (!l?.session || l.terminal) return;
    void props.gateway
      .loginStatus(l.kind, l.session)
      .then((r) => {
        if (login()?.session !== l.session) return;
        if (r.key_id || r.state === "succeeded") {
          draft.set(null);
          login.set(null);
          notify(l.relogin ? "已重新登录" : "账号已保存");
          props.reload();
          return;
        }
        const state = typeof r.state === "string" ? r.state : "";
        const terminalText = LOGIN_TERMINAL[state];
        const terminal = terminalText !== undefined;
        const message = typeof r.message === "string" ? r.message.trim() : "";
        const waitingStatus = [r.user_code]
          .filter((v) => typeof v === "string")
          .join(" · ");
        login.set({
          ...l,
          status: terminal
            ? message || terminalText
            : waitingStatus || l.status || "等待登录",
          url: terminal ? "" : loginUrl(r) || l.url,
          terminal,
          expiresAt: loginExpiresAt(r) ?? l.expiresAt,
          pollMs: loginPollMs(r),
          code:
            typeof r.user_code === "string" && r.user_code ? r.user_code : l.code,
          candidates:
            !terminal && Array.isArray(r.candidates)
              ? (r.candidates as Array<Record<string, unknown>>)
              : [],
        });
      })
      .catch(() => {
        // A transient gateway hiccup must not kill the wait: the next
        // auto-poll retries. The manual button surfaces the same path.
        if (login()?.session === l.session && !login()?.terminal)
          error.set("登录状态查询失败，正在自动重试…");
      });
  };
  // Auto-poll a waiting login at the vendor's cadence so finishing it in the
  // browser closes the form without a manual click.
  effect(() => {
    const l = login();
    if (!l?.session || l.terminal) return;
    const timer = setInterval(poll, l.pollMs);
    return () => clearInterval(timer);
  });
  const move = (keyId: number, delta: number) => {
    const ids = rows().map((r) => r.key.id),
      index = ids.indexOf(keyId),
      target = index + delta;
    if (index < 0 || target < 0 || target >= ids.length) return;
    [ids[index], ids[target]] = [ids[target]!, ids[index]!];
    void run(() => props.gateway.reorderKeys(ids));
  };
  const canReorder = computed(() => !list() && filter() === "all" && draft() === null && !busy());
  const dropCard = (dragged: number, drop: CardDrop) => {
    if (!canReorder()) return;
    const all = rows().map((r) => r.key.id);
    const order = reorderVisible(all, visible().map((r) => r.key.id), dragged, drop.id, drop.side);
    if (order.every((id, index) => id === all[index])) return;
    void run(() => props.gateway.reorderKeys(order));
  };
  const drag = useAccountDrag(() => visible().map((r) => r.key.id), () => !canReorder(), dropCard);
  const activate = (row: AccountView) => {
    if (busy()) return;
    menu.set(null);
    void run(() => props.gateway.clearRest(row.key.id));
  };
  const saveProvider = () => {
    const p = providerEdit();
    if (!p) return;
    if (!p.name.trim() || !p.baseUrl.trim() || p.name.includes("/")) {
      error.set("供应商名称或 URL 无效");
      return;
    }
    const body = {
      name: p.name.trim(),
      protocol: p.protocol,
      base_url: p.baseUrl.trim(),
      auth_scheme: p.authScheme,
      dns: p.dns,
      enabled: p.enabled,
    };
    void run(
      () =>
        p.id == null
          ? props.gateway.createProvider(body)
          : props.gateway.patchProvider(p.id, body),
      () => {
        providerEdit.set(null);
        notify("供应商已保存");
      },
    );
  };
  const changeProvider = (p: Partial<ProviderDraft>) =>
    providerEdit.update((d) => (d ? { ...d, ...p } : d));
  const menuItemClass = "flex-row items-center rounded-sm px-2 hover:bg-secondary focus:bg-secondary disabled:opacity-50";
  const menuLabel = (icon: string, label: string): JSX.Element => (
    <View style={{ flexDirection: "row", alignItems: "center", gap: 5 }}>
      <Text class="text-xs text-foreground" style={{ width: 14, textAlign: "center" }}>{icon}</Text>
      <Text class="text-xs text-foreground" style={{ numberOfLines: 1 }}>{label}</Text>
    </View>
  );
  const menuFor = (row: AccountView): JSX.Element => {
    const id = row.key.id;
    const current = () => rows().find(r => r.key.id === id);
    const selectCurrent = (action: (r: AccountView) => void) => {
      const r = current();
      if (r && !busy()) action(r);
    };
    return <Menu
      open={menu() === id}
      onOpenChange={({ open }) => {
        if (open) { confirmDelete.set(null); menu.set(id); }
        else if (menu() === id) { confirmDelete.set(null); menu.set(null); }
      }}
      placement="bottom" align="end" offset={3} margin={8}
      popupClass="bg-popover border border-border rounded-md shadow-md"
      popupStyle={{ minWidth: 105, paddingVertical: 3 }}
      trigger={<View testID={`menu-${id}`} class="rounded-md hover:bg-secondary aria-expanded:bg-secondary" style={{ width: 26, height: 26, flexShrink: 0, alignItems: "center", justifyContent: "center" }}><Text class="text-xs text-muted-foreground">⋯</Text></View>}
    >
      <MenuItem class={menuItemClass} style={{ height: 23 }} checked={current()?.key.enabled ?? false}
        indicatorClass="w-4 opacity-0 checked:opacity-100" indicator={<Text class="text-xs text-foreground">✓</Text>}
        disabled={busy()} onSelect={() => selectCurrent(r => void run(() => props.gateway.setKeyEnabled(r.key.provider_id, id, !r.key.enabled)))}>
        <Text class="text-xs text-foreground">启用</Text>
      </MenuItem>
      <MenuSeparator class="bg-border" style={{ height: 1, marginVertical: 3 }} />
      <MenuItem class={menuItemClass} style={{ height: 23 }} disabled={busy()} onSelect={() => selectCurrent(() => void run(() => props.gateway.refreshQuota(id)))}>{menuLabel("⟳", "刷新")}</MenuItem>
      <MenuItem class={menuItemClass} style={{ height: 23 }} disabled={busy()} onSelect={() => selectCurrent(edit)}>{menuLabel("✎", "编辑")}</MenuItem>
      <MenuItem class={menuItemClass} style={{ height: 23 }} disabled={busy()} onSelect={() => selectCurrent(r => void run(() => props.gateway.patchUpstreamKey(r.key.provider_id, id, { archived: !r.key.archived_at })))}>{menuLabel("▣", current()?.key.archived_at ? "移出归档" : "归档")}</MenuItem>
      <If when={confirmDelete() === id} else={<MenuItem testID={`account-menu-delete-${id}`} class={menuItemClass} style={{ height: 23 }} disabled={busy()} closeOnSelect={false} onSelect={() => confirmDelete.set(id)}>{menuLabel("⌫", "删除")}</MenuItem>}>
        <MenuItem class={menuItemClass} style={{ height: 23 }} disabled={busy()} onSelect={() => selectCurrent(r => void run(() => props.gateway.deleteUpstreamKey(r.key.provider_id, id)))}>{menuLabel("⌫", "确认删除")}</MenuItem>
        <MenuItem class={menuItemClass} style={{ height: 23 }} closeOnSelect={false} onSelect={() => confirmDelete.set(null)}>{menuLabel("×", "取消")}</MenuItem>
      </If>
      <If when={current()?.resting}>
        <MenuSeparator class="bg-border" style={{ height: 1, marginVertical: 3 }} />
        <MenuItem class={menuItemClass} style={{height:23}} disabled={busy()} onSelect={() => selectCurrent(activate)}>{menuLabel("⟳", "清冷却")}</MenuItem>
      </If>
      <If when={filter() === "all" && rows().length > 1}>
        <MenuSeparator class="bg-border" style={{ height: 1, marginVertical: 3 }} />
        <Submenu trigger={<View class={menuItemClass} style={{height:23}}>{menuLabel("⋯", "更多")}</View>}>
          <MenuItem class={menuItemClass} style={{height:23}} disabled={busy()} onSelect={() => move(id,-1)}>{menuLabel("↑", "上移")}</MenuItem>
          <MenuItem class={menuItemClass} style={{height:23}} disabled={busy()} onSelect={() => move(id,1)}>{menuLabel("↓", "下移")}</MenuItem>
        </Submenu>
      </If>
    </Menu>;
  };
  const form = (w?: number): JSX.Element => (
    <AccountForm
      draft={draft()!}
      providers={providers()}
      groups={groups()}
      width={w}
      change={change}
      select={select}
      selectCustom={selectCustom}
      cancel={close}
      save={save}
      relogin={relogin}
      probe={probe}
      reveal={reveal}
      credentialPreview={preview()}
      loginStatus={login()?.status ?? ""}
      loginCode={login()?.code ?? ""}
      loginUrl={login()?.url ?? ""}
      loginExpiresAt={login()?.expiresAt ?? null}
      loginTerminal={login()?.terminal ?? false}
      poll={poll}
      error={error()}
      busy={busy()}
    />
  );
  usePageActions(
    "账号",
    () => (
      <View style={{ flexDirection: "row", gap: 6, alignItems: "center" }}>
        <Segment
          idPrefix="account-view"
          options={[["card", "卡片"], ["list", "列表"]]}
          value={list() ? "list" : "card"}
          onChange={value => {
            list.set(value === "list");
            menu.set(null);
          }}
        />
        <Button label="添加账号" variant="quiet" onPress={() => add()} />
        <Menu
          open={filtersOpen()}
          onOpenChange={({ open }) => filtersOpen.set(open)}
          placement="bottom" align="end" offset={4} margin={8}
          popupClass="bg-popover border border-border rounded-md shadow-md"
          popupStyle={{ minWidth: 200, paddingVertical: 4 }}
          trigger={<Button label={currentFilter().label} variant="quiet" />}
        >
          <Each of={filterSections()}>{(section, index) => <>
            <If when={index() > 0}><MenuSeparator class="bg-border" style={{ height: 1, marginVertical: 3 }} /></If>
            <Each of={section()} key={item => item.id}>{item =>
              <MenuItem class={menuItemClass} style={{ height: 26 }} checked={filter() === item().id}
                indicatorClass="w-4 opacity-0 checked:opacity-100" indicator={<Text class="text-xs text-foreground">✓</Text>}
                onSelect={() => { selectedFilter.set(item().id); menu.set(null); }}>
                <Text class="text-xs text-foreground">{`${item().label} (${item().count})`}</Text>
              </MenuItem>
            }</Each>
          </>}</Each>
          <MenuSeparator class="bg-border" style={{ height: 1, marginVertical: 3 }} />
          <MenuItem class={menuItemClass} style={{ height: 26 }} onSelect={() => manage.set(!manage())}>{menuLabel("⚙", "管理供应商 / 分组")}</MenuItem>
          <MenuItem class={menuItemClass} style={{ height: 26 }} onSelect={() => add("opencode")}>{menuLabel("+", "开始登录")}</MenuItem>
        </Menu>
        <Button label="刷新" variant="quiet" onPress={props.reload} />
      </View>
    ),
  );
  keymap.bind("escape", () => {
    if (draft() && !busy()) close();
    else {
      manage.set(false);
      menu.set(null);
      filtersOpen.set(false);
      providerEdit.set(null);
    }
  });
  return (
    <PageBody>
      <If when={manage()}>
        <Panel title="供应商与账号分组">
          <Button
            label="添加供应商"
            onPress={() => providerEdit.set(providerDraft())}
          />
          <Each of={providers()}>
            {(p) => (
              <View
                style={{ flexDirection: "row", alignItems: "center", gap: 8 }}
              >
                <Text class="text-xs text-foreground" style={{ flex: 1 }}>
                  {providerTitle(p().name)} · {p().base_url}
                </Text>
                <Button
                  label={p().enabled ? "停用" : "启用"}
                  variant="quiet"
                  onPress={() =>
                    void run(() =>
                      props.gateway.setProviderEnabled(p().id, !p().enabled),
                    )
                  }
                />
                <Button
                  label="编辑"
                  variant="quiet"
                  onPress={() => providerEdit.set(providerDraft(p()))}
                />
                <ConfirmButton
                  label="删除"
                  onConfirm={() =>
                    void run(() => props.gateway.deleteProvider(p().id))
                  }
                />
              </View>
            )}
          </Each>
          <Row label="新分组名">
            <Entry value={groupName()} onChange={(v) => groupName.set(v)} />
          </Row>
          <Button
            label="创建"
            onPress={() => {
              if (groupName().trim())
                void run(
                  () => props.gateway.createKeyGroup(groupName().trim()),
                  () => groupName.set(""),
                );
            }}
          />
          <Each of={groups()}>
            {(g) => (
              <View
                style={{ flexDirection: "row", gap: 8, alignItems: "center" }}
              >
                <Text class="text-xs text-foreground">{g().name}</Text>
                <ConfirmButton
                  label="删除"
                  onConfirm={() =>
                    void run(() => props.gateway.deleteKeyGroup(g().id))
                  }
                />
              </View>
            )}
          </Each>
          <Button
            label="关闭"
            variant="quiet"
            onPress={() => manage.set(false)}
          />
        </Panel>
      </If>
      <If when={providerEdit() !== null}>
        <Panel title={providerEdit()?.id == null ? "添加供应商" : "编辑供应商"}>
          <Row label="name">
            <Entry
              value={providerEdit()?.name ?? ""}
              placeholder="供应商名"
              onChange={(name) => changeProvider({ name })}
            />
          </Row>
          <Row label="protocol">
            <View style={{ flexDirection: "row", gap: 4, flexWrap: "wrap" }}>
              <Each
                of={[
                  "openai_chat",
                  "openai_responses",
                  "anthropic_messages",
                  "gemini",
                  "openai_embeddings",
                  "kiro",
                  "cursor",
                ]}
              >
                {(v) => (
                  <Chip
                    label={v()}
                    selected={providerEdit()?.protocol === v()}
                    onPress={() => changeProvider({ protocol: v() })}
                  />
                )}
              </Each>
            </View>
          </Row>
          <Row label="base_url">
            <Entry
              value={providerEdit()?.baseUrl ?? ""}
              placeholder="https://api.example.test"
              onChange={(baseUrl) => changeProvider({ baseUrl })}
            />
          </Row>
          <Row label="auth_scheme">
            <Entry
              value={providerEdit()?.authScheme ?? ""}
              onChange={(authScheme) => changeProvider({ authScheme })}
            />
          </Row>
          <View
            style={{ flexDirection: "row", justifyContent: "flex-end", gap: 6 }}
          >
            <Button
              label="取消"
              variant="quiet"
              onPress={() => providerEdit.set(null)}
            />
            <Button label="保存" onPress={saveProvider} />
          </View>
        </Panel>
      </If>
      <If when={draft() === null && error() !== ""}>
        <Text class="text-xs text-destructive">{error()}</Text>
      </If>
      <If when={draft() !== null && draft()?.id === null}>{form()}</If>
      <If when={list() && draft()?.id != null}>{form(width())}</If>
      <If
        when={list()}
        else={
          <View
            style={{
              flexDirection: "row",
              flexWrap: "wrap",
              gap: 16,
              alignItems: "stretch",
            }}
          >
            <Each of={visible()}>
              {(r) => (
                <If
                  when={draft()?.id === r().key.id}
                  else={
                    <AccountCard
                      row={r()}
                      width={width()}
                      menu={menuFor(r())}
                      clearRest={() => activate(r())}
                      busy={busy()}
                      timezone={props.timezone}
                      resetActions={props.resetActions}
                      drag={drag}
                      reorder={canReorder()}
                    />
                  }
                >
                  {form(width())}
                </If>
              )}
            </Each>
          </View>
        }
      >
        <AccountList
          rows={visible().filter((r) => r.key.id !== draft()?.id)}
          menu={menuFor}
          resetActions={props.resetActions}
          timezone={props.timezone}
        />
      </If>
      <If when={visible().length === 0}>
        <Text
          class="text-xs text-muted-foreground"
          style={{ alignSelf: "center", padding: 24 }}
        >
          {filter() === "archived" ? "没有已归档的账号" : "尚无账号"}
        </Text>
      </If>
      <Each of={login()?.candidates ?? []}>
        {(c) => (
          <Button
            label={`选择 ${c().organization_name ?? c().organization_id} / ${c().project_name ?? c().project_id}`}
            variant="quiet"
            onPress={() => {
              const l = login();
              if (l)
                void props.gateway
                  .selectZcodeTeam(l.session, {
                    organization_id: c().organization_id,
                    project_id: c().project_id,
                    product_id: c().product_id ?? null,
                  })
                  .then(poll)
                  .catch(fail);
            }}
          />
        )}
      </Each>
    </PageBody>
  );
}
