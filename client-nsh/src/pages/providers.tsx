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
import { type AccountModel, type Bootstrap, GatewayError, type Gateway, type Provider } from "../api";
import { Button, ConfirmButton, PageBody, Segment } from "../ui";
import { usePageActions } from "../page_actions";
import { notify } from "../toast";
import type { CodexResetActions } from "./codex_reset";
import {
  accounts,
  accountGroups,
  accountWidth,
  AccountCard,
  PoolCard,
  summary,
  AccountList,
  providerTitle,
  type AccountView,
} from "./account_cards";
import { useAccountDrag } from "./account_drag";
import { changePool, mixedCards, reorderCards, type AccountPool } from "./account_pools";
import { type CardDrop } from "./account_order";
import {
  AccountForm,
  type AccountDraft,
  Chip,
  type LoginView,
  Entry,
  Panel,
  Row,
} from "./account_forms";
import {
  type CredentialKind,
  type ProviderChoice,
  type ProviderSelection,
  credentialKind,
  resolveProvider,
  suggestedLabel,
  providerBodyFromSpec,
  zcodeRelogin,
} from "./catalog";
import { kiroImportLabels, MIXED_KIRO_REGIONS, parseKiroExport } from "./kiro_import";

interface ProviderDraft {
  id: number | null;
  name: string;
  protocol: string;
  baseUrl: string;
  authScheme: string;
  dns: string;
  enabled: boolean;
}
interface LoginState extends LoginView {
  kind: CredentialKind;
  session: string;
  pollMs: number;
  relogin: boolean;
}

type Target = ReturnType<typeof resolveProvider>;
type Recovery =
  | { type: "snapshot"; keyId: number; models: AccountModel[] }
  | { type: "kiro"; providerId: number; pending: { label: string; credentials: unknown }[] }
  | { type: "unknown" };

// Keep the user's selection until they change it: an empty list means unrestricted.
const modelIssue = ({ models, validation }: AccountDraft) => validation && models.some(id => !validation.some(m => m.id === id))
  ? "已选模型已失效，请重新选择模型或点击“恢复全部”" : "";

// A bootstrap refresh may replace a provider while a validation is in flight.
function targetIdentity(target: Target): string {
  return JSON.stringify([target.existing?.id, providerBodyFromSpec(target.spec)]);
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
const LOGIN_TERMINAL: Record<string, string> = {
  failed: "登录失败",
  expired: "登录已过期，请重新发起",
  cancelled: "登录已取消",
};
/** The login flow a saved account's credential kind re-authenticates through.
 *  Exported for the dispatch test: a wrong entry sends the re-login to another
 *  provider's endpoint. */
const KIND_BY_AUTH: Record<string, CredentialKind> = {
  static: "static",
  kiro_oidc: "kiro",
  opencode_oauth: "opencode",
  cursor_oauth: "cursor",
  openai_oauth: "openai",
  workbuddy_oauth: "workbuddy",
  zcode_oauth: "zcode",
};
export const accountKind = (authKind: string) =>
  KIND_BY_AUTH[authKind] ?? "static";
const defaultChoice = (selection: ProviderSelection): ProviderChoice => ({
  selection, openaiEntry: "openai", credentialMode: "login", region: "domestic", codingPlan: false,
  zcodeFamily: "zai", zcodePlan: "individual", customProtocol: "openai_chat", customDns: "overseas",
});
const newDraft = (selection: ProviderSelection): AccountDraft => ({
  id: null,
  choice: defaultChoice(selection),
  label: "",
  automatic: true,
  apiKey: "",
  concurrency: "",
  requestInterval: "500",
  proxy: "",
  proxyClear: false,
  proxyConfigured: false,
  groupIds: [],
  models: [],
  catalog: [],
  credential: "",
  authKind: "static",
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
  pools: AccountPool[];
  savePools: (pools: AccountPool[]) => Promise<void>;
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
  // A create receipt bridges the gap before bootstrap reflects this write.
  // Never override an authoritative row (including a conflicting name).
  const receipt = signal<Provider | null>(null);
  const formProviders = computed(() => {
    const rows = providers(), created = receipt();
    return !created || rows.some(p => p.id === created.id || p.name === created.name)
      ? rows : [...rows, created];
  });
  effect(() => {
    const created = receipt();
    if (created && providers().some(p => p.id === created.id || p.name === created.name)) receipt.set(null);
  });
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
  const cards = computed(() => mixedCards(rows(), props.pools, row => matchesFilter(row, filter())));
  const poolEdit = signal<{ original?: AccountPool; name: string; ids: number[] } | null>(null);
  const openPool = (original?: AccountPool) => {
    if (busy() || draft()) return;
    menu.set(null);
    error.set("");
    poolEdit.set({ original, name: original?.name ?? "", ids: original?.ids ?? [] });
  };
  const choices = computed(() => {
    const original = poolEdit()?.original;
    const taken = new Set(props.pools.filter(pool => pool !== original).flatMap(pool => pool.ids));
    return rows().filter(row => !taken.has(row.key.id) && (!row.key.archived_at || original?.ids.includes(row.key.id)));
  });
  const selectedIds = () => choices().filter(row => poolEdit()?.ids.includes(row.key.id)).map(row => row.key.id);
  const toggleMember = (id: number) => poolEdit.update(edit => edit && ({ ...edit,
    ids: edit.ids.includes(id) ? edit.ids.filter(member => member !== id) : [...edit.ids, id],
  }));
  const persistPool = async (remove = false) => {
    const edit = poolEdit();
    if (!edit || busy()) return;
    const next = changePool(props.pools, edit.original, remove ? null : { name: edit.name, ids: selectedIds() });
    if (!next) return;
    busy.set(true);
    error.set("");
    try {
      await props.savePools(next);
      poolEdit.set(null);
      notify(remove ? "已解除账号池" : "账号池已保存");
    } catch {
      error.set("账号池保存失败，请检查 GUI 配置文件权限");
    } finally {
      busy.set(false);
    }
  };
  effect(() => {
    if (!props.pools.length) return;
    const timer = setInterval(() => clock.set(Date.now()), 60_000);
    return () => clearInterval(timer);
  });
  const width = () => accountWidth(windowSize().width);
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
  const working = signal(false), writing = signal(false), recovery = signal<Recovery | null>(null);
  const waiting = () => !!login() && !login()?.terminal;
  const frozen = () => writing() || !!recovery();
  const kind = () => {
    const d = draft();
    return d?.id == null ? credentialKind(d?.choice ?? { selection: "openai" }) : accountKind(d.authKind);
  };
  const resolved = computed(() => {
    const d = draft();
    if (!d || d.id !== null) return undefined;
    try {
      if (d.kiroIssue) return { target: undefined, issue: d.kiroIssue };
      const target = resolveProvider(d.choice, formProviders());
      if (!d.kiro || recovery()) return { target, issue: modelIssue(d) };
      const providerId = target.existing?.id;
      const existing = providerId === undefined ? [] : (props.bootstrap()?.keys ?? [])
        .filter(k => k.provider_id === providerId).map(k => k.label);
      const labels = kiroImportLabels(d.label, existing, d.kiro.count, d.automatic);
      return { target, labels, issue: "" };
    } catch (e) {
      return { target: undefined, issue: e instanceof Error ? e.message : "供应商配置无效" };
    }
  });
  const identity = computed(() => {
    const target = resolved()?.target;
    return target ? targetIdentity(target) : "";
  });
  // Generation belongs to the current form, not the provider ID or key text:
  // switching away and back must invalidate even identical requests.
  let generation = 0;
  const cancelSession = (kind: string, session: string) => {
    void props.gateway.cancelLogin(kind, session).catch(() => {});
  };
  const invalidate = () => {
    generation++;
    const l = login();
    if (l && !l.terminal) cancelSession(l.kind, l.session);
    login.set(null);
    working.set(false);
    error.set("");
    preview.set("");
  };
  effect(() => () => invalidate());
  const close = () => {
    if (writing()) return;
    invalidate();
    draft.set(null);
    recovery.set(null);
    receipt.set(null);
  };
  const completed = (message = "账号已保存") => {
    login.set(null);
    writing.set(false);
    close();
    notify(message);
    props.reload();
  };
  const add = () => {
    if (busy() || writing()) return;
    close();
    const d = newDraft("openai");
    draft.set({ ...d, label: suggestedLabel(d.choice, providers()) });
    menu.set(null);
  };
  const edit = (row: AccountView) => {
    if (writing()) return;
    close();
    const k = row.key;
    const zc = k.auth_kind === "zcode_oauth" ? zcodeRelogin(k.plan_type) : undefined;
    draft.set({
      ...newDraft(k.provider_id),
      choice: {
        selection: k.provider_id, zcodePlan: zc?.plan,
        zcodeFamily: zc?.channels.length === 1 ? zc.channels[0]![0] : undefined,
      },
      zcodeChannels: zc?.channels,
      id: k.id,
      label: k.label,
      automatic: false,
      concurrency: k.max_concurrency == null ? "" : String(k.max_concurrency),
      requestInterval: k.request_interval_ms == null ? "" : String(k.request_interval_ms),
      proxyConfigured: Boolean(k.proxy_configured),
      groupIds: row.groups.map(g => g.id),
      models: k.allowed_models ?? [],
      catalog: k.models ?? [],
      authKind: k.auth_kind,
    });
    menu.set(null);
  };
  const reveal = () => {
    const d = draft(), mine = generation;
    if (d?.id == null || typeof d.choice.selection !== "number" || d.authKind !== "static") return;
    if (preview()) { preview.set(""); return; }
    void props.gateway.revealUpstreamKey(d.choice.selection, d.id).then(r => {
      if (mine === generation && typeof r.api_key === "string") preview.set(r.api_key);
    }).catch(() => { if (mine === generation) error.set("读取凭据失败"); });
  };
  const choose = (patch: Partial<ProviderChoice>) => {
    const d = draft();
    if (!d || d.id !== null || frozen()) return;
    if (Object.entries(patch).every(([key, value]) => d.choice[key as keyof ProviderChoice] === value)) return;
    const choice = patch.selection === undefined ? { ...d.choice, ...patch } : defaultChoice(patch.selection);
    invalidate();
    draft.set({
      ...d, choice, label: d.automatic ? suggestedLabel(choice, formProviders()) : d.label,
      credential: "", kiro: undefined, kiroIssue: undefined, apiKey: "", proxy: "",
      models: [], catalog: [], validation: undefined,
    });
  };
  const change = (patch: Partial<AccountDraft>) => {
    const d = draft();
    if (!d || frozen()) return;
    const next = { ...d, ...patch };
    if (patch.label !== undefined) next.automatic = false;
    const validated = d.validation;
    // Discard stale IDs only on a positive choice. Deselecting the last
    // available model must not turn the remaining stale IDs into allow-all.
    if (patch.models && validated && patch.models.length > d.models.length) {
      next.models = patch.models.filter(id => validated.some(m => m.id === id));
    }
    if (d.id === null && kind() === "kiro" && patch.credential !== undefined) {
      next.kiroIssue = undefined;
      try { next.kiro = parseKiroExport(patch.credential); }
      catch (cause) {
        next.kiro = undefined;
        if (patch.credential.trim()) next.kiroIssue = cause instanceof Error && cause.message === MIXED_KIRO_REGIONS
          ? MIXED_KIRO_REGIONS : "Kiro 凭据无效，请检查 JSON 和必填字段";
      }
      next.choice = { ...d.choice, kiroApiRegion: next.kiro?.apiRegion };
      if (d.automatic) next.label = suggestedLabel(next.choice, providers());
    }
    if (d.id === null && (patch.apiKey !== undefined || patch.proxy !== undefined)) {
      next.models = [];
      next.catalog = [];
      next.validation = undefined;
    }
    invalidate();
    draft.set(next);
  };
  // Drop a probe if a server-side change replaced its target. Never send a
  // pasted credential to a changed custom endpoint without a fresh paste.
  let boundIdentity = "";
  effect(() => {
    // A rejected write will thaw this same draft. Keep its original binding
    // until then; only a verified create receipt may advance it mid-write.
    if (frozen()) return;
    const id = identity(), d = draft();
    const previous = boundIdentity;
    boundIdentity = id;
    if (d?.id !== null || !previous || previous === id) return;
    if (d.apiKey || (kind() === "static" && d.proxy) || working() || login()) {
      invalidate();
      draft.set({ ...d, apiKey: "", proxy: "", models: [], catalog: [], validation: undefined });
      error.set("供应商配置已变更，请重新确认并填写凭据");
    }
  });
  const perform = async (action: (mine: number) => Promise<void>) => {
    if (working() || busy() || waiting()) return;
    const mine = ++generation;
    error.set("");
    working.set(true);
    try {
      await action(mine);
    } catch (cause) {
      if (mine !== generation) return;
      if (writing() && draft()?.id === null && !(cause instanceof GatewayError && cause.status < 500)) {
        recovery.set({ type: "unknown" });
        error.set("提交结果未知，请关闭后核对账号列表，避免重复添加");
        props.reload();
      } else {
        if (receipt()) props.reload();
        error.set("操作失败，请检查凭据、名称和配置后重试");
      }
    } finally {
      if (mine === generation) {
        working.set(false);
        writing.set(false);
      }
    }
  };
  const validate = async (d: AccountDraft, target: Target, mine: number) => {
    const models = await props.gateway.validateKey(providerBodyFromSpec(target.spec), d.apiKey.trim(), d.proxy.trim() || null);
    if (generation !== mine || identity() !== targetIdentity(target)) return;
    draft.set({ ...d, catalog: models, validation: models });
    return models;
  };
  const probe = () => {
    const d = draft(), target = resolved()?.target;
    if (!d || frozen()) return;
    if (d.id !== null) {
      const id = d.id;
      void perform(async mine => {
        const catalog = await props.gateway.accountModels(id);
        if (mine !== generation) return;
        if (catalog.length) draft.set({ ...d, catalog });
        props.reload();
      });
    } else if (target && kind() === "static" && d.apiKey.trim() && identity() === boundIdentity) {
      void perform(async mine => {
        if (d.validation) draft.set({ ...d, validation: undefined });
        await validate(d, target, mine);
      });
    }
  };
  const startLogin = async (mine: number, providerId: number, body: Record<string, unknown>) => {
    const d = draft();
    if (!d || generation !== mine) return;
    const flow = kind();
    const { zcodeFamily: family, zcodePlan: plan } = d.choice;
    if (flow === "zcode" && (!family || !plan)) {
      error.set("请确认 ZCode 套餐和登录渠道");
      return;
    }
    const r = await props.gateway.loginStart(flow, providerId, {
      ...body,
      ...(flow === "zcode" ? { family, plan } : {}),
    });
    if (typeof r.session !== "string" || !r.session) throw new Error("登录失败");
    if (mine !== generation) { cancelSession(flow, r.session); return; }
    login.set({
      kind: flow, session: r.session, status: "等待登录", url: loginUrl(r), terminal: false,
      expiresAt: loginExpiresAt(r), pollMs: loginPollMs(r), relogin: d.id !== null,
      code: typeof r.user_code === "string" ? r.user_code : "", candidates: [],
    });
  };
  const relogin = () => {
    const d = draft(), id = d?.choice.selection;
    if (d?.id == null || typeof id !== "number") return;
    const proxy = d.proxy.trim();
    void perform(mine => startLogin(mine, id, {
      key_id: d.id, label: d.label, ...(proxy ? { proxy_url: proxy } : {}),
    }));
  };
  const snapshot = async (keyId: number, models: AccountModel[]) => {
    if (models.length) {
      try {
        await props.gateway.saveKeyModels(keyId, models);
      } catch {
        recovery.set({ type: "snapshot", keyId, models });
        error.set("账号已添加，模型保存失败。可重试或稍后在编辑中重新获取。");
        props.reload();
        return;
      }
    }
    completed();
  };
  const importBatch = async (batch: Extract<Recovery, { type: "kiro" }>, d: AccountDraft) => {
    const pending: typeof batch.pending = [];
    for (const item of batch.pending) {
      try {
        await props.gateway.importKiro(batch.providerId, {
          ...item, create_only: true, group_ids: d.groupIds,
          ...(d.concurrency.trim() ? { max_concurrency: Number(d.concurrency) } : {}),
          ...(d.requestInterval.trim() ? { request_interval_ms: Number(d.requestInterval) } : {}),
          ...(d.proxy.trim() ? { proxy_url: d.proxy.trim() } : {}),
        });
      } catch (cause) {
        // Only the gateway's exact Kiro pre-write rejection is safe to retry.
        if (!(cause instanceof GatewayError)) throw cause;
        if (cause.status >= 500 && !(cause.status === 502 && cause.message === "upstream probe failed")) throw cause;
        pending.push(item);
      }
    }
    if (!pending.length) { completed(); return; }
    // If nothing was written the operator can still correct the JSON.
    if (pending.length !== d.kiro?.count) recovery.set({ ...batch, pending });
    error.set(`有 ${pending.length} 个账号导入失败，仅重试失败项`);
    props.reload();
  };
  const save = () => {
    const d = draft(), retry = recovery();
    if (!d || working() || waiting() || retry?.type === "unknown") return;
    if (retry?.type === "kiro" && resolved()?.target?.existing?.id !== retry.providerId) {
      error.set("供应商已变更，请关闭并核对导入结果");
      return;
    }
    const label = d.label.trim(), limit = d.concurrency.trim(), interval = d.requestInterval.trim();
    if (!label) { error.set("请填写账号名称"); return; }
    if (limit && (!/^\d+$/.test(limit) || Number(limit) < 1 || Number(limit) > 2_147_483_647)) {
      error.set("并发上限必须为正整数"); return;
    }
    if (interval && (!/^\d+$/.test(interval) || Number(interval) < 1 || Number(interval) > 2_147_483_647)) {
      error.set("请求间隔必须为正整数"); return;
    }
    const base = {
      label,
      max_concurrency: limit ? Number(limit) : null,
      request_interval_ms: interval ? Number(interval) : null,
      group_ids: d.groupIds,
      proxy_url: d.proxy.trim() || null,
    };
    const flow = kind();
    void perform(async mine => {
      if (retry) {
        writing.set(true);
        if (retry.type === "snapshot") await snapshot(retry.keyId, retry.models);
        else await importBatch(retry, d);
        return;
      }
      if (d.id !== null) {
        const id = d.choice.selection;
        if (typeof id !== "number") return;
        writing.set(true);
        await props.gateway.patchUpstreamKey(id, d.id, {
          label,
          max_concurrency: base.max_concurrency,
          request_interval_ms: base.request_interval_ms,
          group_ids: d.groupIds,
          allowed_models: d.models.length ? d.models : null,
          ...(d.proxyClear || d.proxy.trim() ? { proxy_url: base.proxy_url } : {}),
        });
        completed();
        return;
      }
      const { target, labels } = resolved() ?? {};
      if (!target) return;
      if (flow === "kiro" && (!d.kiro || !labels)) return;
      let models = d.validation;
      if (flow === "static") {
        if (!d.apiKey.trim()) { error.set("请填写 API Key"); return; }
        if (identity() !== boundIdentity) return;
        models ??= await validate(d, target, mine);
        if (!models || generation !== mine || identity() !== targetIdentity(target) || resolved()?.issue) return;
      }
      // Only the resolved row, or the ID returned for exactly this spec.
      // Never delete a provider on partial failure: another key may use it.
      let providerId = target.existing?.id;
      if (providerId === undefined) {
        writing.set(true);
        const spec = providerBodyFromSpec(target.spec);
        providerId = (await props.gateway.createProvider(spec)).id;
        if (!Number.isSafeInteger(providerId) || providerId <= 0) throw new Error("供应商创建结果未知");
        if (mine !== generation) return;
        const created = { ...spec, id: providerId };
        receipt.set(created);
        if (d.choice.selection === "custom") {
          draft.set({ ...draft()!, choice: { selection: providerId } });
        }
        const expected = targetIdentity({ ...target, existing: created });
        if (identity() !== expected) {
          error.set("供应商配置已变更，请重新选择");
          return;
        }
        boundIdentity = expected;
      }
      if (flow === "static") {
        writing.set(true);
        const key = await props.gateway.createUpstreamKey(providerId, {
          ...base, api_key: d.apiKey.trim(), allowed_models: draft()!.models.length ? draft()!.models : null,
        });
        if (!Number.isSafeInteger(key.id) || key.id <= 0) throw new Error("账号创建结果未知");
        await snapshot(key.id, models!);
      } else if (flow === "kiro" && d.kiro && labels) {
        writing.set(true);
        const pending = d.kiro.items.map((credentials, i) => ({ label: labels[i]!, credentials }));
        await importBatch({ type: "kiro", providerId, pending }, d);
      } else {
        writing.set(false);
        if (receipt()) props.reload();
        await startLogin(mine, providerId, base);
      }
    });
  };
  let polling: LoginState | null = null;
  const poll = async (candidate?: Record<string, unknown>) => {
    const l = login();
    if (!l || l.terminal || polling === l) return;
    polling = l;
    try {
      if (candidate) {
        if (l.kind !== "zcode" || !l.candidates.includes(candidate)) return;
        await props.gateway.selectZcodeTeam(l.session, {
          organization_id: candidate.organization_id, project_id: candidate.project_id,
          product_id: candidate.product_id ?? null,
        });
        if (login() !== l) return;
      }
      const r = await props.gateway.loginStatus(l.kind, l.session);
      if (login() !== l) return;
      error.set("");
      if (r.key_id || r.state === "succeeded") {
        completed(l.relogin ? "已重新登录" : "账号已保存");
        return;
      }
      const terminal = typeof r.state === "string" ? LOGIN_TERMINAL[r.state] : undefined;
      login.set({
        ...l, terminal: !!terminal, status: terminal || "等待登录",
        url: terminal ? "" : loginUrl(r) || l.url,
        code: typeof r.user_code === "string" && r.user_code ? r.user_code : l.code,
        candidates: !terminal && Array.isArray(r.candidates) ? r.candidates : [],
      });
    } catch (cause) {
      if (login() !== l) return;
      if (cause instanceof GatewayError && cause.status === 404) {
        login.set({ ...l, terminal: true, status: "登录已过期，请重新发起", candidates: [] });
      } else error.set(candidate ? "团队选择失败，请重试" : "登录状态查询失败，正在自动重试…");
    } finally {
      if (polling === l) polling = null;
    }
  };
  effect(() => {
    const l = login();
    if (!l || l.terminal) return;
    const timer = setInterval(() => void poll(), l.pollMs);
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
  const canReorder = computed(() => !list() && !poolEdit() && draft() === null && !busy());
  const dropCard = (dragged: number, drop: CardDrop) => {
    if (!canReorder()) return;
    const all = rows().map((r) => r.key.id);
    const order = reorderCards(all, cards(), dragged, drop);
    if (order.every((id, index) => id === all[index])) return;
    void run(() => props.gateway.reorderKeys(order));
  };
  const drag = useAccountDrag(() => cards().map(card => card.id), () => !canReorder(), dropCard);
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
      <MenuItem testID={`account-menu-ignore-errors-${id}`} class={menuItemClass} style={{ height: 23 }} checked={current()?.key.ignore_errors ?? false}
        indicatorClass="w-4 opacity-0 checked:opacity-100" indicator={<Text class="text-xs text-foreground">✓</Text>}
        disabled={busy()} onSelect={() => selectCurrent(r => void run(() => props.gateway.patchUpstreamKey(r.key.provider_id, id, { ignore_errors: !r.key.ignore_errors })))}>
        <Text class="text-xs text-foreground">忽略错误</Text>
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
      providers={formProviders()}
      groups={groups()}
      width={w}
      change={change}
      choose={choose}
      kind={kind()}
      spec={resolved()?.target?.spec}
      issue={resolved()?.issue ?? ""}
      kiroLabel={draft()?.automatic && draft()?.kiro?.count === 1 ? resolved()?.labels?.[0] : undefined}
      cancel={close}
      save={save}
      relogin={relogin}
      probe={probe}
      reveal={reveal}
      credentialPreview={preview()}
      login={login()}
      poll={poll}
      error={error()}
      busy={busy() || working()}
      writing={writing()}
      recovery={recovery()}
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
            if (busy()) return;
            poolEdit.set(null);
            list.set(value === "list");
            menu.set(null);
          }}
        />
        <If when={!list()}>
          <Button label="合并账号" testID="pool-create" variant="quiet" disabled={busy() || !!draft() || !!poolEdit()} onPress={() => openPool()} />
        </If>
        <Button label="添加账号" variant="quiet" disabled={!!poolEdit()} onPress={() => add()} />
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
        </Menu>
        <Button label="刷新" variant="quiet" onPress={props.reload} />
      </View>
    ),
  );
  keymap.bind("escape", () => {
    if (poolEdit() && !busy()) poolEdit.set(null);
    else if (draft() && !busy()) close();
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
      <If when={poolEdit() !== null}>
        <Panel title={poolEdit()?.original ? "成员明细与账号池设置" : "合并账号"} id="pool-editor">
          <Row label="账号池名称">
            <Entry id="pool-name" value={poolEdit()?.name ?? ""} onChange={name => poolEdit.update(edit => edit && ({ ...edit, name }))} />
          </Row>
          <Text class="text-xs text-muted-foreground">{`已选 ${selectedIds().length} 个 · 至少选择两个账号，仅影响卡片显示`}</Text>
          <View style={{ flexDirection: "row", gap: 6, flexWrap: "wrap" }}>
            <Button label={poolEdit()?.original ? "保存" : "确认合并"} testID="pool-save" onPress={() => void persistPool()}
              disabled={busy() || !poolEdit()?.name.trim() || selectedIds().length < 2} />
            <Button label="取消" variant="quiet" disabled={busy()} onPress={() => poolEdit.set(null)} />
            <If when={!!poolEdit()?.original}>
              <ConfirmButton label="解除账号池" confirmLabel="确认解除" onConfirm={() => void persistPool(true)} />
            </If>
          </View>
          <Each of={choices()} key={row => row.key.id}>{row =>
            <View style={{ flexDirection: "row", alignItems: "center", gap: 8 }}>
              <Button testID={`pool-toggle-${row().key.id}`} variant="quiet" disabled={busy()} selected={poolEdit()?.ids.includes(row().key.id)}
                label={poolEdit()?.ids.includes(row().key.id) ? "✓ 已选" : "选择"} onPress={() => toggleMember(row().key.id)} />
              <Text class="text-xs text-foreground" style={{ flex: 1, numberOfLines: 1 }}>{`${row().key.label} · #${row().key.id}${row().key.archived_at ? " · 归档" : ""}`}</Text>
              <Text class="text-xs text-muted-foreground" style={{ flex: 2 }}>{summary(row()) || "暂无额度"}</Text>
            </View>
          }</Each>
        </Panel>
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
            <Each of={cards()} key={card => card.id}>
              {card => (
                <If when={draft()?.id === card().id} else={
                  <If when={!!card().pool} else={
                    <AccountCard row={card().row} width={width()} menu={menuFor(card().row)}
                      clearRest={() => activate(card().row)} busy={busy()} timezone={props.timezone}
                      resetActions={props.resetActions} drag={drag} reorder={canReorder()} />
                  }>
                    <PoolCard id={card().id} name={card().pool!.name} members={card().members} width={width()}
                      timezone={props.timezone} now={Math.max(clock(), Date.now())} drag={drag} reorder={canReorder()} open={() => openPool(card().pool)} />
                  </If>
                }>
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
    </PageBody>
  );
}
