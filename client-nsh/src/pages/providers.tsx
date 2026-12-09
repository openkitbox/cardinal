//! Account page owns edits, account selection and gateway writes.
import {
  type JSX,
  Text,
  View,
  signal,
  windowSize,
  computed,
  keymap,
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
import {
  AccountForm,
  type AccountDraft,
  Chip,
  customProviderBody,
  Entry,
  Panel,
  Row,
} from "./account_forms";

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
  candidates: Array<Record<string, unknown>>;
  /** A re-login re-authorizes an existing account instead of creating one. */
  relogin: boolean;
}
/** The page a login answer names: `verification_url` when the vendor prefills a
 *  code, else `login_url`. Anything but an absolute HTTPS URL is refused here,
 *  so a malformed vendor answer cannot reach the UI as an openable link. */
const loginUrl = (r: Record<string, unknown>): string =>
  [r.verification_url, r.login_url].find(
    (v): v is string => typeof v === "string" && /^https:\/\//i.test(v),
  ) ?? "";
/** States after which the login will not change: the form stops polling and
 *  says why, preferring the gateway's own message when it sent one. */
const LOGIN_TERMINAL: Record<string, string> = {
  failed: "登录失败",
  expired: "登录已过期，请重新发起",
  cancelled: "登录已取消",
};
/** Stored provider rows for one vendor (including its region variants) all
 *  offer the vendor's login flow. This lets the picker hide the redundant
 *  standalone login shortcuts. */
const LOGIN_KIND_BY_PROVIDER: Record<string, string> = {
  antigravity: "antigravity",
  kiro: "kiro",
  "kiro-eu-central-1": "kiro",
  "kiro-us-east-1": "kiro",
  opencode: "opencode",
  "opencode-go": "opencode",
  workbuddy: "workbuddy",
  "workbuddy-intl": "workbuddy",
  cursor: "cursor",
  codex: "openai",
  "openai-codex": "openai",
  zcode: "zcode",
  "zcode-zai-code": "zcode",
  "zcode-bigmodel-code": "zcode",
  "zcode-start": "zcode",
};
const loginKind = (p?: Provider) =>
  p ? (LOGIN_KIND_BY_PROVIDER[p.name] ?? "static") : "static";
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
  const rows = computed(() => accounts(props.bootstrap()));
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
  const change = (patch: Partial<AccountDraft>) =>
    draft.update((d) => (d ? { ...d, ...patch } : d));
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
      (kind ? providers().find((p) => p.name === kind) : providers().find((p) => p.name === "gemini")) ?? providers()[0];
    draft.set(newDraft(provider?.id ?? 0, kind ?? loginKind(provider)));
    menu.set(null);
  };
  const edit = (row: AccountView) => {
    close();
    const k = row.key;
    draft.set({
      ...newDraft(k.provider_id),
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
  const select = (id: number, kind?: string) => {
    change({
      providerId: id,
      kind: kind ?? loginKind(providers().find((p) => p.id === id)),
      credential: "",
      apiKey: "",
      catalog: [],
      models: [],
      entrance: "",
      custom: false,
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
      error.set("请先保存账号，再获取模型");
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
            [r.user_code, r.verification_url, r.login_url]
              .filter((v) => typeof v === "string")
              .join(" · ") || "等待登录",
          url: loginUrl(r),
          terminal: false,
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
    startLogin(d, { key_id: d.id }, true);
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
    if (!d.custom && !d.providerId) {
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
    if (d.kind === "static") {
      if (customBody) {
        void run(async () => {
          const provider = await props.gateway.createProvider(customBody);
          try {
            await props.gateway.createUpstreamKey(provider.id, {
              ...base,
              api_key: d.apiKey.trim(),
              allowed_models: d.models.length ? d.models : null,
            });
          } catch (e) {
            await props.gateway.deleteProvider(provider.id).catch(() => {});
            throw e;
          }
        }, completed);
        return;
      }
      void run(
        () =>
          props.gateway.createUpstreamKey(d.providerId, {
            ...base,
            api_key: d.apiKey.trim(),
            allowed_models: d.models.length ? d.models : null,
          }),
        completed,
      );
      return;
    }
    if (d.kind === "antigravity") {
      void run(
        () =>
          props.gateway.importAntigravity(d.providerId, {
            ...base,
            refresh_token: d.credential.trim(),
            client_kind: d.entrance || "personal",
          }),
        completed,
      );
      return;
    }
    if (d.kind === "kiro") {
      let credentials: unknown;
      try {
        credentials = JSON.parse(d.credential);
      } catch {
        error.set("JSON 无效");
        return;
      }
      if (
        !credentials ||
        Array.isArray(credentials) ||
        typeof credentials !== "object"
      ) {
        error.set("JSON 必须是单个对象");
        return;
      }
      void run(
        () => props.gateway.importKiro(d.providerId, { ...base, credentials }),
        completed,
      );
      return;
    }
    startLogin(d, base, false);
  };
  const poll = () => {
    const l = login();
    if (!l?.session) return;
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
        const waitingStatus = [r.user_code, r.verification_url, r.login_url]
          .filter((v) => typeof v === "string")
          .join(" · ");
        login.set({
          ...l,
          status: terminal
            ? message || terminalText
            : waitingStatus || l.status || "等待登录",
          url: terminal ? "" : loginUrl(r) || l.url,
          terminal,
          candidates:
            !terminal && Array.isArray(r.candidates)
              ? (r.candidates as Array<Record<string, unknown>>)
              : [],
        });
      })
      .catch(() => error.set("登录失败，请重试"));
  };
  const move = (keyId: number, delta: number) => {
    const ids = rows().map((r) => r.key.id),
      index = ids.indexOf(keyId),
      target = index + delta;
    if (index < 0 || target < 0 || target >= ids.length) return;
    [ids[index], ids[target]] = [ids[target]!, ids[index]!];
    void run(() => props.gateway.reorderKeys(ids));
  };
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
      loginUrl={login()?.url ?? ""}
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
