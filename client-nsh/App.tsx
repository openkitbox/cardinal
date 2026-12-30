//! Cardinal's management console: seven tabs speaking the gateway's admin API
//! over HTTP and sharing its configuration file.

import { type JSX, Text, View, mount, signal, keymap, effect } from "nsh";
import { restoreAppearance } from "./src/preferences";
import { NoticeHost, notify } from "./src/toast";
import { Window } from "nsh/desktop";
import { Gateway, type Bootstrap } from "./src/api";
import { type AppConfig, loadConfig, normalizeBaseUrl, saveGui, savePools } from "./src/config";
import { OverviewPage, SettingsPage } from "./src/pages";
import { ProvidersPage } from "./src/pages/providers";
import { CodexResetActions } from "./src/pages/codex_reset";
import { RoutesPage } from "./src/pages/routes";
import { RequestsPage } from "./src/pages/requests";
import { UsersPage } from "./src/pages/users";
import { KeysPage } from "./src/pages/keys";
import { pageActions } from "./src/page_actions";
import { PAGE_MARGIN } from "./src/ui";
import { acceptActivitySnapshot, beginActivitySnapshot, connectActivity, endActivitySnapshot } from "./src/activity";

const TABS = ["概览", "账号", "路由", "请求", "用户", "密钥", "设置"] as const;
type Tab = (typeof TABS)[number];

// The web target bundles to CJS, so config is loaded after mount, not with a
// top-level `await`. Native targets get the same path, just a frame later.
const fallback: AppConfig = {
  baseUrl: normalizeBaseUrl("127.0.0.1:8787"),
  adminKey: "cardinal",
  timezone: "",
  salesMode: false,
  accountPools: {},
  path: "",
};
const configSignal = signal<AppConfig>(fallback);
const gatewaySignal = signal(new Gateway(fallback.baseUrl, fallback.adminKey));
const initialGateway = gatewaySignal();
const resetActions = signal(new CodexResetActions(initialGateway, () => reloadFor(initialGateway)));
const active = signal<Tab>("概览");
const initialKeyUser = signal<number | null>(null);
function selectTab(tab: Tab): void {
  if (tab !== "密钥") initialKeyUser.set(null);
  active.set(tab);
}
const bootstrap = signal<Bootstrap | undefined>(undefined);
const loading = signal(true);
const ready = signal(false);
const error = signal("");
let started = false;
let generation = 0;
let manualRefresh: number | undefined;
let refreshInFlight: number | undefined;
let pushPending = false;
let pushQueued = false;

async function start(): Promise<void> {
  await restoreAppearance();
  try {
    const loaded = await loadConfig();
    configSignal.set(loaded);
    gatewaySignal.set(new Gateway(loaded.baseUrl, loaded.adminKey));
  } catch (cause) {
    error.set(cause instanceof Error ? cause.message : String(cause));
  }
  ready.set(true);
}

// Refresh via the same management snapshot as manual reload. Frames from the
// same SSE chunk merge before the read; a notification during a read leaves
// one pending refresh, so a newer probe cannot be lost to an older response.
function queuePushRefresh(gateway: Gateway): void {
  pushPending = true;
  if (pushQueued || refreshInFlight === generation) return;
  pushQueued = true;
  void Promise.resolve().then(() => {
    if (gateway !== gatewaySignal()) return;
    pushQueued = false;
    if (pushPending && refreshInFlight !== generation) void reload("push");
  });
}

async function reload(source: "manual" | "fallback" | "push" | "reset" = "manual"): Promise<Bootstrap | undefined> {
  if (source === "fallback" && manualRefresh === generation) return;
  const gateway = gatewaySignal();
  const mine = ++generation;
  refreshInFlight = mine;
  pushPending = false;
  if (source === "manual" || source === "reset") manualRefresh = mine;
  if (bootstrap() === undefined) loading.set(true);
  error.set("");
  const slotRequest = beginActivitySnapshot();
  try {
    const data = await gateway.bootstrap();
    if (mine !== generation) return;
    acceptActivitySnapshot(data, slotRequest);
    bootstrap.set(data);
    return data;
  } catch (cause) {
    if (mine === generation) error.set(source === "reset" ? "额度刷新失败" : cause instanceof Error ? cause.message : String(cause));
  } finally {
    endActivitySnapshot(slotRequest);
    if (manualRefresh === mine) manualRefresh = undefined;
    if (refreshInFlight === mine) refreshInFlight = undefined;
    if (mine === generation) loading.set(false);
    if (mine === generation && pushPending) queuePushRefresh(gateway);
  }
}

function reloadFor(gateway: Gateway): Promise<Bootstrap | undefined> {
  return gateway === gatewaySignal() ? reload("reset") : Promise.resolve(undefined);
}

function TabBar(): JSX.Element {
  return (
    <View testID="tab-row" desktop={{ windowDrag: true }} style={{ flexDirection: "row", alignItems: "center", paddingTop: 16, paddingRight: 24, gap: 16, minHeight: 49, flexShrink: 0 }} class="bg-background">
      <View testID="drag-reserve" style={{ width: 80, height: "100%" }} />
      <View testID="status-tabs" style={{ flexDirection: "row", alignItems: "center", gap: 16 }} class="border-b border-border">
        {TABS.map((name) => (
          <View onPress={() => selectTab(name)} style={{ height: 32, justifyContent: "center", borderBottomWidth: 2 }} class={active() === name ? "border-primary" : "border-transparent"}>
            <Text style={{ fontSize: 12, fontWeight: 600 }} class="text-foreground">{name}</Text>
          </View>
        ))}
      </View>
      <View style={{ flex: 1, minWidth: 0 }} />
      <View testID="page-actions" desktop={{ windowDrag: false }} style={{ flexDirection: "row", alignItems: "center", gap: 8, minWidth: 0, flexShrink: 1 }}>{pageActions(active())?.right()}</View>
    </View>
  );
}

function Content(): JSX.Element {
  const common = { gateway: gatewaySignal(), bootstrap, reload: () => reload() };
  const settings = (
    <SettingsPage
      {...{ connection: (): "connecting" | "connected" | "unavailable" => loading() ? "connecting" : error() ? "unavailable" : "connected" }}
      config={configSignal()}
      gateway={gatewaySignal()}
      reload={() => void reload()}
      onSaveGui={(timezone, salesMode) => {
        return saveGui(configSignal(), timezone, salesMode)
          .then(() => { configSignal.update((current) => ({ ...current, timezone, salesMode })); });
      }}
      onConnect={(listen, key) => {
        const next = new Gateway(normalizeBaseUrl(listen), key);
        if (next.baseUrl !== gatewaySignal().baseUrl || next.adminKey !== gatewaySignal().adminKey) gatewaySignal.set(next);
      }}
    />
  );
  // NSH's reactivity lives in JSX props, not in a component body's control
  // flow: a `switch (signal())` would only run once. Keep the overview mounted
  // across tab switches, but discard its data when the gateway changes.
  return (
    <View style={{ flex: 1, minHeight: 0, minWidth: 0 }}>
      <View style={{ flex: 1, minHeight: 0, display: active() === "概览" ? "flex" : "none" }}>
        <Each of={[gatewaySignal()]}>{gateway => <OverviewPage {...common} gateway={gateway()} config={configSignal()} visible={active() === "概览"} />}</Each>
      </View>
      <If when={active() !== "概览"}>
      <If when={active() === "账号"} else={
        <If when={active() === "路由"} else={
          <If when={active() === "请求"} else={
            <If when={active() === "用户"} else={
              <If when={active() === "密钥"} else={settings}>
                <KeysPage {...common} timezone={configSignal().timezone} initialUserId={initialKeyUser()} />
              </If>
            }>
              <UsersPage {...common} timezone={configSignal().timezone} onShowKeys={id => { initialKeyUser.set(id); selectTab("密钥"); }} />
            </If>
          }>
            <RequestsPage gateway={common.gateway} bootstrap={bootstrap} timezone={configSignal().timezone} />
          </If>
        }>
          <RoutesPage {...common} timezone={configSignal().timezone} />
        </If>
      }>
        <ProvidersPage {...common} timezone={configSignal().timezone} resetActions={resetActions()}
          pools={configSignal().accountPools[gatewaySignal().baseUrl] ?? []}
          savePools={async pools => {
            const url = gatewaySignal().baseUrl;
            await savePools(configSignal(), url, pools);
            configSignal.update(current => ({ ...current, accountPools: { ...current.accountPools, [url]: pools } }));
          }}
        />
      </If>
      </If>
    </View>
  );
}

function StatusBar(): JSX.Element {
  const broken = () => error().length > 0;
  return (
    <View testID="status-bar" style={{ flexDirection: "row", alignItems: "center", gap: 4, paddingHorizontal: PAGE_MARGIN, height: 26, flexShrink: 0 }} class="border-t border-border bg-background">
      <Text class="text-[11px] text-muted-foreground">网关</Text>
      <View style={{ width: 10, height: 10, borderRadius: 5 }} class={broken() ? "bg-destructive" : loading() ? "bg-muted-foreground" : "bg-success"} />
      <Text class="text-[11px] text-foreground">{loading() ? "连接中…" : broken() ? error() : gatewaySignal().baseUrl}</Text>
      <If when={broken()}>
        <View onPress={() => void reload()} style={{ paddingHorizontal: 8, paddingVertical: 2, borderRadius: 4 }} class="bg-accent">
          <Text class="text-[11px] text-accent-foreground">重试</Text>
        </View>
      </If>
      <View style={{ flex: 1 }} />
      <Text class="text-[11px] text-muted-foreground" style={{ marginRight: 8 }}>{configSignal().path ? "~/.ox/config.toml" : "无配置文件"}</Text>
      <Text class="text-[11px] text-muted-foreground">v0.1.0</Text>
    </View>
  );
}

function App(): JSX.Element {
  effect(() => {
    if (!ready()) return;
    const gateway = gatewaySignal();
    resetActions.set(new CodexResetActions(gateway, () => reloadFor(gateway)));
    ++generation;
    pushPending = false;
    pushQueued = false;
    bootstrap.set(undefined);
    loading.set(true);
    error.set("");
    return connectActivity(gateway, (data) => {
      if (gateway !== gatewaySignal()) return;
      // A manual refresh already in progress owns its result. A recovered
      // SSE bootstrap supersedes any automatic REST fallback, including its error.
      if (manualRefresh === generation) return;
      ++generation;
      acceptActivitySnapshot(data);
      bootstrap.set(data);
      loading.set(false);
      error.set("");
      if (pushPending) queuePushRefresh(gateway);
    }, () => { if (gateway === gatewaySignal()) void reload("fallback"); },
    () => { if (gateway === gatewaySignal()) queuePushRefresh(gateway); },
    () => { if (gateway === gatewaySignal()) queuePushRefresh(gateway); });
  });
  if (!started) {
    started = true;
    void start();
    keymap.bind("mod+r", () => { void reload().then(() => notify(error() ? "刷新失败" : "网关数据已刷新", error() ? "error" : "success")); });
    TABS.forEach((tab, index) => keymap.bind(`mod+${index + 1}`, () => selectTab(tab)));
  }
  return (
    <View testID="console-root" class="flex-1 bg-background">
      <TabBar />
      <View style={{ flex: 1, minHeight: 0, minWidth: 0 }}>
        <If when={ready()} else={
          <View style={{ padding: 28, alignItems: "center" }}>
            <Text class="text-xs text-muted-foreground">读取网关配置…</Text>
          </View>
        }>
          <Content />
        </If>
      </View>
      <StatusBar />
      <NoticeHost />
    </View>
  );
}

mount(() => (
  <Window id="main">
    <App />
  </Window>
));
