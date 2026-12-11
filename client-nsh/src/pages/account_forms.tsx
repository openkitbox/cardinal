import { type JSX, View, Text, signal, effect, openUrl, Clipboard } from "nsh";
import { Input } from "nsh/base";
import { Button } from "../ui";
import { notify } from "../toast";
import { type AccountGroup, providerTitle } from "./account_cards";
import type { Provider } from "../api";
import {
  CATALOG_VENDORS,
  hasCodingPlan,
  hasRegionVariants,
  loginKindForName,
  offersDualMode,
  resolveCatalogTarget,
  vendorKey,
} from "./catalog";
import { parseKiroExport } from "./kiro_import";

export interface AccountDraft {
  id: number | null;
  providerId: number;
  catalogName: string;
  credentialMode: "login" | "apiKey";
  region: string;
  codingPlan: boolean;
  zcodeFamily: string;
  zcodePlan: string;
  kiroApiRegion: string;
  kiroCount: number;
  kiroItems: unknown[];
  label: string;
  apiKey: string;
  concurrency: string;
  proxy: string;
  proxyClear: boolean;
  proxyConfigured: boolean;
  groupIds: number[];
  models: string[];
  catalog: unknown[];
  kind: string;
  entrance: string;
  credential: string;
  authKind: string;
  custom: boolean;
  customProtocol: string;
  customBaseUrl: string;
  customDns: string;
}

/** The protocols a hand-typed endpoint can speak. Matches the old GPUI custom
 *  provider form: Kiro and Gemini have their own import/vendor flows. */
export const CUSTOM_PROTOCOLS = [
  { protocol: "openai_chat", label: "OpenAI Chat", placeholder: "https://host/v1" },
  { protocol: "openai_responses", label: "OpenAI Responses", placeholder: "https://host/v1" },
  { protocol: "anthropic_messages", label: "Anthropic Messages", placeholder: "https://host" },
  { protocol: "openai_embeddings", label: "OpenAI Embeddings", placeholder: "https://host/v1" },
];

/** Provider row a custom-endpoint account creates. The label doubles as the
 *  provider name, exactly as in the GPUI form. */
export function customProviderBody(draft: {
  name: string;
  protocol: string;
  baseUrl: string;
  dns: string;
}): Record<string, unknown> {
  const name = draft.name.trim();
  if (!name) throw new Error("label 不能为空（同时作为自定义 provider 名）");
  if (name.includes("/")) throw new Error("label 不能包含 /");
  const baseUrl = draft.baseUrl.trim();
  if (!baseUrl) throw new Error("endpoint 不能为空");
  const scheme =
    draft.protocol === "anthropic_messages"
      ? "x_api_key"
      : draft.protocol === "gemini"
        ? "x_goog_api_key"
        : "bearer";
  return {
    name,
    protocol: draft.protocol,
    base_url: baseUrl,
    auth_scheme: scheme,
    dns: draft.dns === "domestic" ? "domestic" : "overseas",
    enabled: true,
  };
}

/** One picker entry per vendor, not one per stored provider row. The old GPUI
 *  catalog selected the vendor first and then folded region/plan variants into
 *  chips; NSH previously exposed every row and every login flow separately. */
export interface ProviderChoice {
  key: string;
  label: string;
  providers: Provider[];
}
const PROVIDER_GROUPS: Record<string, string> = {
  kimi: "kimi",
  "kimi-intl": "kimi",
  "kimi-code": "kimi",
  "kimi-code-intl": "kimi",
  glm: "glm",
  "glm-intl": "glm",
  "glm-code": "glm",
  "glm-code-intl": "glm",
  kiro: "kiro",
  "kiro-eu-central-1": "kiro",
  "kiro-us-east-1": "kiro",
  zcode: "zcode",
  "zcode-zai-code": "zcode",
  "zcode-bigmodel-code": "zcode",
  "zcode-start": "zcode",
  opencode: "opencode",
  "opencode-go": "opencode",
  workbuddy: "workbuddy",
  "workbuddy-intl": "workbuddy",
};
export function providerChoices(providers: Provider[]): ProviderChoice[] {
  const choices: ProviderChoice[] = [];
  const index = new Map<string, ProviderChoice>();
  for (const provider of providers) {
    const key = PROVIDER_GROUPS[provider.name] ?? provider.name;
    let choice = index.get(key);
    if (!choice) {
      choice = { key, label: providerTitle(key), providers: [] };
      index.set(key, choice);
      choices.push(choice);
    }
    choice.providers.push(provider);
  }
  // Vendors with no stored row yet still appear (GPUI parity): saving finds
  // or creates the row on demand, so the picker is the full catalog.
  for (const vendor of CATALOG_VENDORS) {
    if (index.has(vendor.key)) continue;
    const choice: ProviderChoice = { key: vendor.key, label: vendor.label, providers: [] };
    index.set(vendor.key, choice);
    choices.push(choice);
  }
  return choices;
}
/** A login shortcut is only needed when no stored provider row can offer the
 *  same flow; otherwise selecting the vendor row already does it. */
const LOGIN_SHORTCUTS = [
  { kind: "opencode", providers: ["opencode", "opencode-go"] },
  { kind: "workbuddy", providers: ["workbuddy", "workbuddy-intl"] },
  { kind: "cursor", providers: ["cursor"] },
  { kind: "openai", providers: ["openai-codex", "codex"] },
  { kind: "zcode", providers: ["zcode", "zcode-zai-code", "zcode-bigmodel-code", "zcode-start"] },
  { kind: "kiro", providers: ["kiro", "kiro-eu-central-1", "kiro-us-east-1"] },
  { kind: "antigravity", providers: ["antigravity"] },
];
export function Row(props: {
  label: string;
  children?: JSX.Element;
}): JSX.Element {
  return (
    <View style={{ flexDirection: "row", alignItems: "center", gap: 8 }}>
      <Text
        class="text-xs text-muted-foreground"
        style={{ width: 70, flexShrink: 0 }}
      >
        {props.label}
      </Text>
      <View style={{ flex: 1, minWidth: 0, alignItems: "flex-start" }}>
        {props.children}
      </View>
    </View>
  );
}
export function Entry(props: {
  value: string;
  onChange: (v: string) => void;
  placeholder?: string;
  width?: number;
  masked?: boolean;
  multiline?: boolean;
  id?: string;
  compact?: boolean;
}): JSX.Element {
  return (
    <Input
      testID={props.id}
      class="rounded-(--radius) border border-border bg-input text-foreground"
      style={{
        width: props.width ?? "100%",
        maxWidth: "100%",
        height: props.multiline ? 100 : props.compact ? 20 : 26,
        paddingHorizontal: 8,
        fontSize: 12,
      }}
      value={props.value}
      placeholder={props.placeholder}
      masked={props.masked}
      multiline={props.multiline}
      onChange={(e) => props.onChange(e.value)}
    />
  );
}
export function Panel(props: {
  title: string;
  width?: number;
  id?: string;
  children?: JSX.Element;
}): JSX.Element {
  return (
    <View
      testID={props.id}
      class="bg-card border border-border rounded-(--radius-card)"
      style={{ width: props.width ?? "100%", padding: 13, gap: 7 }}
    >
      <Text class="text-[13px] text-foreground">{props.title}</Text>
      {props.children}
    </View>
  );
}
export function Chip(props: {
  label: string;
  selected?: boolean;
  onPress: () => void;
}): JSX.Element {
  return <Button label={props.label} selected={props.selected} variant="quiet" onPress={props.onPress} />;
}
const modelId = (m: unknown) =>
  typeof m === "string"
    ? m
    : typeof m === "object" && m !== null && "id" in m
      ? String(m.id)
      : "";
function modelLabel(m: unknown): string {
  if (typeof m !== "object" || m === null) return modelId(m);
  const r = m as Record<string, unknown>;
  return [
    modelId(m),
    typeof r.context === "number" ? `${(r.context / 1000).toFixed(1)}k` : null,
    typeof r.max_output === "number"
      ? `出 ${(r.max_output / 1000).toFixed(1)}k`
      : null,
    Array.isArray(r.effort_levels) && r.effort_levels.length ? "推理" : null,
  ]
    .filter(Boolean)
    .join(" · ");
}
export function AccountForm(props: {
  draft: AccountDraft;
  providers: Provider[];
  groups: AccountGroup[];
  width?: number;
  change: (patch: Partial<AccountDraft>) => void;
  select: (id: number, kind?: string, catalogName?: string) => void;
  selectCustom: () => void;
  cancel: () => void;
  save: () => void;
  relogin: () => void;
  probe: () => void;
  reveal: () => void;
  credentialPreview: string;
  loginStatus: string;
  /** Short confirmation code (e.g. `VCWZ-SFTC`); empty when the vendor
   *  named none. Shown as its own copyable chip, not buried in `loginStatus`. */
  loginCode: string;
  /** HTTPS page a started login named; empty when there is none or it ended. */
  loginUrl: string;
  /** Deadline (epoch ms) of the login page, from the start answer's
   *  `expires_in`; null when the vendor named none. Shown as a countdown. */
  loginExpiresAt: number | null;
  /** The login reached a terminal state, so polling it again is pointless. */
  loginTerminal: boolean;
  poll: () => void;
  error: string;
  busy: boolean;
}): JSX.Element {
  const open = signal(false),
    query = signal(""),
    now = signal(Date.now());
  // Tick once a second while a login page is counting down so the remaining
  // validity stays live without any manual refresh.
  effect(() => {
    if (props.loginExpiresAt === null || props.loginTerminal) return;
    now.set(Date.now());
    const timer = setInterval(() => now.set(Date.now()), 1000);
    return () => clearInterval(timer);
  });
  const loginCountdown = (): string => {
    const at = props.loginExpiresAt;
    if (at === null) return "";
    const left = Math.max(0, Math.ceil((at - now()) / 1000));
    if (left === 0) return "已过期";
    const minutes = Math.floor(left / 60),
      seconds = left % 60;
    return minutes > 0
      ? `${minutes}分${String(seconds).padStart(2, "0")}秒`
      : `${seconds}秒`;
  };
  const creation = () => props.draft.id === null;
  const staticKey = () =>
    props.draft.kind === "static" ||
    (creation() && props.draft.credentialMode === "apiKey");
  const ag = () => props.draft.kind === "antigravity";
  const kiro = () => props.draft.kind === "kiro";
  /** Kinds this client can re-authorize through a login flow. Kiro and
   *  Antigravity re-authenticate by re-importing a credential instead. */
  const canRelogin = () =>
    !creation() &&
    ["openai", "opencode", "cursor", "workbuddy", "zcode"].includes(props.draft.kind);
  const choices = () =>
    props.draft.catalog.filter((m) =>
      modelId(m).toLowerCase().includes(query().toLowerCase()),
    );
  const providerOptions = () => providerChoices(props.providers);
  const loginShortcuts = () =>
    LOGIN_SHORTCUTS.filter(
      (shortcut) =>
        !props.providers.some((p) => shortcut.providers.includes(p.name)),
    );
  const variants = () =>
    providerOptions().find((choice) =>
      choice.providers.some((p) => p.id === props.draft.providerId),
    )?.providers ?? [];
  const toggleGroup = (id: number) =>
    props.change({
      groupIds: props.draft.groupIds.includes(id)
        ? props.draft.groupIds.filter((g) => g !== id)
        : [...props.draft.groupIds, id],
    });
  const toggleModel = (id: string) =>
    props.change({
      models: props.draft.models.includes(id)
        ? props.draft.models.filter((m) => m !== id)
        : [...props.draft.models, id],
    });
  /** A browser or platform can refuse to open the page (no registered handler,
   *  a sandboxed web target): say so instead of leaving the press silent. */
  const openLoginPage = () => {
    void openUrl(props.loginUrl)
      .then((result) => {
        if (!result.opened) notify("无法打开登录页，请复制链接手动打开", "error");
      })
      .catch(() => notify("无法打开登录页，请复制链接手动打开", "error"));
  };
  const copyLoginLink = () => {
    void Clipboard.writeText(props.loginUrl)
      .then((write) =>
        write === "failed"
          ? notify("复制失败，请重试", "error")
          : notify("登录链接已复制"),
      )
      .catch(() => notify("复制失败，请重试", "error"));
  };
  const copyLoginCode = () => {
    void Clipboard.writeText(props.loginCode)
      .then((write) =>
        write === "failed"
          ? notify("复制失败，请重试", "error")
          : notify("验证码已复制"),
      )
      .catch(() => notify("复制失败，请重试", "error"));
  };
  return (
    <Panel
      title={creation() ? "添加账号" : "编辑账号"}
      width={props.width}
      id="account-form"
    >
      <If when={creation()}>
        <Row label="Provider">
          <View style={{ width: 240, maxWidth: "100%", gap: 3 }}>
            <View
              testID="provider-choice"
              onPress={() => open.set(!open())}
              class="bg-input border border-border rounded"
              style={{
                height: 26,
                paddingHorizontal: 8,
                justifyContent: "center",
              }}
            >
              <Text class="text-xs text-foreground">
                {props.draft.custom
                  ? "自定义 endpoint"
                  : providerTitle(
                      props.providers.find((p) => p.id === props.draft.providerId)
                        ?.name ?? (props.draft.catalogName || "选择 Provider"),
                    )}
                　⌄
              </Text>
            </View>
            <If when={open()}>
              <View
                class="border border-border bg-popover rounded"
                style={{ gap: 3, padding: 5 }}
              >
                <Each of={providerOptions()}>
                  {(choice) => (
                    <Chip
                      label={choice().label}
                      onPress={() => {
                        props.select(
                          choice().providers[0]?.id ?? 0,
                          undefined,
                          choice().providers[0]?.name ??
                            CATALOG_VENDORS.find((v) => v.key === choice().key)
                              ?.catalogName ??
                            choice().key,
                        );
                        open.set(false);
                      }}
                    />
                  )}
                </Each>
                <Chip
                  label="自定义 endpoint"
                  onPress={() => {
                    props.selectCustom();
                    open.set(false);
                  }}
                />
                <If when={loginShortcuts().length > 0}>
                  <Text class="text-[11px] text-muted-foreground">快捷登录</Text>
                  <Each of={loginShortcuts()}>
                    {(shortcut) => (
                      <Chip
                        label={`${providerTitle(shortcut().kind)} 登录`}
                        onPress={() => {
                          const target = props.providers.find((p) =>
                            shortcut().providers.includes(p.name),
                          );
                          props.select(
                            target?.id ?? props.draft.providerId,
                            shortcut().kind,
                            target?.name ??
                              CATALOG_VENDORS.find(
                                (v) =>
                                  loginKindForName(v.catalogName) ===
                                  shortcut().kind,
                              )?.catalogName,
                          );
                          open.set(false);
                        }}
                      />
                    )}
                  </Each>
                </If>
              </View>
            </If>
          </View>
        </Row>
      </If>
      <If
        when={
          creation() &&
          !props.draft.custom &&
          (hasRegionVariants(props.draft.catalogName || props.draft.kind) ||
            hasCodingPlan(props.draft.catalogName || props.draft.kind))
        }
      >
        <If when={hasRegionVariants(props.draft.catalogName || props.draft.kind)}>
          <Row label="区域">
            <View style={{ flexDirection: "row", gap: 6 }}>
              <Chip
                label="国内"
                selected={props.draft.region !== "international"}
                onPress={() => props.change({ region: "domestic" })}
              />
              <Chip
                label="国际"
                selected={props.draft.region === "international"}
                onPress={() => props.change({ region: "international" })}
              />
            </View>
          </Row>
        </If>
        <If when={hasCodingPlan(props.draft.catalogName || props.draft.kind)}>
          <Row label="Coding Plan">
            <View style={{ flexDirection: "row", gap: 6 }}>
              <Chip
                label="普通"
                selected={!props.draft.codingPlan}
                onPress={() => props.change({ codingPlan: false })}
              />
              <Chip
                label="Coding Plan"
                selected={props.draft.codingPlan}
                onPress={() => props.change({ codingPlan: true })}
              />
            </View>
          </Row>
        </If>
      </If>
      <If
        when={
          creation() &&
          !props.draft.custom &&
          vendorKey(props.draft.catalogName || props.draft.kind) === "zcode"
        }
      >
        <Row label="渠道">
          <View style={{ flexDirection: "row", gap: 6, flexWrap: "wrap" }}>
            <Chip
              label="Z.ai"
              selected={props.draft.zcodeFamily === "zai"}
              onPress={() => props.change({ zcodeFamily: "zai" })}
            />
            <Chip
              label="BigModel"
              selected={props.draft.zcodeFamily === "bigmodel"}
              onPress={() => props.change({ zcodeFamily: "bigmodel" })}
            />
            <Chip
              label="中国区"
              selected={props.draft.zcodeFamily === "zai_cn"}
              onPress={() => props.change({ zcodeFamily: "zai_cn" })}
            />
          </View>
        </Row>
        <Row label="套餐">
          <View style={{ flexDirection: "row", gap: 6, flexWrap: "wrap" }}>
            <Chip
              label="个人"
              selected={props.draft.zcodePlan === "individual"}
              onPress={() => props.change({ zcodePlan: "individual" })}
            />
            <Chip
              label="团队"
              selected={props.draft.zcodePlan === "team"}
              onPress={() => props.change({ zcodePlan: "team" })}
            />
            <Chip
              label="Start"
              selected={props.draft.zcodePlan === "start"}
              onPress={() => props.change({ zcodePlan: "start" })}
            />
          </View>
        </Row>
      </If>
      <If
        when={
          creation() &&
          !props.draft.custom &&
          offersDualMode(props.draft.catalogName || props.draft.kind)
        }
      >
        <Row label="凭据方式">
          <View style={{ flexDirection: "row", gap: 6 }}>
            <Chip
              label="账号登录"
              selected={props.draft.credentialMode === "login"}
              onPress={() => props.change({ credentialMode: "login" })}
            />
            <Chip
              label="API Key"
              selected={props.draft.credentialMode === "apiKey"}
              onPress={() => props.change({ credentialMode: "apiKey" })}
            />
          </View>
        </Row>
      </If>
      <If when={creation() && props.draft.custom}>
        <Row label="协议">
          <View style={{ flexDirection: "row", gap: 4, flexWrap: "wrap" }}>
            <Each of={CUSTOM_PROTOCOLS}>
              {(choice) => (
                <Chip
                  label={choice().label}
                  selected={props.draft.customProtocol === choice().protocol}
                  onPress={() =>
                    props.change({ customProtocol: choice().protocol })
                  }
                />
              )}
            </Each>
          </View>
        </Row>
        <Row label="endpoint">
          <Entry
            value={props.draft.customBaseUrl}
            placeholder={
              CUSTOM_PROTOCOLS.find((c) => c.protocol === props.draft.customProtocol)
                ?.placeholder ?? "https://host/v1"
            }
            onChange={(customBaseUrl) => props.change({ customBaseUrl })}
          />
        </Row>
        <Row label="DNS">
          <View style={{ flexDirection: "row", gap: 6 }}>
            <Chip
              label="国际"
              selected={props.draft.customDns !== "domestic"}
              onPress={() => props.change({ customDns: "overseas" })}
            />
            <Chip
              label="国内"
              selected={props.draft.customDns === "domestic"}
              onPress={() => props.change({ customDns: "domestic" })}
            />
          </View>
        </Row>
        <Text class="text-[11px] text-muted-foreground">
          label 同时作为 provider 名；endpoint 填版本根（如 https://host/v1），不要带 /chat/completions 等叶子路径
        </Text>
      </If>
      <If when={!creation() && props.draft.authKind === "static"}>
        <View
          style={{
            flexDirection: "row",
            alignItems: "center",
            justifyContent: "space-between",
          }}
        >
          <Text class="text-xs text-muted-foreground">
            {props.credentialPreview || "••••••"}
          </Text>
          <Button label="显示凭据" variant="quiet" onPress={props.reveal} />
        </View>
      </If>
      <If when={canRelogin()}>
        <Row label="登录">
          <View
            style={{
              flexDirection: "row",
              alignItems: "center",
              gap: 6,
              flexWrap: "wrap",
            }}
          >
            <Button
              label="重新登录"
              variant="quiet"
              disabled={props.busy}
              onPress={props.relogin}
            />
            <Text class="text-[11px] text-muted-foreground">
              只替换凭据，label、分组与并发上限保持不变
            </Text>
          </View>
        </Row>
      </If>
      <Row label="Label">
        <Entry
          id="account-label"
          width={240}
          value={props.draft.label}
          placeholder="label (如 主用)"
          onChange={(label) => props.change({ label })}
        />
      </Row>
      <If when={ag()}>
        <Row label="客户端">
          <View style={{ flexDirection: "row", gap: 6 }}>
            <Chip
              label="个人"
              selected={props.draft.entrance !== "enterprise"}
              onPress={() => props.change({ entrance: "personal" })}
            />
            <Chip
              label="企业"
              selected={props.draft.entrance === "enterprise"}
              onPress={() => props.change({ entrance: "enterprise" })}
            />
          </View>
        </Row>
      </If>
      <If when={creation() && staticKey()}>
        <Row label="API Key">
          <Entry
            value={props.draft.apiKey}
            masked
            placeholder="sk-..."
            onChange={(apiKey) => props.change({ apiKey })}
          />
        </Row>
      </If>
      <Row label="并发上限">
        <Entry
          width={96}
          value={props.draft.concurrency}
          placeholder="并发上限 (空 = 不限)"
          onChange={(concurrency) => props.change({ concurrency })}
        />
      </Row>
      <If when={!creation()}>
        <Row label="代理">
          <Text
            class="text-[11px] text-muted-foreground"
            style={{ numberOfLines: 1 }}
          >
            {props.draft.proxyConfigured && !props.draft.proxyClear
              ? "已配置（URL 与密码不回显）"
              : "未配置"}
          </Text>
        </Row>
        <If when={props.draft.proxyConfigured}>
          <Button
            label={props.draft.proxyClear ? "保留代理" : "清除代理"}
            variant="quiet"
            onPress={() =>
              props.change({ proxyClear: !props.draft.proxyClear, proxy: "" })
            }
          />
        </If>
      </If>
      <If when={(creation() && (ag() || kiro())) || (!creation() && ag())}>
        <View style={{ flexDirection: "row", gap: 4, flexWrap: "wrap" }}>
          <Each of={props.groups}>
            {(g) => (
              <Chip
                label={g().name}
                selected={props.draft.groupIds.includes(g().id)}
                onPress={() => toggleGroup(g().id)}
              />
            )}
          </Each>
        </View>
        <Row label={ag() ? "Refresh Token" : "Kiro 凭证 JSON"}>
          <Entry
            value={props.draft.credential}
            placeholder={ag() ? "粘贴 refresh token (1//...)" : "粘贴凭证 JSON"}
            masked
            multiline
            onChange={(credential) => props.change({ credential })}
          />
        </Row>
        <Text class="text-xs text-muted-foreground">
          仅保存到服务端，界面不会显示 access token、project 或代理内容
        </Text>
        <If when={creation() && kiro() && props.draft.credential.trim() !== ""}>
          <Text class="text-[11px] text-muted-foreground">
            {(() => {
              try {
                const parsed = parseKiroExport(props.draft.credential);
                return `已解析：${parsed.count} 个账号 · 区域 ${parsed.apiRegion} · 行名 kiro-${parsed.apiRegion}`;
              } catch (e) {
                return e instanceof Error ? e.message : "JSON 无效";
              }
            })()}
          </Text>
        </If>
      </If>
      <Row label={creation() ? "代理" : "新代理"}>
        <Entry
          value={props.draft.proxy}
          placeholder="代理 (https:// 或 socks5://，可选)"
          masked
          onChange={(proxy) => props.change({ proxy, proxyClear: false })}
        />
      </Row>
      <If when={!creation() ? !ag() : !ag() && !kiro() && props.groups.length > 0}>
        <Row label="分组">
          <Text class="text-xs text-muted-foreground">
            不选 = 不属于任何分组
          </Text>
        </Row>
        <View style={{ flexDirection: "row", gap: 4, flexWrap: "wrap" }}>
          <Each of={props.groups}>
            {(g) => (
              <Chip
                label={g().name}
                selected={props.draft.groupIds.includes(g().id)}
                onPress={() => toggleGroup(g().id)}
              />
            )}
          </Each>
        </View>
      </If>
      <If when={!creation() || staticKey()}>
        <Row label="模型">
          <View
            style={{
              flexDirection: "row",
              gap: 5,
              alignItems: "center",
              flexWrap: "wrap",
            }}
          >
            <Button
              label={creation() ? "获取模型" : "重新获取"}
              variant="quiet"
              onPress={props.probe}
            />
            <Text class="text-[11px] text-muted-foreground">
              不选 = 全部模型
            </Text>
          </View>
        </Row>
        <If when={props.draft.catalog.length > 0}>
          <Entry
            compact
            value={query()}
            placeholder="搜索模型"
            onChange={(v) => query.set(v)}
          />
          <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 4 }}>
            <Each of={choices()}>
              {(m) => (
                <Chip
                  label={modelLabel(m())}
                  selected={props.draft.models.includes(modelId(m()))}
                  onPress={() => toggleModel(modelId(m()))}
                />
              )}
            </Each>
          </View>
        </If>
        <If
          when={
            props.draft.catalog.length === 0 && props.draft.models.length > 0
          }
        >
          <Each of={props.draft.models}>
            {(m) => (
              <Chip label={m()} selected onPress={() => toggleModel(m())} />
            )}
          </Each>
        </If>
      </If>
      <If when={props.loginStatus !== ""}>
        <View style={{ flexDirection: "column", gap: 6 }}>
          <View
            testID="login-row"
            style={{
              flexDirection: "row",
              gap: 8,
              alignItems: "center",
              flexWrap: "wrap",
            }}
          >
            <If when={props.loginCode !== "" && !props.loginTerminal}>
              <View
                onPress={copyLoginCode}
                testID="login-code"
                accessibilityLabel="复制验证码"
                class="bg-secondary border border-border"
                style={{
                  height: 26,
                  paddingHorizontal: 8,
                  borderRadius: 6,
                  flexDirection: "row",
                  alignItems: "center",
                  flexShrink: 0,
                }}
              >
                <Text
                  class="text-xs font-medium text-foreground"
                  style={{ fontFamily: "Menlo", numberOfLines: 1 }}
                >
                  {props.loginCode}
                </Text>
              </View>
            </If>
            <If when={props.loginCode === "" || props.loginTerminal}>
              <Text class="text-xs text-muted-foreground">{props.loginStatus}</Text>
            </If>
            <If when={props.loginUrl !== ""}>
              <View
                onPress={openLoginPage}
                testID="login-url"
                style={{
                  flexShrink: 1,
                  minWidth: 0,
                  height: 26,
                  justifyContent: "center",
                  paddingHorizontal: 4,
                  borderRadius: 4,
                }}
              >
                <Text
                  class="text-xs text-primary underline"
                  style={{ numberOfLines: 1 }}
                >
                  {props.loginUrl}
                </Text>
              </View>
              <Button label="复制链接" variant="quiet" onPress={copyLoginLink} />
            </If>
            <If when={props.loginExpiresAt !== null && !props.loginTerminal}>
              <Text class="text-xs text-muted-foreground" style={{ numberOfLines: 1 }}>
                {`有效期剩余 ${loginCountdown()}`}
              </Text>
            </If>
          </View>
          <If when={!props.loginTerminal}>
            <View style={{ flexDirection: "row", gap: 6, flexWrap: "wrap" }}>
              <Button label="查询状态" variant="quiet" onPress={props.poll} />
            </View>
          </If>
        </View>
      </If>
      <If when={props.error !== ""}>
        <Text class="text-xs text-destructive">{props.error}</Text>
      </If>
      <View
        style={{ flexDirection: "row", justifyContent: "flex-end", gap: 6 }}
      >
        <Button variant="quiet" label="取消" onPress={props.cancel} />
        <Button
          label={
            props.busy
              ? "处理中…"
              : creation()
                ? ag() || kiro()
                  ? "导入账号"
                  : staticKey()
                    ? "保存"
                    : "发起"
                : !creation() && ag()
                  ? "重新导入"
                  : "保存"
          }
          onPress={props.save}
          disabled={props.busy}
        />
      </View>
    </Panel>
  );
}
