import { type JSX, View, Text, signal } from "nsh";
import { Input } from "nsh/base";
import { Button } from "../ui";
import { type AccountGroup, providerTitle } from "./account_cards";
import type { Provider } from "../api";

export interface AccountDraft {
  id: number | null;
  providerId: number;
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
}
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
  select: (id: number, kind?: string) => void;
  cancel: () => void;
  save: () => void;
  relogin: () => void;
  probe: () => void;
  reveal: () => void;
  credentialPreview: string;
  loginStatus: string;
  poll: () => void;
  error: string;
  busy: boolean;
}): JSX.Element {
  const open = signal(false),
    query = signal("");
  const creation = () => props.draft.id === null;
  const staticKey = () => props.draft.kind === "static";
  const ag = () => props.draft.kind === "antigravity";
  const kiro = () => props.draft.kind === "kiro";
  /** Kinds this client can re-authorize through a login flow. Kiro and
   *  Antigravity re-authenticate by re-importing a credential instead, and
   *  ZCode logins need a family/plan this form does not collect. */
  const canRelogin = () =>
    !creation() &&
    ["openai", "opencode", "cursor", "workbuddy"].includes(props.draft.kind);
  const choices = () =>
    props.draft.catalog.filter((m) =>
      modelId(m).toLowerCase().includes(query().toLowerCase()),
    );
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
                {providerTitle(
                  props.providers.find((p) => p.id === props.draft.providerId)
                    ?.name ?? "选择 Provider",
                )}
                　⌄
              </Text>
            </View>
            <If when={open()}>
              <View
                class="border border-border bg-popover rounded"
                style={{ gap: 3, padding: 5 }}
              >
                <Each of={props.providers}>
                  {(p) => (
                    <Chip
                      label={providerTitle(p().name)}
                      onPress={() => {
                        props.select(p().id);
                        open.set(false);
                      }}
                    />
                  )}
                </Each>
                <Each
                  of={[
                    "opencode",
                    "workbuddy",
                    "cursor",
                    "openai",
                    "zcode",
                    "kiro",
                    "antigravity",
                  ]}
                >
                  {(kind) => (
                    <Chip
                      label={`${providerTitle(kind())} 登录`}
                      onPress={() => {
                        props.select(
                          props.providers.find((p) => p.name === kind())?.id ??
                            props.draft.providerId,
                          kind(),
                        );
                        open.set(false);
                      }}
                    />
                  )}
                </Each>
              </View>
            </If>
          </View>
        </Row>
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
      <If when={creation() && ag()}>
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
      <If
        when={
          creation() &&
          (props.draft.kind === "workbuddy" || props.draft.kind === "zcode")
        }
      >
        <Row label="入口">
          <View style={{ flexDirection: "row", gap: 6 }}>
            <Chip
              label="国内"
              selected={props.draft.entrance !== "international"}
              onPress={() => props.change({ entrance: "domestic" })}
            />
            <Chip
              label="国际"
              selected={props.draft.entrance === "international"}
              onPress={() => props.change({ entrance: "international" })}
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
      <If when={creation() && (ag() || kiro())}>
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
      </If>
      <Row label={creation() ? "代理" : "新代理"}>
        <Entry
          value={props.draft.proxy}
          placeholder="代理 (https:// 或 socks5://，可选)"
          masked
          onChange={(proxy) => props.change({ proxy, proxyClear: false })}
        />
      </Row>
      <If when={!creation() || (!ag() && !kiro() && props.groups.length > 0)}>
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
        <Text class="text-xs text-muted-foreground">{props.loginStatus}</Text>
        <Button label="查询状态" variant="quiet" onPress={props.poll} />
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
                : "保存"
          }
          onPress={props.save}
          disabled={props.busy}
        />
      </View>
    </Panel>
  );
}
