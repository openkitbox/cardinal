import { type JSX, View, Text, Scroll, Overlay, windowSize, signal, effect, openUrl, Clipboard } from "nsh";
import { Input } from "nsh/base";
import { Button, Segment } from "../ui";
import { notify } from "../toast";
import type { AccountGroup } from "./account_cards";
import type { AccountModel, Provider } from "../api";
import {
  CUSTOM_PROTOCOLS, OPENAI_ENTRIES, ZCODE_FAMILIES, ZCODE_PLANS,
  hasCodingPlan, hasRegionVariants, offersDualMode, providerTitle,
  type CredentialKind, type ProviderChoice, type CatalogSpec,
} from "./catalog";
import type { ParsedKiroExport } from "./kiro_import";
import { ProviderPicker } from "./provider_picker";

export interface AccountDraft {
  id: number | null;
  choice: ProviderChoice;
  label: string;
  automatic: boolean;
  apiKey: string;
  concurrency: string;
  requestInterval: string;
  proxy: string;
  proxyClear: boolean;
  proxyConfigured: boolean;
  groupIds: number[];
  models: string[];
  catalog: unknown[];
  validation?: AccountModel[];
  credential: string;
  kiro?: ParsedKiroExport;
  kiroIssue?: string;
  zcodeChannels?: ReadonlyArray<typeof ZCODE_FAMILIES[number]>;
  authKind: string;
}

export interface LoginView {
  status: string;
  terminal: boolean;
  url: string;
  code: string;
  expiresAt: number | null;
  candidates: Array<Record<string, unknown>>;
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
  id?: string;
}): JSX.Element {
  return (
    <Input
      testID={props.id}
      class="rounded-(--radius) border border-border bg-input text-foreground"
      style={{
        width: props.width ?? "100%",
        maxWidth: "100%",
        height: 26,
        paddingHorizontal: 8,
        fontSize: 12,
      }}
      value={props.value}
      placeholder={props.placeholder}
      masked={props.masked}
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
interface FormProps {
  draft: AccountDraft;
  kind: CredentialKind;
  providers: Provider[];
  spec?: CatalogSpec;
  issue: string;
  kiroLabel?: string;
  groups: AccountGroup[];
  width?: number;
  change: (patch: Partial<AccountDraft>) => void;
  choose: (patch: Partial<ProviderChoice>) => void;
  cancel: () => void;
  save: () => void;
  relogin: () => void;
  probe: () => void;
  reveal: () => void;
  credentialPreview: string;
  login: LoginView | null;
  poll: (candidate?: Record<string, unknown>) => void;
  error: string;
  busy: boolean;
  writing: boolean;
  recovery: { type: "kiro"; pending: unknown[] } | { type: "unknown" | "snapshot" } | null;
}

function Entrances(props: FormProps): JSX.Element {
  const choice = () => props.draft.choice;
  const brand = () => String(choice().selection);
  return <>
    <If when={brand() === "openai"}>
      <Row label="接入方式"><Segment idPrefix="openai-entry" options={OPENAI_ENTRIES} value={choice().openaiEntry ?? "openai"}
        onChange={openaiEntry => props.choose({ openaiEntry })} /></Row>
    </If>
    <If when={hasRegionVariants(brand())}>
      <Row label="区域"><Segment idPrefix="region" options={[["domestic", "国内"], ["international", "国际"]]} value={choice().region ?? "domestic"}
        onChange={region => props.choose({ region })} /></Row>
    </If>
    <If when={hasCodingPlan(brand())}>
      <Row label="套餐"><Segment idPrefix="plan" options={[["standard", "普通"], ["coding", "Coding Plan"]]} value={choice().codingPlan ? "coding" : "standard"}
        onChange={value => props.choose({ codingPlan: value === "coding" })} /></Row>
    </If>
    <If when={offersDualMode(brand())}>
      <Row label="认证方式"><Segment idPrefix="mode" options={[["login", "账号登录"], ["apiKey", "API Key"]] as const} value={choice().credentialMode ?? "login"}
        onChange={credentialMode => props.choose({ credentialMode })} /></Row>
    </If>
    <If when={brand() === "zcode"}>
      <Row label="渠道"><Segment options={ZCODE_FAMILIES} value={choice().zcodeFamily ?? "zai"} onChange={zcodeFamily => props.choose({ zcodeFamily })} /></Row>
      <Row label="套餐"><Segment options={ZCODE_PLANS} value={choice().zcodePlan ?? "individual"} onChange={zcodePlan => props.choose({ zcodePlan })} /></Row>
    </If>
    <If when={brand() === "custom"}>
      <Row label="供应商名称"><Entry id="custom-name" value={choice().customName ?? ""} placeholder="唯一名称" onChange={customName => props.choose({ customName })} /></Row>
      <Row label="协议">
        <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 4 }}>
          <Each of={CUSTOM_PROTOCOLS}>{p => <Chip label={p().label} selected={choice().customProtocol === p().protocol}
            onPress={() => props.choose({ customProtocol: p().protocol })} />}</Each>
        </View>
      </Row>
      <Row label="服务地址"><Entry id="custom-url" value={choice().customBaseUrl ?? ""}
        placeholder={CUSTOM_PROTOCOLS.find(c => c.protocol === choice().customProtocol)?.placeholder}
        onChange={customBaseUrl => props.choose({ customBaseUrl })} /></Row>
      <Row label="DNS"><Segment options={[["overseas", "国际"], ["domestic", "国内"]]} value={choice().customDns ?? "overseas"}
        onChange={customDns => props.choose({ customDns })} /></Row>
    </If>
  </>;
}

function LoginPanel(props: FormProps): JSX.Element {
  const now = signal(Date.now());
  const session = () => props.login;
  effect(() => {
    if (!session()?.expiresAt || session()?.terminal) return;
    now.set(Date.now());
    const timer = setInterval(() => now.set(Date.now()), 1000);
    return () => clearInterval(timer);
  });
  const countdown = () => {
    const seconds = Math.max(0, Math.ceil(((session()?.expiresAt ?? 0) - now()) / 1000));
    return seconds ? `剩余 ${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}` : "已到期";
  };
  const copy = (value: string) => {
    void Clipboard.writeText(value).then(result => {
      if (result === "failed") notify("复制失败，请重试", "error");
      else notify("已复制");
    }).catch(() => notify("复制失败，请重试", "error"));
  };
  const openPage = () => {
    void openUrl(session()?.url ?? "").then(r => {
      if (!r.opened) notify("无法打开登录页，请复制链接手动打开", "error");
    }).catch(() => notify("无法打开登录页，请复制链接手动打开", "error"));
  };
  return <View testID="login-row" class="rounded-md bg-secondary" style={{ padding: 10, gap: 6 }}>
    <If when={session()?.terminal} else={<>
      <View style={{ flexDirection: "row", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
        <Text class="text-xs text-foreground">等待登录 · 自动检测中</Text>
        <If when={!!session()?.expiresAt}><Text class="text-xs text-muted-foreground">{countdown()}</Text></If>
        <Button label="查询状态" variant="quiet" onPress={() => props.poll()} />
      </View>
      <View style={{ flexDirection: "row", alignItems: "center", flexWrap: "wrap", gap: 6 }}>
        <If when={!!session()?.code}>
          <Text testID="login-code" class="text-sm font-semibold text-foreground" style={{ fontFamily: "Menlo" }}>{session()?.code}</Text>
          <Button label="复制验证码" variant="quiet" onPress={() => copy(session()?.code ?? "")} />
        </If>
        <If when={!!session()?.url}>
          <Button testID="login-url" label="打开登录页" variant="quiet" onPress={openPage} />
          <Button label="复制链接" variant="quiet" onPress={() => copy(session()?.url ?? "")} />
        </If>
      </View>
      <Each of={session()?.candidates ?? []}>{c => <Button
        label={`选择 ${c().organization_name ?? c().organization_id} / ${c().project_name ?? c().project_id}`}
        variant="quiet" onPress={() => props.poll(c())} />}</Each>
    </>}><Text class="text-xs text-destructive">{session()?.status}</Text></If>
  </View>;
}

function ModelChoices(props: FormProps): JSX.Element {
  const query = signal("");
  const choices = () => props.draft.catalog.filter(m => modelId(m).toLowerCase().includes(query().trim().toLowerCase()));
  const toggle = (id: string) => {
    const models = props.draft.models;
    props.change({ models: models.includes(id) ? models.filter(m => m !== id) : [...models, id] });
  };
  effect(() => { if (!props.draft.catalog.length) query.set(""); });
  return <>
    <Row label="模型">
      <View style={{ flexDirection: "row", flexWrap: "wrap", alignItems: "center", gap: 8 }}>
        <Button label={props.draft.id === null ? "获取模型" : "重新获取"} variant="quiet" onPress={props.probe}
          disabled={props.busy || (props.draft.id === null && (!props.spec || !props.draft.apiKey.trim()))} />
        <Text class="text-xs text-muted-foreground">{props.draft.models.length ? `已选 ${props.draft.models.length} 个` : "默认全部模型"}</Text>
        <If when={props.draft.models.length > 0}><Button label="恢复全部" variant="ghost" onPress={() => props.change({ models: [] })} /></If>
      </View>
    </Row>
    <If when={props.draft.catalog.length > 0}>
      <Entry id="model-search" value={query()} placeholder="搜索模型" onChange={v => query.set(v)} />
      <Scroll testID="model-scroll" style={{ maxHeight: 86, flexShrink: 0 }}>
        <View style={{ width: "100%", flexDirection: "row", flexWrap: "wrap", gap: 4 }}>
          <Each of={choices()}>{m => <Chip label={modelLabel(m())} selected={props.draft.models.includes(modelId(m()))} onPress={() => toggle(modelId(m()))} />}</Each>
          <If when={!choices().length}><Text class="text-xs text-muted-foreground">未找到模型</Text></If>
        </View>
      </Scroll>
    </If>
    <If when={!props.draft.catalog.length}>
      <If when={!!props.draft.validation}><Text class="text-xs text-muted-foreground">校验通过，未返回可选模型</Text></If>
      <Each of={props.draft.models}>{m => <Chip label={m()} selected onPress={() => toggle(m())} />}</Each>
    </If>
  </>;
}

function Fields(props: FormProps): JSX.Element {
  const more = signal(false);
  const creating = () => props.draft.id === null;
  const kiro = () => creating() && props.kind === "kiro";
  const toggleGroup = (id: number) => {
    const groups = props.draft.groupIds;
    props.change({ groupIds: groups.includes(id) ? groups.filter(g => g !== id) : [...groups, id] });
  };
  return <>
    <If when={creating()}>{Entrances(props)}</If>
    <Row label="账号名称"><Entry id="account-label" value={props.kiroLabel ?? props.draft.label} placeholder="请输入账号名称" onChange={label => props.change({ label })} /></Row>
    <If when={creating() && props.kind === "static"}>
      <Row label="API Key"><Entry id="account-key" value={props.draft.apiKey} masked placeholder="粘贴 API Key" onChange={apiKey => props.change({ apiKey })} /></Row>
    </If>
    <If when={!creating() && props.kind === "static"}>
      <Text class="text-xs text-muted-foreground">{props.credentialPreview || "••••••"}</Text>
      <Button label={props.credentialPreview ? "隐藏凭据" : "显示凭据"} variant="quiet" onPress={props.reveal} />
    </If>
    <If when={kiro()}>
      <Row label="凭据 JSON">
        <Entry id="account-credential" value={props.draft.credential} masked placeholder="粘贴 Kiro 账号 JSON，支持批量导入"
          onChange={credential => props.change({ credential })} />
      </Row>
      <If when={!!props.draft.kiro}>
        <Row label="导入预览"><Text class="text-xs text-foreground">{`${props.draft.kiro?.count} 个账号 · 区域 ${props.draft.kiro?.apiRegion}`}</Text></Row>
      </If>
    </If>
    <Row label="分组">
      <View style={{ flexDirection: "row", gap: 4, flexWrap: "wrap" }}>
        <If when={!props.groups.length}><Text class="text-xs text-muted-foreground">暂无分组</Text></If>
        <Each of={props.groups}>{g => <Chip label={g().name} selected={props.draft.groupIds.includes(g().id)} onPress={() => toggleGroup(g().id)} />}</Each>
      </View>
    </Row>
    <Row label="请求限制">
      <View testID="account-admission-row" style={{ width: "100%", minWidth: 0, flexDirection: "row", alignItems: "center", flexWrap: "nowrap", gap: 4 }}>
        <View style={{ flexDirection: "row", alignItems: "center", gap: 2, flexShrink: 1 }}>
          <Text class="text-xs text-muted-foreground">并发</Text>
          <Entry id="account-limit" width={48} value={props.draft.concurrency} placeholder="不限" onChange={concurrency => props.change({ concurrency })} />
        </View>
        <View style={{ flexDirection: "row", alignItems: "center", gap: 2, flexShrink: 1 }}>
          <Text class="text-xs text-muted-foreground">间隔</Text>
          <Entry id="account-interval" width={48} value={props.draft.requestInterval} placeholder="不限" onChange={requestInterval => props.change({ requestInterval })} />
          <Text class="text-xs text-muted-foreground">ms</Text>
        </View>
      </View>
    </Row>
    <If when={creating()} else={<>
      <If when={props.kind === "zcode"}>
        <Row label="套餐"><Text class="text-xs text-foreground">{ZCODE_PLANS.find(([id]) => id === props.draft.choice.zcodePlan)?.[1] ?? "套餐未知，无法重新登录"}</Text></Row>
        <If when={!!props.draft.choice.zcodePlan && (props.draft.zcodeChannels?.length ?? 0) > 1}>
          <Text class="text-xs text-muted-foreground">重新登录前请选择原登录渠道</Text>
          <Segment options={props.draft.zcodeChannels ?? []} value={props.draft.choice.zcodeFamily ?? null}
            onChange={zcodeFamily => props.change({ choice: { ...props.draft.choice, zcodeFamily } })} />
        </If>
      </If>
      <If when={props.kind !== "static" && props.kind !== "kiro"}>
        <Row label="登录"><Button label="重新登录" variant="quiet" onPress={props.relogin}
          disabled={props.busy || (!!props.login && !props.login.terminal) || (props.kind === "zcode" && (!props.draft.choice.zcodePlan || !props.draft.choice.zcodeFamily))} /></Row>
      </If>
      <Row label="代理"><Text class="text-xs text-muted-foreground">{props.draft.proxyConfigured && !props.draft.proxyClear ? "已配置（不回显）" : "未配置"}</Text></Row>
      <If when={props.draft.proxyConfigured}>
        <Button label={props.draft.proxyClear ? "保留代理" : "清除代理"} variant="quiet" onPress={() => props.change({ proxyClear: !props.draft.proxyClear, proxy: "" })} />
      </If>
    </>}>
      <Button label="更多设置" glyph={more() ? "⌄" : "›"} variant="ghost" onPress={() => more.set(!more())} />
    </If>
    <If when={!creating() || more()}>
      <Row label={creating() ? "代理" : "新代理"}>
        <Entry id="account-proxy" masked value={props.draft.proxy} placeholder="https:// 或 socks5://（可选）" onChange={proxy => props.change({ proxy, proxyClear: false })} />
      </Row>
      <If when={creating() && props.draft.choice.selection !== "custom" && !!props.spec}>
        <Row label="服务地址"><Text class="text-xs text-muted-foreground">{props.spec?.baseUrl}</Text></Row>
        <Row label="DNS"><Text class="text-xs text-muted-foreground">{props.spec?.dns === "domestic" ? "国内" : "国际"}</Text></Row>
      </If>
    </If>
    <If when={!!props.login}>{LoginPanel(props)}</If>
    <If when={!creating() || props.kind === "static"}>{ModelChoices(props)}</If>
  </>;
}

export function AccountForm(props: FormProps): JSX.Element {
  const title = () => {
    const key = props.draft.choice.selection;
    if (key === "custom") return "新建自定义供应商";
    if (typeof key === "number") return props.spec?.display ?? "自定义供应商";
    return providerTitle(key);
  };
  const waiting = () => !!props.login && !props.login.terminal;
  const action = () => {
    if (props.busy) return "处理中…";
    if (props.recovery?.type === "snapshot") return "重试保存模型";
    if (props.recovery?.type === "kiro") return `重试导入 ${props.recovery.pending.length} 个账号`;
    if (waiting()) return "等待登录";
    if (props.draft.id !== null) return "保存";
    if (props.kind === "kiro") return props.draft.kiro ? `导入 ${props.draft.kiro.count} 个账号` : "导入账号";
    return props.kind === "static" ? "添加账号" : "开始登录";
  };
  const footer = () => <View style={{ flexDirection: "row", alignItems: "center", gap: 8 }}>
    <View style={{ flex: 1, minWidth: 0 }}>
      <If when={!!props.error || !!props.issue}><Text class="text-xs text-destructive">{props.error || props.issue}</Text></If>
    </View>
    <Button variant="quiet" label={props.recovery ? "关闭" : "取消"} disabled={props.writing} onPress={props.cancel} />
    <If when={props.recovery?.type !== "unknown"}>
      <Button testID="account-submit" label={action()} onPress={props.save}
        disabled={props.busy || waiting() || (!props.recovery && !!props.issue)} />
    </If>
  </View>;
  return <If when={props.draft.id === null} else={
    <Panel title="编辑账号" width={props.width} id="account-form">{Fields(props)}{footer()}</Panel>
  }>
    <Overlay onCancel={props.cancel} class="bg-black/30" style={{ top: 0, bottom: 0, left: 0, right: 0, alignItems: "center", justifyContent: "center" }}>
      <View style={{ position: "absolute", top: 0, bottom: 0, left: 0, right: 0 }} onPress={props.cancel} />
      <View testID="account-form" class="bg-popover border border-border rounded-(--radius-card) shadow-lg"
        style={{ width: Math.min(740, windowSize().width - 32), height: Math.min(520, windowSize().height - 32), overflow: "hidden" }}>
        <View class="border-b border-border" style={{ paddingHorizontal: 16, height: 44, justifyContent: "center", flexShrink: 0 }}>
          <Text class="text-sm font-semibold text-foreground">添加账号</Text>
        </View>
        <View disabled={props.writing || !!props.recovery} style={{ flex: 1, minHeight: 0, flexDirection: "row" }}>
          <ProviderPicker providers={props.providers} selection={props.draft.choice.selection} onSelect={selection => props.choose({ selection })} />
          <Scroll testID="account-scroll" style={{ flex: 1, minWidth: 0, minHeight: 0 }}>
            <View style={{ width: "100%", paddingHorizontal: 20, paddingVertical: 12, gap: 6 }}>
              <Text class="text-sm font-semibold text-foreground">{title()}</Text>
              {Fields(props)}
            </View>
          </Scroll>
        </View>
        <View class="border-t border-border" style={{ paddingHorizontal: 16, paddingVertical: 12, flexShrink: 0 }}>{footer()}</View>
      </View>
    </Overlay>
  </If>;
}
