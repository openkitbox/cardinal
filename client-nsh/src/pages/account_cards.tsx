//! Account presentation: derives display values from the bootstrap snapshot only.
import { Canvas, computed, Image, type JSX, Text, View, signal } from "nsh";
import type { Bootstrap, Provider, ProviderKey, KeyGroupView, KeyQuotaSnapshotRow, QuotaHistoryPoint, BalanceHistoryPoint, QuotaWindow, RestRow } from "../api";
import { activityInflight } from "../activity";
import { displayOffsetMinutes, displayTimestamp } from "../format";
import { windowTrend, quotaBand, resetLine, shortDate, trendLabel, type Trend as TrendData } from "./account_trend";
import { poolStats } from "./account_pool_stats";
import { Button } from "../ui";
import { Meter } from "../design";
import { AccountDragGrip, type AccountDragHandle } from "./account_drag";
import { CodexResetButton, CodexResetStatus, type CodexResetActions } from "./codex_reset";
import { brandForName, type BrandKey, providerTitle, variantTags } from "./catalog";
import anthropic from "../../assets/providers/anthropic.svg";
import commandcode from "../../assets/providers/commandcode.svg";
import cursor from "../../assets/providers/cursor.svg";
import deepseek from "../../assets/providers/deepseek.svg";
import gemini from "../../assets/providers/gemini.svg";
import kimi from "../../assets/providers/kimi.svg";
import kiro from "../../assets/providers/kiro.svg";
import openai from "../../assets/providers/openai.svg";
import opencode from "../../assets/providers/opencode.svg";
import workbuddy from "../../assets/providers/workbuddy.svg";
import zhipu from "../../assets/providers/zhipu.svg";
import eye from "../../assets/icons/eye.svg";
import eyeOff from "../../assets/icons/eye-off.svg";

export type AccountGroup = KeyGroupView;
export interface AccountView {
  key: ProviderKey;
  provider?: Provider;
  groups: AccountGroup[];
  snapshot?: KeyQuotaSnapshotRow;
  quotaHistory: QuotaHistoryPoint[];
  balanceHistory: BalanceHistoryPoint[];
  resting: boolean;
  /** Latest still-active whole-account rest, as epoch milliseconds. */
  restUntil?: number;
}
export function accountGroups(data?: Bootstrap): AccountGroup[] {
  return data?.key_groups ?? [];
}
/** Model-scoped rests leave the account usable, so only whole-key rests count. */
function activeRest(rests: readonly RestRow[], keyId: number, now: number): number | undefined {
  let latest: number | undefined;
  for (const rest of rests) {
    if (rest.key_id !== keyId || rest.model != null) continue;
    const until = Date.parse(rest.rest_until);
    if (Number.isFinite(until) && until > now && (latest === undefined || until > latest)) latest = until;
  }
  return latest;
}
export function accounts(data?: Bootstrap, now = Date.now()): AccountView[] {
  const groups = accountGroups(data);
  const snapshots = data?.quota_snapshots ?? [];
  const quotaHistory = data?.quota_history ?? [];
  const balanceHistory = data?.balance_history ?? [];
  const rests = data?.rests ?? [];
  return [...(data?.keys ?? [])]
    .sort((a, b) => a.position - b.position || a.id - b.id)
    .map((key) => {
      const restUntil = activeRest(rests, key.id, now);
      return {
        key,
        provider: data?.providers.find((p) => p.id === key.provider_id),
        groups: groups.filter((g) => g.key_ids.includes(key.id)),
        snapshot: snapshots.find((s) => s.key_id === key.id),
        quotaHistory: quotaHistory.filter((p) => p.key_id === key.id),
        balanceHistory: balanceHistory.filter((p) => p.key_id === key.id),
        resting: restUntil !== undefined,
        restUntil,
      };
    });
}
export { providerTitle };
const logos = { anthropic, commandcode, cursor, deepseek, gemini, kimi, kiro, openai, opencode, workbuddy, glm: zhipu, zcode: zhipu } satisfies Record<BrandKey, unknown>;
export function Brand(props: { name: string }): JSX.Element {
  const logo = computed(() => {
    const brand = brandForName(props.name);
    return brand && logos[brand.key];
  });
  return <If when={logo() !== undefined} else={<Text style={{width:18,height:18,flexShrink:0}} class="text-sm font-semibold">{props.name.slice(0, 1).toUpperCase()}</Text>}>
    <Image src={logo()} style={{ width: 18, height: 18, flexShrink: 0 }} />
  </If>;
}
export function accountWidth(viewport: number): number {
  const w = viewport - 48;
  const n = Math.max(1, Math.floor((w + 16) / 266));
  return Math.floor((w - (n - 1) * 16) / n);
}
const money = (n: number, s = "$") => `${s}${n.toFixed(2)}`;
const clamp = (pct: number) => Math.max(0, Math.min(100, pct));
const pct = (n: number) => Number.isFinite(n) ? `${Math.round(n)}%` : "—";
function tone(used: number) {
  const band = quotaBand(used);
  return band === "unknown" ? "muted" : band;
}
function probeAge(row: AccountView): string {
  const stamp = row.snapshot?.fetched_at;
  if (!stamp) return "";
  const elapsed = Math.max(0, Date.now() - Date.parse(stamp));
  return elapsed >= 86400000
    ? `${Math.floor(elapsed / 86400000)} 天前`
    : elapsed >= 3600000
      ? `${Math.floor(elapsed / 3600000)} 小时前`
      : elapsed >= 60000
        ? `${Math.floor(elapsed / 60000)} 分钟前`
        : "刚刚";
}
/** Cooldown end as a wall-clock time in the display timezone; a later day keeps its date. */
function cooldownUntil(row: AccountView, timezone?: string): string | undefined {
  if (row.restUntil === undefined) return undefined;
  // displayTimestamp only yields "—" for a missing value, and activeRest keeps a valid epoch ms.
  const stamp = displayTimestamp(new Date(row.restUntil).toISOString(), timezone);
  const today = displayTimestamp(new Date().toISOString(), timezone).slice(0, 10);
  return stamp.slice(0, 10) === today
    ? `冷却至 ${stamp.slice(11, 16)}`
    : `冷却至 ${stamp.slice(5, 16)}`;
}
function mask(value: string): string {
  const parts = value.split("@");
  return parts.length === 2
    ? `${parts[0]!.slice(0, 2)}***@${parts[1]!.slice(0, 1)}***.${parts[1]!.split(".").at(-1)}`
    : `${value.slice(0, 2)}***`;
}
function Tag(props: { label: string; id?: string }): JSX.Element {
  return (
    <View
      testID={props.id}
      class="rounded border border-border"
      style={{
        paddingHorizontal: 5,
        alignSelf: "flex-start",
        flexShrink: 0,
        height: 19,
        justifyContent: "center",
      }}
    >
      <Text
        class="text-[11px] text-muted-foreground"
        style={{ numberOfLines: 1 }}
      >
        {props.label}
      </Text>
    </View>
  );
}
function Concurrency(props: { row: AccountView }): JSX.Element {
  return (
    <View style={{ flexDirection: "row", flexShrink: 0 }}><Tag
      id={`concurrency-${props.row.key.id}`}
      label={
        props.row.key.max_concurrency == null
          ? "不限"
          : `${activityInflight(props.row.key.id, props.row.key.inflight) ?? "—"}/${props.row.key.max_concurrency}`
      }
    /></View>
  );
}
function RequestInterval(props: { row: AccountView }): JSX.Element {
  return <View style={{ flexDirection: "row", alignItems: "center", flexShrink: 0 }}>
    <If when={props.row.key.request_interval_ms != null && props.row.key.request_interval_ms > 0}>
      <Tag id={`request-interval-${props.row.key.id}`} label={`${props.row.key.request_interval_ms}ms`} />
    </If>
  </View>;
}
function Label(props: { row: AccountView }): JSX.Element {
  return (
    <View
      style={{
        flexDirection: "row",
        gap: 6,
        alignItems: "center",
        minWidth: 0,
      }}
    >
      <Brand name={props.row.provider?.name ?? "?"} />
      <Text
        class="text-[13px] text-foreground"
        style={{ numberOfLines: 1, flexShrink: 1 }}
      >
        {props.row.key.label}
      </Text>
    </View>
  );
}
function Identity(props: { row: AccountView }): JSX.Element {
  const visible = signal(false);
  const name = () =>
    props.row.key.email ??
    props.row.key.account ??
    // Static-key providers (Command Code) have no OAuth bundle; the account
    // reading carries the e-mail instead.
    props.row.snapshot?.quota.account_email ??
    "";
  const plan = () => props.row.key.plan_type ?? props.row.snapshot?.quota.plan;
  return (
    <If when={name() !== "" || Boolean(plan()) || probeAge(props.row) !== ""}>
      <View
        style={{
          flexDirection: "row",
          alignItems: "center",
          gap: 6,
          minWidth: 0,
        }}
      >
        <If when={name() !== ""}>
          <View
            testID={`identity-toggle-${props.row.key.id}`}
            accessibilityLabel={visible() ? "隐藏账号" : "显示账号"}
            role="button"
            onPress={() => visible.set(!visible())}
            style={{ width: 18, height: 18, flexShrink: 0, alignItems: "center", justifyContent: "center" }}
          >
            <Image testID={`identity-${visible() ? "eye-off" : "eye"}-${props.row.key.id}`} src={visible() ? eyeOff : eye} class="tint-muted-foreground" style={{ width: 14, height: 14 }} fadeDuration={0} />
          </View>
          <Text
            class="text-[11px] text-muted-foreground"
            style={{ flexShrink: 1, numberOfLines: 1 }}
          >
            {visible() ? name() : mask(name())}
          </Text>
        </If>
        <If when={Boolean(plan())}>
          <Tag label={plan() ?? ""} />
        </If>
        <Text
          class="text-[11px] text-muted-foreground"
          style={{ numberOfLines: 1, flexShrink: 0, marginLeft: "auto" }}
        >
          {probeAge(props.row)}
        </Text>
      </View>
    </If>
  );
}
function Trend(props: { data: TrendData; offset: number; id: string }): JSX.Element {
  return (
    <Canvas
      testID={props.id}
      style={{ height: 57, width: "100%" }}
      draw={(cx, size) => {
        const trend = props.data;
        const left = 32,
          right = size.width - 4,
          top = 7,
          bottom = 43;
        const x = (ts: number) =>
          left +
          Math.max(
            0,
            Math.min(
              1,
              (ts - trend.start) / Math.max(1, trend.end - trend.start),
            ),
          ) *
            (right - left);
        const y = (p: number) => bottom - (clamp(p) / 100) * (bottom - top);
        cx.font = "10px sans-serif";
        cx.fillStyle = "#59616b";
        cx.textAlign = "right";
        cx.strokeStyle = "#cbd2da";
        cx.lineWidth = 1;
        for (const p of [100, 50, 0]) {
          cx.fillText(`${p}%`, left - 4, y(p) + 3);
          cx.setLineDash(p === 0 ? [] : [2, 3]);
          cx.beginPath();
          cx.moveTo(left, y(p));
          cx.lineTo(right, y(p));
          cx.stroke();
        }
        cx.setLineDash([]);
        cx.textAlign = "left";
        cx.fillText(trendLabel(trend, trend.start, props.offset), left, 55);
        cx.textAlign = "right";
        cx.fillText(trendLabel(trend, trend.end, props.offset), right, 55);
        const points = trend.points;
        if (points.length > 0) {
          cx.beginPath();
          cx.moveTo(x(points[0]!.ts), y(points[0]!.pct));
          for (let i = 1; i < points.length; i++) {
            const p = points[i]!;
            cx.lineTo(x(p.ts), y(p.pct));
          }
          cx.strokeStyle = "#12813c";
          cx.lineWidth = 1.5;
          cx.stroke();
          const last = points.at(-1)!;
          cx.lineTo(x(last.ts), bottom);
          cx.lineTo(x(points[0]!.ts), bottom);
          cx.closePath();
          cx.fillStyle = "#19813b18";
          cx.fill();
          if (trend.forecast !== undefined) {
            cx.beginPath();
            cx.moveTo(x(last.ts), y(last.pct));
            if (trend.crossing !== undefined) cx.lineTo(x(trend.crossing), y(100));
            cx.lineTo(x(trend.end), y(trend.forecast));
            cx.strokeStyle = "#de4545";
            cx.lineWidth = 1;
            cx.setLineDash([4, 3]);
            cx.stroke();
          }
        }
      }}
    />
  );
}
function Balance(props: { row: AccountView; offset: number }): JSX.Element {
  const balance = () => props.row.snapshot?.quota.balance;
  const segment = computed(() => {
    const h = [...props.row.balanceHistory].sort(
      (a, b) => Date.parse(a.probed_at) - Date.parse(b.probed_at),
    );
    const i = h.findLastIndex((p) => p.opens_segment);
    return i >= 0 ? h.slice(i) : [];
  });
  const total = () => segment()[0]?.amount ?? 0;
  const points = computed(() =>
    segment().map((p) => ({
      ts: Date.parse(p.probed_at),
      pct: total() > 0 ? (1 - p.amount / total()) * 100 : 0,
    })).filter(p => Number.isFinite(p.ts) && Number.isFinite(p.pct)));
  const forecast = computed(() => {
    const p = points(),
      first = p[0],
      last = p.at(-1);
    if (!first || !last || last.ts <= first.ts || last.pct <= first.pct)
      return undefined;
    return {
      ts:
        last.ts +
        ((100 - last.pct) * (last.ts - first.ts)) / (last.pct - first.pct),
      pct: 100,
    };
  });
  const trend = computed((): TrendData => {
    const p = points(), first = p[0], last = p.at(-1);
    const start = first?.ts ?? 0, now = last?.ts ?? start;
    const prediction = forecast();
    return { start, end: Math.max(start + 3600000, prediction?.ts ?? now), now, used_pct: last?.pct ?? 0, points:p, forecast: prediction?.pct };
  });
  return (
    <If when={Boolean(balance())}>
      <View style={{ gap: 5 }}>
        <View style={{ flexDirection: "row", justifyContent: "space-between" }}>
          <Text class="text-xs text-muted-foreground">余额</Text>
          <Text class="text-xs text-foreground">
            {money(balance()?.amount ?? 0, balance()?.symbol)}
            {total() > 0 ? `/${money(total(), balance()?.symbol)}` : ""}
          </Text>
        </View>
        <If when={total() > 0}>
          <Meter
            value={((balance()?.amount ?? 0) / total()) * 100}
            height={4}
            tone={tone(100 - ((balance()?.amount ?? 0) / total()) * 100)}
          />
          <View
            style={{ flexDirection: "row", justifyContent: "space-between" }}
          >
            <Text class="text-[11px] text-muted-foreground">
              已用{" "}
              {money(total() - (balance()?.amount ?? 0), balance()?.symbol)}
            </Text>
            <Text class="text-[11px] text-destructive">
              {forecast() ? `预计 ${shortDate(forecast()!.ts, props.offset)} 耗尽` : "预计 —"}
            </Text>
          </View>
          <Trend
            data={trend()}
            offset={props.offset}
            id={`balance-trend-${props.row.key.id}`}
          />
          <If when={segment()[0]?.topup != null}>
            <Text class="text-[11px] text-muted-foreground">
              {shortDate(points()[0]?.ts ?? 0, props.offset)} 充值 +
              {money(segment()[0]?.topup ?? 0, balance()?.symbol)}
            </Text>
          </If>
        </If>
      </View>
    </If>
  );
}
function remainingAmount(total: string, used: number): string {
  const match = /^(\D*)(\d+(?:\.\d+)?)([^\d]*)$/.exec(total);
  if (!match || !Number.isFinite(used)) return total;
  const remaining = Number(match[2]) * clamp(100 - used) / 100;
  return `${match[1]}${remaining % 1 === 0 ? remaining.toFixed(0) : remaining.toFixed(2)}${match[3]}/${total}`;
}

function QuotaMeter(props: { row: AccountView; window: QuotaWindow; offset: number; now: number }): JSX.Element {
  const trend = computed(() => windowTrend(props.window, props.row.snapshot?.fetched_at ?? "", props.row.quotaHistory, props.now));
  const reset = () => resetLine(props.window.resets_at, props.now, props.offset);
  return <WindowMeter name={props.window.name} usedPct={props.window.used_pct} used={props.window.used}
    total={props.window.total ? remainingAmount(props.window.total, props.window.used_pct) : undefined}
    reset={reset()} trend={trend()} offset={props.offset} id={`quota-trend-${props.row.key.id}-${props.window.name}`} />;
}

function WindowMeter(props: {
  name: string;
  usedPct: number;
  used?: string | null;
  total?: string;
  reset?: string;
  trend?: TrendData;
  offset: number;
  id: string;
  pool?: boolean;
}): JSX.Element {
  const band = () => tone(props.usedPct);
  const forecast = () => {
    const value = props.trend?.forecast;
    const crossing = props.trend?.crossing;
    return `预计 ${value === undefined ? "—" : pct(value)}${crossing !== undefined && (value ?? 0) > 100 ? ` · ${trendLabel(props.trend!, crossing, props.offset)} 超额` : ""}`;
  };
  return <View style={{ gap: 4 }}>
    <View style={{ flexDirection:"row", justifyContent:"space-between", gap:4 }}>
      <Text class="text-xs text-muted-foreground" style={{flexShrink:1,numberOfLines:1}}>{props.name}</Text>
      <If when={Boolean(props.total)}><Text class="text-xs text-foreground" style={{numberOfLines:1}}>{props.total}</Text></If>
    </View>
    <Meter value={band() === "muted" ? 0 : 100 - props.usedPct} tone={band()} height={4} />
    <If when={props.reset !== undefined}><Text class="text-[11px] text-muted-foreground">{props.reset}</Text></If>
    <If when={props.pool || props.trend !== undefined}>
      <View style={{gap:2}}>
        <View style={{ flexDirection:"row", justifyContent:"space-between", alignItems:"center", gap:4, flexWrap:"wrap" }}>
          <Text class="text-[11px] text-muted-foreground">{`${props.pool ? "已用" : "用量"} ${pct(props.usedPct)}${props.used ? ` · ${props.used}` : ""}`}</Text>
          <Text class={(props.trend?.forecast ?? 0) > 100 ? "text-[11px] text-destructive" : "text-[11px] text-muted-foreground"}>{forecast()}</Text>
        </View>
        <If when={props.trend !== undefined}>
          <Trend data={props.trend!} offset={props.offset} id={props.id} />
        </If>
      </View>
    </If>
  </View>;
}

function Quotas(props: { row: AccountView; timezone?: string; resetActions: CodexResetActions }): JSX.Element {
  const windows = () => props.row.snapshot?.quota.windows ?? [];
  const offset = () => displayOffsetMinutes(props.timezone);
  const quota = () => props.row.snapshot?.quota;
  const date = (value?: string | null) => displayTimestamp(value, props.timezone).slice(0, 16);
  return (
    <View style={{ gap: 10 }}>
      <Each of={windows()}>
        {(w) => <QuotaMeter row={props.row} window={w()} offset={offset()} now={Date.now()} />}
      </Each>
      <Balance row={props.row} offset={offset()} />
      <If when={Boolean(quota()?.active_until)}>
        <Text class="text-[11px] text-muted-foreground">{`订阅有效至 ${date(quota()?.active_until)}`}</Text>
      </If>
      <If when={quota()?.codex_resets != null || props.resetActions.state(props.row) !== undefined}>
        <View style={{ flexDirection: "row", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
          <Text class="text-xs text-success">{`可用重置 ${quota()?.codex_resets?.available_count ?? "—"} 次`}</Text>
          <CodexResetButton row={props.row} actions={props.resetActions} start={() => void props.resetActions.start(props.row)} />
        </View>
        <If when={props.resetActions.state(props.row) !== undefined}>
          <CodexResetStatus row={props.row} actions={props.resetActions} timezone={props.timezone} confirm={() => void props.resetActions.confirm(props.row)} cancel={() => props.resetActions.cancel(props.row)} />
        </If>
        <Each of={quota()?.codex_resets?.credits?.filter(c => c.status === "available") ?? []}>
          {(c) => <Text class="text-[11px] text-muted-foreground">{`${c().reset_type ?? "全部限额窗口"} · 发放 ${date(c().granted_at)} · 过期 ${date(c().expires_at)}`}</Text>}
        </Each>
      </If>
      <Each of={props.row.snapshot?.quota.details ?? []}>
        {(detail) => (
          <Text class="text-xs text-muted-foreground">{detail()}</Text>
        )}
      </Each>
    </View>
  );
}

interface CardProps {
  width: number;
  drag?: AccountDragHandle;
  reorder?: boolean;
  timezone?: string;
}

function CardFrame(props: CardProps & { id: number; testID: string; dimmed?: boolean; children?: JSX.Element }): JSX.Element {
  const hovered = signal(false);
  return (
    <View
      testID={props.testID}
      class="bg-card border border-border rounded-(--radius-card)"
      onLayout={e => props.drag?.layout(props.id, e.bounds.origin.x, e.bounds.origin.y, e.bounds.size.width, e.bounds.size.height)}
      onMouseEnter={() => hovered.set(true)}
      onMouseLeave={() => hovered.set(false)}
      style={{ width: props.width, minHeight: 326, padding: 13, gap: 8, position: "relative", opacity: props.drag?.dragging() === props.id ? 0.4 : props.dimmed ? 0.6 : 1 }}
    >
      <If when={props.reorder === true && props.drag !== undefined}>
        <AccountDragGrip
          id={props.id}
          drag={props.drag!}
          visible={hovered() || props.drag?.dragging() === props.id}
          active={props.drag?.dragging() === props.id}
        />
        <If when={props.drag?.target()?.id === props.id && props.drag?.dragging() !== props.id}>
          <View
            testID={`account-drop-line-${props.id}-${props.drag?.target()?.side}`}
            class="bg-primary"
            style={{ position: "absolute", top: 0, bottom: 0, width: 2, zIndex: 2, ...(props.drag?.target()?.side === "before" ? { left: -9 } : { right: -9 }) }}
          />
        </If>
      </If>
      {props.children}
    </View>
  );
}

export function PoolCard(props: CardProps & {
  id: number;
  name: string;
  members: AccountView[];
  now: number;
  open: () => void;
}): JSX.Element {
  const stats = computed(() => poolStats(props.members, props.now));
  const offset = () => displayOffsetMinutes(props.timezone);
  const reset = (time?: number) => time === undefined ? "下次重置 —" : "下次" + (resetLine(new Date(time).toISOString(), props.now, offset()) ?? "重置 —");
  return <CardFrame id={props.id} testID={`account-pool-${props.id}`} width={props.width} drag={props.drag} reorder={props.reorder}>
    <View style={{ flexDirection: "row", alignItems: "center", gap: 6 }}>
      <Text class="text-primary">▦</Text>
      <Text class="text-sm font-semibold text-foreground" style={{ flex: 1, numberOfLines: 1 }}>{props.name}</Text>
      <Text class="text-[11px] text-muted-foreground">{`可用 ${stats().available}/${props.members.length} · 限额 ${stats().limited}`}</Text>
    </View>
    <View style={{ gap: 10 }}>
      <Each of={stats().windows}>{window =>
        <WindowMeter pool name={window().name} usedPct={window().usedPct ?? NaN}
          total={window().coverage < props.members.length ? `覆盖 ${window().coverage}/${props.members.length}` : undefined}
          reset={reset(window().nextReset)} trend={window().trend} offset={offset()} id={`pool-trend-${props.id}-${window().name}`} />
      }</Each>
      <If when={!stats().windows.length}><Text class="text-xs text-muted-foreground">暂无额度数据</Text></If>
    </View>
    <View style={{ flex: 1 }} />
    <View style={{ flexDirection: "row", alignItems: "center", gap: 6 }}>
      <Text class="text-[11px] text-muted-foreground" style={{ flex: 1 }}>{stats().outlook}</Text>
      <Button label="成员" variant="quiet" testID={`pool-members-${props.id}`} onPress={props.open} />
    </View>
  </CardFrame>;
}

export function AccountCard(props: CardProps & {
  row: AccountView;
  menu: JSX.Element;
  clearRest: () => void;
  busy: boolean;
  resetActions: CodexResetActions;
}): JSX.Element {
  const tags = () => variantTags(props.row.provider);
  const models = () => props.row.key.allowed_models ?? [];
  return (
    <CardFrame id={props.row.key.id} testID={`account-${props.row.key.id}`} width={props.width} drag={props.drag} reorder={props.reorder}
      dimmed={!props.row.key.enabled || props.row.provider?.enabled === false}>
      <View style={{ flexDirection: "row", alignItems: "center", gap: 6, paddingRight: 32, flexWrap: "wrap" }}>
        <View style={{ flexDirection: "row", alignItems: "center", gap: 6, minWidth: 0, flexWrap: "wrap" }}>
          <Label row={props.row} />
          <Each of={props.row.groups}>{(g) => <Tag id={`group-${props.row.key.id}-${g().id}`} label={g().name} />}</Each>
          <Concurrency row={props.row} />
          <RequestInterval row={props.row} />
        </View>
      </View>
      <View style={{ position: "absolute", top: 13, right: 13 }}>
        {props.menu}
      </View>
      <Identity row={props.row} />
      <If
        when={
          tags().length > 0 || Boolean(props.row.key.proxy_configured)
        }
      >
        <View style={{ flexDirection: "row", gap: 4, flexWrap: "wrap" }}>
          <Each of={tags()}>{(tag) => <Tag label={tag()} />}</Each>
          <If when={props.row.key.proxy_configured}>
            <Tag label="代理" />
          </If>
        </View>
      </If>
      <If when={Boolean(props.row.key.archived_at) || !props.row.key.enabled}>
        <Tag label={props.row.key.archived_at ? "归档" : "停用"} />
      </If>
      <If
        when={
          props.row.resting &&
          !props.row.key.archived_at &&
          props.row.key.enabled
        }
      >
        <View style={{ flexDirection: "row", alignItems: "center", gap: 6 }}>
          <Tag
            id={`rest-${props.row.key.id}`}
            label={cooldownUntil(props.row, props.timezone) ?? "冷却"}
          />
          <View
            testID={`clear-rest-${props.row.key.id}`}
            accessibilityLabel="清除冷却并激活账号"
            role="button"
            onPress={props.busy ? undefined : props.clearRest}
            class="rounded border border-border hover:bg-secondary"
            style={{
              paddingHorizontal: 6,
              height: 19,
              flexShrink: 0,
              justifyContent: "center",
              opacity: props.busy ? 0.5 : 1,
            }}
          >
            <Text class="text-[11px] text-foreground" style={{ numberOfLines: 1 }}>
              激活
            </Text>
          </View>
        </View>
      </If>
      <Quotas row={props.row} timezone={props.timezone} resetActions={props.resetActions} />
      <View style={{ flex: 1 }} />
      <If when={models().length > 0}>
        <View testID={`models-${props.row.key.id}`} style={{gap:4}}>
          <Each of={models().slice(0, 2)}>
            {(m) => <Text class="text-xs text-foreground" style={{numberOfLines:1}}>{m()}</Text>}
          </Each>
          <If when={models().length > 2}><Text class="text-[11px] text-muted-foreground">{`其他模型 ${models().length - 2} 个`}</Text></If>
        </View>
      </If>
    </CardFrame>
  );
}
export function summary(row: AccountView): string {
  const q = row.snapshot?.quota;
  if (!q) return "";
  return (
    [
      ...q.windows.map((w) => `${w.name} ${pct(w.used_pct)}`),
      ...(q.balance
        ? [`余额 ${money(q.balance.amount, q.balance.symbol)}`]
        : []),
    ].join(" · ") || "—"
  );
}
const widths = [16, 9, 17, 10, 8, 17, 8, 7, 8];
const titles = [
  "账号",
  "供应商",
  "登录身份 / 计划",
  "分组",
  "并发",
  "额度摘要",
  "状态",
  "探针时间",
  "操作",
];
export function AccountList(props: {
  rows: AccountView[];
  menu: (row: AccountView) => JSX.Element;
  resetActions: CodexResetActions;
  timezone?: string;
}): JSX.Element {
  return (
    <View>
      <View
        testID="accounts-list-header"
        class="border-b border-border"
        style={{ flexDirection: "row", height: 25, alignItems: "center" }}
      >
        <Each of={titles}>
          {(title, i) => (
            <Text
              class="text-[11px] text-muted-foreground"
              style={{ width: `${widths[i()]}%`, numberOfLines: 1 }}
            >
              {title()}
            </Text>
          )}
        </Each>
      </View>
      <Each of={props.rows}>
        {(row) => (
          <View>
          <View
            testID={`account-${row().key.id}`}
            class="border-b border-border"
            style={{ flexDirection: "row", alignItems: "center", height: 40 }}
          >
            <View style={{ width: "16%" }}>
              <Label row={row()} />
            </View>
            <Text
              class="text-xs text-foreground"
              style={{ width: "9%", numberOfLines: 1 }}
            >
              {providerTitle(row().provider?.name ?? "")}
            </Text>
            <View style={{ width: "17%", paddingRight: 8 }}>
              <Identity row={row()} />
            </View>
            <View style={{ width: "10%", flexDirection: "row", gap: 4 }}>
              <Each of={row().groups}>{(g) => <Tag label={g().name} />}</Each>
            </View>
            <View style={{ width: "8%", alignItems: "flex-start" }}>
              <Concurrency row={row()} />
            </View>
            <Text
              class="text-[11px] text-muted-foreground"
              style={{ width: "17%", numberOfLines: 1 }}
            >
              {summary(row())}
            </Text>
            <Text
              class="text-xs text-foreground"
              style={{ width: "8%", numberOfLines: 1 }}
            >
              {row().key.archived_at
                ? "归档"
                : !row().key.enabled
                  ? "停用"
                  : row().resting
                    ? cooldownUntil(row(), props.timezone) ?? "冷却"
                    : "启用"}
            </Text>
            <Text
              class="text-[11px] text-muted-foreground"
              style={{ width: "7%", numberOfLines: 1 }}
            >
              {probeAge(row())}
            </Text>
            <View style={{ width: "8%", alignItems: "flex-start" }}>
              {props.menu(row())}
            </View>
          </View>
          <If when={props.resetActions.button(row()) !== undefined || props.resetActions.state(row()) !== undefined}>
            <View style={{ padding: 8, gap: 4 }} class="border-b border-border">
              <View style={{ flexDirection: "row", alignItems: "center", gap: 8 }}>
                <Text class="text-xs text-success">{`可用重置 ${row().snapshot?.quota.codex_resets?.available_count ?? "—"} 次`}</Text>
                <CodexResetButton row={row()} actions={props.resetActions} start={() => void props.resetActions.start(row())} />
              </View>
              <If when={props.resetActions.state(row()) !== undefined}>
                <CodexResetStatus row={row()} actions={props.resetActions} timezone={props.timezone} confirm={() => void props.resetActions.confirm(row())} cancel={() => props.resetActions.cancel(row())} />
              </If>
            </View>
          </If>
          </View>
        )}
      </Each>
    </View>
  );
}
