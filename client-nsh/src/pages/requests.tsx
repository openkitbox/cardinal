//! Request ledger: filters and cursor navigation, explicit lazy row expansion.
import { type JSX, Clipboard, Scroll, Text, View, signal, cleanup, computed, effect, untracked } from "nsh";
import { type DatePickerValue } from "nsh/base";
import { FilterToolbar, PeriodControls, Filter } from "../filter_controls";
import { activityPersistedRevision, activityResyncRevision } from "../activity";
import { GatewayError, type Bootstrap, type Gateway, type RequestRow, type UserRow } from "../api";
import { usePageActions } from "../page_actions";
import { Button, PageBody, StateView } from "../ui";

const PAGE_SIZE = 50;
const PERSISTED_RELOAD_DEBOUNCE_MS = 100;
const states = [{ value: "", title: "全部状态" }, { value: "ok", title: "正常" }, { value: "error", title: "错误" }];
const dash = "—";

function count(value?: number | null): string {
  if (value == null) return dash;
  for (const [unit, suffix] of [[1e9, "B"], [1e6, "M"], [1e3, "k"]] as const) {
    if (Math.abs(value) >= unit) return `${(value / unit).toFixed(1)}${suffix}`;
  }
  return String(value);
}
function cost(value?: number | null): string {
  if (value == null) return dash;
  return value > 0 && value < 0.0001 ? "<$0.0001" : `$${value.toFixed(4)}`;
}
function charge(row: RequestRow): string {
  if (row.charged_microus == null || (row.rate_bp ?? 0) <= 0) return dash;
  const rounded = Math.floor((Math.abs(row.charged_microus) + 50) / 100);
  return `${rounded > 0 && row.charged_microus < 0 ? "-" : ""}$${(rounded / 10000).toFixed(4).replace(/(\.\d{2})0+$/, "$1").replace(/(\.\d{3})0$/, "$1")}`;
}
function speed(row: RequestRow): string {
  const { output_tokens: out, total_ms: total, ttft_ms: first } = row;
  if (out == null || out <= 0 || first == null || first <= 0 || total == null) return dash;
  const elapsed = total - first;
  return elapsed < 100 || out > elapsed * 10 ? dash : `${(out * 1000 / elapsed).toFixed(0)} t/s`;
}
function ttft(ms?: number | null): string {
  return ms == null || ms <= 0 ? dash : ms < 1000 ? `${ms}ms` : `${(ms / 1000).toFixed(1)}s`;
}
function cache(row: RequestRow): string {
  const { input_tokens: input, cached_input_tokens: cached } = row;
  return input == null || input <= 0 || cached == null ? dash : `${(Math.max(0, Math.min(1, cached / input)) * 100).toFixed(1)}%`;
}
function caller(row: RequestRow): string {
  const key = row.caller_key?.replace(/^cardinal-(?=.)/, "");
  return key && row.agent && key !== row.agent ? `${key}-${row.agent}` : key || row.agent || "本机";
}
function protocol(row: RequestRow): string {
  const letter = (id: string) => ({ openai_chat: "C", openai_responses: "R", anthropic_messages: "A", gemini: "G", openai_embeddings: "E" }[id] ?? id);
  const up = row.protocol;
  return !up ? dash : row.client_protocol && row.client_protocol !== up ? `${letter(row.client_protocol)}→${letter(up)}` : letter(up);
}
function supplier(row: RequestRow): string {
  return [row.key_label, row.served_model?.replace(/^[^/]+\//, "")].filter(Boolean).join("/") || dash;
}
// Use the configured fixed offset, or the current system offset.
function offsetMinutes(timezone?: string): number {
  const match = /^([+-])(\d{2})(?::?(\d{2}))?$/.exec(timezone?.trim() ?? "");
  if (match && Number(match[2]) <= 23 && Number(match[3] ?? 0) <= 59) {
    return (match[1] === "-" ? -1 : 1) * (Number(match[2]) * 60 + Number(match[3] ?? 0));
  }
  return -new Date().getTimezoneOffset();
}
function time(ts: string, timezone?: string): string {
  const date = new Date(ts);
  return Number.isNaN(date.getTime()) ? dash : new Date(date.getTime() + offsetMinutes(timezone) * 60_000).toISOString().slice(11, 19);
}
interface LedgerColumn {
  title: string;
  width?: number;
  right?: boolean;
  value: (row: RequestRow, timezone?: string) => string;
  tone?: (row: RequestRow) => string;
}
const columns: LedgerColumn[] = [
  { title: "时间", width: 84, value: (r, timezone) => time(r.ts, timezone) },
  { title: "模式", width: 52, value: protocol, tone: () => "text-muted-foreground" },
  { title: "推理", width: 44, value: r => ({ low: "L", medium: "M", high: "H", xhigh: "X", max: "MAX" }[r.effort ?? ""] ?? r.effort ?? dash), tone: r => r.effort === "max" ? "text-destructive" : r.effort === "xhigh" ? "text-warning" : r.effort === "high" ? "text-foreground" : "text-muted-foreground" },
  { title: "路由", width: 64, value: r => r.alias ?? "（直连）" },
  { title: "调用方", width: 88, value: caller },
  { title: "用户", width: 80, value: r => r.login ?? dash },
  { title: "供应商", width: 260, value: supplier },
  { title: "状态", width: 40, right: true, value: r => String(r.status), tone: r => r.status >= 500 && r.status < 600 ? "text-destructive" : r.status >= 400 && r.status < 500 ? "text-warning" : r.status >= 200 && r.status < 300 ? "text-success" : "text-muted-foreground" },
  { title: "首字", width: 48, right: true, value: r => ttft(r.ttft_ms) },
  { title: "速度", width: 84, right: true, value: speed },
  { title: "Token 入/出", width: 96, right: true, value: r => `${count(r.input_tokens)}/${count(r.output_tokens)}` },
  { title: "命中", width: 52, right: true, value: cache },
  { title: "金额", right: true, value: r => cost(r.cost_usd) },
  { title: "扣费", right: true, value: charge },
];
function Cell(props: { column: LedgerColumn; row?: RequestRow; timezone?: string }): JSX.Element {
  return <View style={{ width: props.column.width, flex: props.column.width == null ? 1 : undefined, flexShrink: props.column.width == null ? 1 : 0, minWidth: 0, paddingLeft: props.column.right ? 0 : 8, paddingRight: props.column.right ? 4 : 8, justifyContent: "center" }}>
    <Text class={props.row ? props.column.tone?.(props.row) ?? "text-foreground" : "text-muted-foreground"} style={{ fontSize: props.row ? 13 : 12, numberOfLines: 1, textAlign: props.column.right ? "right" : "left" }}>{props.row ? props.column.value(props.row, props.timezone) : props.column.title}</Text>
  </View>;
}

function dateBounds(days: number, custom: DatePickerValue, timezone?: string): { since: string; until: string } {
  const until = new Date();
  const since = new Date(until.getTime());
  const offset = offsetMinutes(timezone) * 60_000;
  if (Array.isArray(custom) && custom[0] && custom[1]) {
    const start = Date.parse(`${custom[0]}T00:00:00Z`) - offset;
    const end = Date.parse(`${custom[1]}T00:00:00Z`) - offset + 86_400_000;
    return { since: new Date(Math.max(start, end - 370 * 86_400_000)).toISOString(), until: new Date(end).toISOString() };
  }
  if (days === 0) since.setTime(Math.floor((until.getTime() + offset) / 86_400_000) * 86_400_000 - offset);
  else since.setTime(since.getTime() - days * 86_400_000);
  return { since: since.toISOString(), until: until.toISOString() };
}

// The captured content is already the admin endpoint's body, not headers or credential data.
// Never display a raw HTTP client exception (it may embed a URL or response text).
function pretty(raw: string, errorSuffix = false): string {
  const separator = errorSuffix ? raw.indexOf(": ") : -1;
  const candidate = separator < 0 ? raw : raw.slice(separator + 2);
  try { return JSON.stringify(JSON.parse(candidate), null, 2); } catch { return raw; }
}
function BodyPanel(props: { label: string; raw: string; note?: string; errorSuffix?: boolean }): JSX.Element {
  const display = computed(() => pretty(props.raw, props.errorSuffix));
  const height = computed(() => Math.max(48, Math.min(320, display().split("\n").length * 17 + 32)));
  return <View style={{ gap: 4, minWidth: 0 }}>
    <View style={{ flexDirection: "row", gap: 8, alignItems: "center" }}><Text class="text-xs text-muted-foreground">{props.label}</Text><Text class="text-[11px] text-muted-foreground">{props.note ?? ""}</Text><Button label="复制" variant="quiet" onPress={() => void Clipboard.writeText(props.raw)} /></View>
    <Scroll class="rounded-md border border-border bg-background" style={{ height: height(), minWidth: 0 }}><View selectable style={{ padding: 8 }}><Text class="text-xs text-foreground" style={{ fontFamily: "monospace" }}>{display()}</Text></View></Scroll>
  </View>;
}
function TracePanel(props: { trace: Record<string, unknown> }): JSX.Element {
  const candidates = () => Array.isArray(props.trace.candidates) ? props.trace.candidates.filter((item): item is Record<string, unknown> => item != null && typeof item === "object") : [];
  return <View style={{ gap: 4 }}>
    <View style={{ flexDirection: "row", gap: 12, alignItems: "center", flexWrap: "wrap" }}>
      <Text class="text-xs text-muted-foreground">路由决策</Text>
      <Text class="text-[11px] text-muted-foreground">{`model: ${String(props.trace.model ?? dash)} · strategy: ${String(props.trace.strategy ?? dash)}${props.trace.alias ? ` · alias: ${String(props.trace.alias)}` : ""}`}</Text>
    </View>
    <Each of={candidates()}>{candidate => <View style={{ flexDirection: "row", gap: 8, alignItems: "center" }}>
      <Text class={candidate().skipped == null ? "text-xs text-success" : "text-xs text-muted-foreground"}>{candidate().skipped == null ? "✓" : "✗"}</Text>
      <Text class="text-xs text-foreground" style={{ flex: 1, minWidth: 0, numberOfLines: 1 }}>{`${String(candidate().key_label ?? dash)} / ${String(candidate().provider_name ?? dash)} / ${String(candidate().model ?? dash)}`}</Text>
      <Text class="text-xs text-muted-foreground">{String(candidate().skipped ?? "selected")}</Text>
      <Text class="text-[11px] text-muted-foreground">{String(candidate().smart_reason ?? "")}</Text>
    </View>}</Each>
  </View>;
}
interface Detail { bodies?: Record<string, unknown> | null; bodyError?: string; trace?: Record<string, unknown> | null; traceError?: string }
// Ledger rows are flat DTOs. Reuse unchanged objects so keyed rows receive
// updates only when their displayed record actually changes.
function reconcileRows(previous: RequestRow[], incoming: RequestRow[]): RequestRow[] {
  const byId = new Map(previous.map(row => [row.id, row]));
  const next = incoming.map(row => {
    const old = byId.get(row.id);
    return old && Object.keys(old).length === Object.keys(row).length &&
      (Object.keys(row) as (keyof RequestRow)[]).every(key => old[key] === row[key]) ? old : row;
  });
  return next.length === previous.length && next.every((row, i) => row === previous[i]) ? previous : next;
}
function DetailPane(props: { row: RequestRow; detail: Detail }): JSX.Element {
  return <View class="border-t border-border bg-secondary" style={{ padding: 8, gap: 8, minWidth: 0 }}>
    <If when={props.detail.bodies === undefined}><Text class="text-xs text-muted-foreground">{props.detail.bodyError ?? "加载中…"}</Text></If>
    <If when={props.detail.bodies === null}><Text class="text-xs text-muted-foreground">正文未捕获（payloads 关闭或已被淘汰）</Text></If>
    <If when={typeof props.detail.bodies?.request === "string"}><BodyPanel label="请求正文" raw={String(props.detail.bodies?.request ?? "")} note={props.detail.bodies?.request_truncated ? "已截断 · 前 256KB" : undefined} /></If>
    <If when={props.detail.bodies != null && typeof props.detail.bodies.response === "string"} else={<If when={props.detail.bodies != null}><Text class="text-xs text-muted-foreground">响应正文 · 无响应正文（请求失败）</Text></If>}><BodyPanel label="响应正文" raw={String(props.detail.bodies?.response ?? "")} note={props.detail.bodies?.response_truncated ? "不完整（截断或含非 UTF-8 帧）" : undefined} /></If>
    <If when={props.detail.trace === undefined}><Text class="text-xs text-muted-foreground">{props.detail.traceError ?? "路由决策加载中…"}</Text></If>
    <If when={props.detail.trace === null}><Text class="text-xs text-muted-foreground">该请求无路由记录</Text></If>
    <If when={props.detail.trace != null}><TracePanel trace={props.detail.trace ?? {}} /></If>
    <If when={Boolean(props.row.error)}><BodyPanel label="错误" raw={props.row.error ?? ""} errorSuffix /></If>
  </View>;
}

export function RequestsPage(props: { gateway: Gateway; bootstrap?: () => Bootstrap | undefined; timezone?: string }): JSX.Element {
  const status = signal("");
  const period = signal(0);
  const custom = signal<DatePickerValue>(null);
  const user = signal("");
  const key = signal("");
  const users = signal<UserRow[]>([]);
  const document = signal<Bootstrap | undefined>(undefined);
  const keys = () => props.bootstrap?.()?.gateway_keys ?? document()?.gateway_keys ?? [];
  const rows = signal<RequestRow[]>([]);
  const loading = signal(true);
  const error = signal("");
  const cursor = signal<number | undefined>(undefined);
  const details = signal<Record<number, Detail>>({});
  const expanded = signal<number[]>([]);
  let generation = 0;
  let detailGeneration = 0;
  let disposed = false;
  let seenPersisted = activityPersistedRevision();
  let seenResync = activityResyncRevision();
  let reloadTimer: ReturnType<typeof setTimeout> | undefined;
  let refreshPending = false;
  const cancelReload = () => {
    if (reloadTimer !== undefined) clearTimeout(reloadTimer);
    reloadTimer = undefined;
  };
  cleanup(() => { disposed = true; cancelReload(); });
  const filters = async () => {
    try { const result = await props.gateway.users(); if (!disposed) users.set(result.items); } catch { /* preserve last choices */ }
    if (!props.bootstrap) {
      try { const result = await props.gateway.bootstrap(); if (!disposed) document.set(result); } catch { /* preserve last choices */ }
    }
  };
  const load = async (resetDetails = false) => {
    if (!resetDetails && loading() && generation !== 0) { refreshPending = true; return; }
    cancelReload();
    refreshPending = false;
    seenPersisted = activityPersistedRevision();
    seenResync = activityResyncRevision();
    const mine = ++generation;
    loading.set(true); error.set("");
    if (resetDetails) { ++detailGeneration; expanded.set([]); details.set({}); rows.set([]); }
    try {
      const extra = { ...dateBounds(period(), custom(), props.timezone), keyId: key() ? Number(key()) : undefined, userId: user() ? Number(user()) : undefined, beforeId: cursor() };
      const page = await props.gateway.requests(PAGE_SIZE, status() || "all", extra);
      if (!disposed && mine === generation) {
        const next = reconcileRows(rows(), page.items);
        const ids = new Set(next.map(row => row.id));
        const open = expanded();
        if (open.some(id => !ids.has(id))) expanded.set(open.filter(id => ids.has(id)));
        const cached = details();
        if (Object.keys(cached).some(id => !ids.has(Number(id)))) {
          details.set(Object.fromEntries(Object.entries(cached).filter(([id]) => ids.has(Number(id)))));
        }
        if (next !== rows()) rows.set(next);
      }
    } catch { if (!disposed && mine === generation) error.set("无法加载请求记录"); }
    finally {
      if (!disposed && mine === generation) {
        loading.set(false);
        if (refreshPending) {
          refreshPending = false;
          cancelReload();
          reloadTimer = setTimeout(() => { reloadTimer = undefined; if (!disposed) void load(); }, PERSISTED_RELOAD_DEBOUNCE_MS);
        }
      }
    }
  };
  // Coalesce persisted notifications; a resync supersedes the
  // pending reload. Keep the current query (including older-page cursors).
  effect(() => {
    const persisted = activityPersistedRevision();
    const resync = activityResyncRevision();
    const changed = persisted !== seenPersisted;
    const resynced = resync !== seenResync;
    seenPersisted = persisted;
    seenResync = resync;
    if (resynced) untracked(() => { void load(); });
    else if (changed && reloadTimer === undefined) {
      reloadTimer = setTimeout(() => { reloadTimer = undefined; if (!disposed) void load(); }, PERSISTED_RELOAD_DEBOUNCE_MS);
    }
  });
  const newest = () => { cursor.set(undefined); void load(true); };
  const change = (set: (v: string) => void, value: string) => { set(value); newest(); };
  const toggle = (row: RequestRow) => {
    if (expanded().includes(row.id)) { expanded.set(expanded().filter(id => id !== row.id)); return; }
    expanded.set([...expanded(), row.id]);
    const previous = details()[row.id];
    if (previous && !previous.bodyError && !previous.traceError) return;
    const mine = detailGeneration;
    const update = (part: Detail) => { if (!disposed && detailGeneration === mine && rows().some(item => item.id === row.id)) details.update(all => ({ ...all, [row.id]: { ...all[row.id], ...part } })); };
    update({});
    if (!previous || previous.bodyError) {
      update({ bodyError: undefined });
      void props.gateway.requestBodies(row.id).then(bodies => update({ bodies })).catch(cause => update(cause instanceof GatewayError && cause.status === 404 ? { bodies: null } : { bodyError: "请求正文加载失败" }));
    }
    if (!previous || previous.traceError) {
      update({ traceError: undefined });
      if (row.request_id) void props.gateway.trace(row.request_id).then(trace => update({ trace })).catch(cause => update(cause instanceof GatewayError && cause.status === 404 ? { trace: null } : { traceError: "路由决策加载失败" }));
      else update({ trace: null });
    }
  };
  void filters(); void load();
  usePageActions("请求", () => <FilterToolbar>
    <PeriodControls period={period()} custom={custom()} idPrefix="requests" onPeriod={days => { custom.set(null); period.set(days); newest(); }} onDateStart={custom.set} onDateChange={value => { custom.set(value); if (!value || (Array.isArray(value) && value[0] && value[1])) newest(); }} />
    <Filter label="用户" value={user()} options={[{value:"",title:"全部用户"}, ...users().filter(u => u.login !== "owner").map(u => ({ value: String(u.id), title: u.login }))]} onChange={v => change(user.set, v)} />
    <Filter label="调用方" width={key() ? 140 : undefined} value={key()} options={[{value:"",title:"全部调用方"}, ...keys().map(k => ({ value: String(k.id), title: `${k.label} · ${k.login}` }))]} onChange={v => change(key.set, v)} />
    <Filter label="状态" value={status()} options={states} onChange={v => change(status.set, v)} />
    <Button label="刷新" variant="quiet" onPress={() => { void filters(); void load(); }} />
  </FilterToolbar>);
  return <PageBody>
    <StateView loading={loading() && rows().length === 0} error={rows().length === 0 ? error() : ""} empty={rows().length === 0} emptyText="暂无请求">
      <Scroll testID="requests-horizontal" horizontal style={{ width: "100%", minWidth: 0 }}>
        <View testID="requests-table" class="rounded-md border border-border bg-background" style={{ width: "100%", minWidth: 1110 }}>
          <View style={{ flexDirection: "row", height: 34 }} class="border-b border-border"><Each of={columns}>{column => <Cell column={column()} />}</Each></View>
          <Each of={rows()} key={row => row.id}>{row => <View>
            <View testID={`request-row-${row().id}`} onPress={() => toggle(row())} style={{ flexDirection: "row", height: 27 }} class="hover:bg-accent"><Each of={columns}>{column => <Cell column={column()} row={row()} timezone={props.timezone} />}</Each></View>
            <If when={expanded().includes(row().id)}><DetailPane row={row()} detail={details()[row().id] ?? {}} /></If>
          </View>}</Each>
        </View>
      </Scroll>
      <View style={{ flexDirection: "row", alignItems: "center", justifyContent: "space-between" }}>
        <Text class="text-xs text-muted-foreground">{rows().length ? `${rows()[rows().length - 1]?.id} – ${rows()[0]?.id}` : ""}</Text>
        <View style={{ flexDirection: "row", gap: 6 }}><Button label="‹" variant="quiet" disabled={cursor() === undefined} onPress={newest} /><Button label="›" variant="quiet" disabled={rows().length < PAGE_SIZE} onPress={() => { cursor.set(rows()[rows().length - 1]?.id); void load(true); }} /></View>
      </View>
    </StateView>
    <If when={rows().length > 0 && error() !== ""}><Text class="text-xs text-destructive">{error()}</Text></If>
    <If when={!loading() && rows().length === 0 && cursor() !== undefined}><Button label="返回最新请求" variant="quiet" onPress={newest} /></If>
  </PageBody>;
}
