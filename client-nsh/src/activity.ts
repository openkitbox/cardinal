//! Live attempt feed state machine and subscription backoff. Converts gateway
//! wire events into shared client rendering state.

import { Gateway, type Bootstrap } from "./api";
import { signal } from "nsh";

export interface FeedRow {
  key: string;
  label: string;
  detail: string;
  state: "running" | "streaming" | "ok" | "error";
  updated: number;
  started?: number;
  route?: string;
  model?: string;
  clientModel?: string;
  keyId?: number;
  account?: string;
  caller?: string;
  callerKeyId?: number;
  callerUserId?: number;
  agent?: string;
  effort?: string;
  bytes?: number;
  metrics?: EndMetrics;
}

export interface EndMetrics {
  total_ms?: number;
  ttft_ms?: number;
  input_tokens?: number;
  output_tokens?: number;
  cached_input_tokens?: number;
  http_status?: number;
}

const MAX_RECENT = 256;
const BASE_BACKOFF_MS = 500;
const MAX_BACKOFF_MS = 30_000;

export function backoffDelay(failures: number): number {
  const shift = Math.min(Math.max(0, failures), 10);
  return Math.min(BASE_BACKOFF_MS * 2 ** shift, MAX_BACKOFF_MS);
}

function attemptKey(event: Record<string, unknown>): string {
  return `${String(event.origin ?? "0")}:${String(event.seq ?? "0")}`;
}

function named(value: unknown, fallback: string): string {
  return typeof value === "string" && value ? value : fallback;
}

export function isLive(row: Readonly<FeedRow>): boolean {
  return row.state === "running" || row.state === "streaming";
}

export function clientName(agent?: string | null, caller?: string | null): string {
  const name = caller?.replace(/^cardinal-(?=.)/, "");
  return name && agent && name !== agent ? `${name}-${agent}` : name || agent || "本机";
}

const palette = ["#8b5cf6", "#22c55e", "#e11d48", "#0891b2", "#ca8a04", "#db2777", "#2563eb", "#65a30d"];
const namedHues: Record<string,string> = {claude:"#d97757",codex:"#6366f1",gemini:"#0ea5e9",copilot:"#a855f7",cursor:"#14b8a6",opencode:"#eab308",crush:"#ec4899",goose:"#84cc16",pi:"#10b981",omp:"#f43f5e",omo:"#7c3aed",dsh:"#06b6d4",commandcode:"#f97316",mimocode:"#3b82f6"};
export function clientHue(name: string): string {
  let hash = 0;
  for (const byte of new TextEncoder().encode(name)) hash = (Math.imul(hash,31)+byte) >>> 0;
  return namedHues[name] ?? palette[hash % palette.length]!;
}

function keepRecent(rows: FeedRow[]): FeedRow[] {
  let recent = 0;
  return rows.filter((row) => isLive(row) || recent++ < MAX_RECENT);
}

/** Reduce one SSE frame into the visible feed. Pure so tests can drive it
 *  with the same events the Gateway sends. */
export function reduceEvent(rows: FeedRow[], event: Record<string, unknown>): FeedRow[] {
  const type = named(event.t, "");
  const key = attemptKey(event);
  if (type === "resync" || type === "bootstrap") return rows.some(isLive) ? rows.filter((row) => !isLive(row)) : rows;
  if (type === "start") {
    const route = named(event.route, named(event.client_model, "直连"));
    const model = named(event.served_model, named(event.client_model, ""));
    const row: FeedRow = {
      key,
      label: route,
      detail: [model, named(event.account, ""), named(event.protocol, "")].filter(Boolean).join(" · "),
      state: "running",
      updated: Date.now(),
      started: Date.now(),
      route,
      model,
      clientModel: named(event.client_model, ""),
      keyId: typeof event.key_id === "number" ? event.key_id : undefined,
      account: named(event.account, ""),
      caller: named(event.caller, ""),
      callerKeyId: typeof event.caller_key_id === "number" ? event.caller_key_id : undefined,
      callerUserId: typeof event.caller_user_id === "number" ? event.caller_user_id : undefined,
      agent: named(event.agent, ""),
      effort: named(event.effort, ""),
    };
    return [row, ...rows.filter((existing) => existing.key !== key)];
  }
  if (type === "first" || type === "progress") {
    const index = rows.findIndex(row => row.key === key && isLive(row));
    const row = rows[index];
    if (!row) return rows;
    let changed: FeedRow;
    if (type === "first") {
      if (row.state === "streaming") return rows;
      changed = { ...row, state: "streaming", updated: Date.now() };
    } else {
      const bytes = Number(event.bytes ?? 0);
      const detail = `${row.detail.replace(/ · \d+ B$/, "")} · ${bytes} B`;
      if (Object.is(row.bytes, bytes) && row.detail === detail) return rows;
      changed = { ...row, detail, bytes, updated: Date.now() };
    }
    const next = rows.slice();
    next[index] = changed;
    return next;
  }
  if (type === "end") {
    const ok = event.status === "ok";
    const row = rows.find((row) => row.key === key && isLive(row));
    if (!row) return rows;
    const source = event.metrics && typeof event.metrics === "object" ? event.metrics as Record<string, unknown> : {};
    const metrics: EndMetrics = {};
    for (const field of ["total_ms", "ttft_ms", "input_tokens", "output_tokens", "cached_input_tokens", "http_status"] as const) {
      const value = source[field];
      if (typeof value === "number" && Number.isFinite(value)) metrics[field] = value;
    }
    const remaining = rows.filter(existing => existing.key !== key);
    return keepRecent([...remaining.filter(isLive), { ...row, state: ok ? "ok" : "error", updated: Date.now(), metrics }, ...remaining.filter(existing => !isLive(existing))]);
  }
  // Ledger notifications advance the shared revision, not the attempt feed.
  return rows;
}

/** Owns one SSE subscription, reconnecting with the gateway's 500ms→30s
 *  exponential backoff. `dispose` is the only way to stop it permanently. */
export class LiveFeed {
  private rows: FeedRow[] = [];
  private stop: (() => void) | null = null;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private failures = 0;
  private disposed = false;

  constructor(
    private readonly gateway: Gateway,
    private readonly onChange: (rows: FeedRow[]) => void,
    private readonly onState: (message: string) => void,
    private readonly onEvent?: (event: Record<string, unknown>) => void,
  ) {}

  start(): void {
    this.disposed = false;
    this.connect();
  }

  dispose(): void {
    this.disposed = true;
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    this.stop?.();
    this.stop = null;
  }

  private connect(): void {
    this.rows = this.rows.filter((row) => !isLive(row));
    this.onChange(this.rows);
    this.onState("连接中…");
    this.stop = this.gateway.subscribeActivity(
      (event) => {
        if (this.disposed) return;
        // A connect frame alone does not prove the stream is stable.
        if (event.t !== "bootstrap" && event.t !== "resync") this.failures = 0;
        this.onState("");
        const next = reduceEvent(this.rows, event);
        if (next !== this.rows) {
          this.rows = next;
          this.onChange(next);
        }
        this.onEvent?.(event);
      },
      (message) => {
        if (this.disposed) return;
        this.failures += 1;
        this.onState(`${message} · ${backoffDelay(this.failures - 1)}ms 后重连`);
        this.timer = setTimeout(() => this.connect(), backoffDelay(this.failures - 1));
      },
    );
  }
}

const rows = signal<readonly FeedRow[]>([]);
const state = signal("");
const persistedRevision = signal(0);
const resyncRevision = signal(0);
// Only known accounts own signals. Membership changes wake existing readers
// so a removed/reintroduced id cannot leave a card subscribed to a dead signal.
// undefined = initial document fallback; null = continuity lost and no
// subsequent observation; number = absolute live slot reading.
type SlotValue = number | null | undefined;
const slots = new Map<number, ReturnType<typeof signal<SlotValue>>>();
const membership = signal(0);
let requestSequence = 0;
let continuityLost = false;
// A newly added account can emit a slot before its REST bootstrap arrives.
// Keep only the latest absolute value per unknown account, for the lifetime
// of the currently accepted refresh request (never as a live signal).
let pendingSlots: { since: number; values: Map<number, number | null> } | undefined;

export function beginActivitySnapshot(): number {
  const since = ++requestSequence;
  pendingSlots = { since, values: pendingSlots?.values ?? new Map() };
  return since;
}

export function endActivitySnapshot(since: number): void {
  if (pendingSlots?.since === since) pendingSlots = undefined;
}

/** The accepted management document exclusively determines membership.
 * Its occupancy may be cached; only slot events update observed readings. */
export function acceptActivitySnapshot(data: Bootstrap, since?: number): void {
  const pending = since === undefined || pendingSlots?.since === since ? pendingSlots?.values : undefined;
  if (since === undefined) pendingSlots = undefined;
  else endActivitySnapshot(since);
  const ids = new Set(data.keys.map(key => key.id));
  let changed = false;
  for (const id of slots.keys()) {
    if (!ids.has(id)) {
      slots.delete(id);
      changed = true;
    }
  }
  for (const key of data.keys) {
    if (!slots.has(key.id)) {
      const seed = pending?.get(key.id);
      slots.set(key.id, signal<SlotValue>(seed === undefined && continuityLost ? null : seed));
      changed = true;
    }
  }
  if (changed) membership.update(n => n + 1);
}

function updateSlot(keyId: number, inflight: number): void {
  const entry = slots.get(keyId);
  if (entry) {
    entry.set(inflight);
  } else if (pendingSlots) {
    pendingSlots.values.set(keyId, inflight);
  }
}

function loseSlotContinuity(): void {
  continuityLost = true;
  for (const entry of slots.values()) {
    entry.set(null);
  }
  if (pendingSlots) {
    for (const id of pendingSlots.values.keys()) pendingSlots.values.set(id, null);
  }
}

function clearSlots(): void {
  continuityLost = false;
  pendingSlots = undefined;
  if (slots.size === 0) return;
  slots.clear();
  membership.update(n => n + 1);
}
export function activityInflight(keyId: number, fallback?: number | null): number | null | undefined {
  membership();
  const value = slots.get(keyId)?.();
  return value === undefined ? fallback : value;
}
export const activityRows = (): readonly Readonly<FeedRow>[] => rows();
export const activityState = (): string => state();
/** Ledger flush notifications are independent of the bounded display rows. */
export const activityPersistedRevision = (): number => persistedRevision();
/** Stream continuity is separate from a ledger flush. */
export const activityResyncRevision = (): number => resyncRevision();

/** App owns the connection; pages only read the shared feed. */
export function connectActivity(gateway: Gateway, onBootstrap?: (data: Bootstrap) => void, onResync?: () => void, onQuotaRefreshed?: () => void, onRestsChanged?: () => void): () => void {
  rows.set([]);
  clearSlots();
  let received = false;
  const feed = new LiveFeed(gateway, (next) => rows.set(next), (message) => {
    state.set(message);
    // Initial connection establishment is not a continuity gap. Transport
    // errors already invalidate occupancy before any reconnect is attempted.
    if (message && message !== "连接中…") loseSlotContinuity();
    if (!received && message && message !== "连接中…") {
      received = true;
      onResync?.();
    }
  }, (event) => {
    if (event.t === "resync") loseSlotContinuity();
    if (event.t === "slot" && typeof event.key_id === "number" && Number.isSafeInteger(event.key_id)
      && typeof event.inflight === "number" && Number.isInteger(event.inflight) && event.inflight >= 0) {
      updateSlot(event.key_id, event.inflight);
    }
    if (event.t === "quota_refreshed") onQuotaRefreshed?.();
    if (event.t === "rests_changed") onRestsChanged?.();
    if (event.t === "persisted" || event.t === "persisted_batch") persistedRevision.update(n => n + 1);
    if (event.t === "resync" || (received && event.t === "bootstrap")) resyncRevision.update(n => n + 1);
    if (event.t === "bootstrap" && Array.isArray(event.providers) && Array.isArray(event.keys) && Array.isArray(event.routes) && Array.isArray(event.gateway_keys)) {
      received = true;
      const data = event as unknown as Bootstrap;
      if (onBootstrap) onBootstrap(data);
      else acceptActivitySnapshot(data);
    } else if (event.t === "resync" || !received) {
      received = true;
      onResync?.();
    }
  });
  feed.start();
  return () => { feed.dispose(); clearSlots(); };
}
