import type { AccountView } from "./account_cards";
import { quotaBand, type Trend, type TrendPoint } from "./account_trend";

const minute = 60_000;
const hour = 60 * minute;

type Block = { start: number; end: number };
type Reading = { end: number; span: number; points: TrendPoint[]; blocks: Block[] };
type PoolWindow = { name: string; usedPct?: number; nextReset?: number; trend?: Trend; coverage: number };

function rateOf(points: TrendPoint[], span: number) {
  const elapsed = points.at(-1)!.ts - points[0]!.ts;
  if (!span || elapsed < Math.min(hour, span / 5)) return undefined;
  let gain = 0;
  for (let index = 1; index < points.length; index++) {
    gain += Math.max(0, points[index]!.pct - points[index - 1]!.pct);
  }
  return gain / elapsed;
}

function reachesLimit(point: TrendPoint, rate: number) {
  return point.pct >= 100 ? point.ts : rate > 0 ? point.ts + Math.round((100 - point.pct) / rate) : Infinity;
}

function summarize(name: string, readings: Reading[], now: number, missing: Set<string>): PoolWindow {
  const coverage = readings.length;
  if (!coverage) return { name, coverage };
  const nextReset = Math.min(...readings.map(reading => reading.end));
  const span = Math.min(...readings.map(reading => reading.span));
  const start = nextReset - span;
  const rates = readings.map(reading => {
    const last = reading.points.at(-1)!;
    reading.points = reading.points.filter(point => point.ts >= start || point === last);
    return rateOf(reading.points, span);
  });
  const observed = rates.filter(rate => rate !== undefined);
  const fallback = observed.length ? observed.reduce((sum, value) => sum + value, 0) / observed.length : undefined;
  const speeds = rates.map((rate, index) => rate ?? (readings[index]!.points.at(-1)!.pct >= 100 ? 0 : fallback));
  const rate = fallback === undefined ? undefined : speeds.reduce<number>((sum, speed) => sum + (speed ?? 0), 0) / coverage;
  const events = readings.flatMap(({ points }, index) => points.map(point => ({ ...point, index })));
  events.sort((left, right) => left.ts - right.ts);
  const values = new Map<number, number>();
  const points: TrendPoint[] = [];
  let total = 0;
  for (const [index, event] of events.entries()) {
    total += event.pct - (values.get(event.index) ?? 0);
    values.set(event.index, event.pct);
    if (values.size === coverage && events[index + 1]?.ts !== event.ts) {
      points.push({ ts: event.ts, pct: total / coverage });
    }
  }
  const usedPct = total / coverage;
  const latest = points.at(-1)!;
  const trend: Trend | undefined = span && (points.length > 1 || rate !== undefined) ? {
    start, end: nextReset, now: latest.ts, used_pct: usedPct, points,
  } : undefined;
  if (trend && rate !== undefined) {
    trend.forecast = Math.min(999, usedPct + rate * (nextReset - latest.ts));
    const crossing = reachesLimit(latest, rate);
    if (crossing < nextReset) trend.crossing = crossing;
  }
  readings.forEach(({ points, end, blocks }, index) => {
    const last = points.at(-1)!;
    if (last.pct >= 100) return;
    const speed = speeds[index];
    if (speed === undefined) {
      missing.add(name);
      return;
    }
    const at = reachesLimit(last, speed);
    if (at <= now) missing.add(name);
    else if (at < end) blocks.push({ start: at, end });
    if (trend?.crossing !== undefined && trend.crossing > now) blocks.push({ start: trend.crossing, end: nextReset });
  });
  return { name, coverage, usedPct, nextReset, trend };
}

function delay(ms: number) {
  return ms < hour ? `${Math.ceil(ms / minute)} 分钟` : `${Math.ceil(ms / hour)} 小时`;
}

function predict(accounts: Block[][], now: number, incomplete: Set<string>, cooling: number) {
  if (!accounts.length) return "无启用账号，数据不足";
  const scope = accounts.length === 1 ? "单号" : "整池";
  const status = cooling ? `${cooling} 个冷却中，` : "";
  const gaps = [...incomplete].join("、");
  for (const blocks of accounts) blocks.sort((left, right) => left.start - right.start);
  const starts = new Set(accounts.flat().map(block => block.start));
  for (const time of [...starts].sort((left, right) => left - right)) {
    let recovery = Infinity;
    for (const blocks of accounts) {
      let until = time;
      for (const block of blocks) {
        if (block.start <= until) until = Math.max(until, block.end);
      }
      recovery = Math.min(recovery, until);
      if (recovery === time) break;
    }
    if (recovery > time) {
      const when = time === now ? "当前" : `预计 ${delay(time - now)}后`;
      return `${status}${scope}${when}供给中断，约 ${delay(recovery - now)}后恢复${gaps ? ` · ${gaps}数据不足` : ""}`;
    }
  }
  if (gaps) return `${status}${scope}预测数据不足：${gaps}`;
  return `${status}${scope}本轮预计供给不中断`;
}

export function poolStats(rows: readonly AccountView[], now: number) {
  const active = rows.filter(row => row.key.enabled && !row.key.archived_at && row.provider?.enabled !== false);
  const groups = new Map<string, Reading[]>();
  for (const row of active) {
    for (const window of row.snapshot?.quota.windows ?? []) groups.set(window.name, []);
  }
  let available = 0;
  let limited = 0;
  let unknown = 0;
  let cooling = 0;
  const incomplete = new Set<string>();
  if (!groups.size) incomplete.add("额度窗口");
  const accounts = active.map(row => {
    const blocks: Block[] = [];
    const stamp = Date.parse(row.snapshot?.fetched_at ?? "");
    const windows = new Map(row.snapshot?.quota.windows.map(window => [window.name, window]));
    let missing = !groups.size;
    let capped = false;
    for (const [name, readings] of groups) {
      const window = windows.get(name);
      const end = Date.parse(window?.resets_at ?? "");
      const period = window?.period_minutes ?? 0;
      const span = (period === 30 * 1440 ? 31 * 1440 : period) * minute;
      if (!window || quotaBand(window.used_pct) === "unknown" || !(stamp <= now && now < end) ||
          (span > 0 && stamp < end - span)) {
        incomplete.add(name);
        missing = true;
        continue;
      }
      const points: TrendPoint[] = [];
      for (const sample of row.quotaHistory) {
        if (sample.window_name !== name || quotaBand(sample.used_pct) === "unknown") continue;
        const ts = Date.parse(sample.probed_at);
        if (ts < stamp && ts > (points.at(-1)?.ts ?? -Infinity)) points.push({ ts, pct: Math.min(100, sample.used_pct) });
      }
      points.push({ ts: stamp, pct: Math.min(100, window.used_pct) });
      readings.push({ end, span: period > 0 && Number.isFinite(period) ? period * minute : 0, points, blocks });
      if (window.used_pct >= 100) {
        capped = true;
        blocks.push({ start: now, end });
      }
    }
    const resting = row.restUntil === undefined ? row.resting : row.restUntil > now;
    if (resting) {
      cooling++;
      if (row.restUntil === undefined) incomplete.add("冷却时间");
      else blocks.push({ start: now, end: row.restUntil });
    }
    if (capped) limited++;
    else if (missing) unknown++;
    else if (!resting) available++;
    return blocks;
  });
  const windows = Array.from(groups, ([name, readings]) => summarize(name, readings, now, incomplete));
  return { available, limited, unknown, windows, outlook: predict(accounts, now, incomplete, cooling) };
}
