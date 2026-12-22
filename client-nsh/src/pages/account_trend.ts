//! Pure presentation of observed quota windows.
//!
//! Like the historical quota.rs window_trend, use the first observed sample
//! of the current cycle as the projection anchor, or the last observed drop
//! as the renewal boundary. Forecast is current usage / elapsed fraction.
//! Unlike the old chart, reject expired/invalid windows instead of clamping a
//! stale snapshot into another instant. A fresh snapshot supersedes any
//! historical point at the same timestamp and can itself mark a renewal.

export interface TrendPoint {
  ts: number;
  pct: number;
}

export interface Trend {
  start: number;
  end: number;
  now: number;
  used_pct: number;
  points: TrendPoint[];
  forecast?: number;
  crossing?: number;
}

export interface TrendWindow {
  name: string;
  used_pct: number;
  resets_at?: string | null;
  period_minutes?: number | null;
}

export interface TrendSample {
  window_name: string;
  probed_at: string;
  used_pct: number;
}

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

function validTime(ms: number): boolean {
  return Number.isFinite(ms) && Math.abs(ms) <= 8.64e15;
}

function validPct(pct: number): boolean {
  return Number.isFinite(pct) && pct >= 0;
}

export function quotaBand(used: number): "success" | "warning" | "danger" | "unknown" {
  if (!validPct(used)) return "unknown";
  return used >= 90 ? "danger" : used >= 70 ? "warning" : "success";
}

/** History belongs to one account and is ordered by time within each window.
 *  Only the matching window is read; neither the source array nor its rows
 *  are mutated. All returned timestamps are milliseconds since the epoch.
 */
export function windowTrend(
  window: TrendWindow,
  probedAt: string,
  history: readonly TrendSample[],
  now: number,
): Trend | undefined {
  const end = Date.parse(window.resets_at ?? "");
  const reading = Date.parse(probedAt);
  const period = window.period_minutes ?? 0;
  const boundary = end - period * MINUTE;
  if (
    !validPct(window.used_pct) ||
    !validTime(end) ||
    !validTime(reading) ||
    !validTime(now) ||
    !validTime(boundary) ||
    !Number.isFinite(period) ||
    period < 7 * 1440 ||
    end <= now ||
    reading > now
  ) return undefined;

  // Vendor calendar months are represented by a 30-day approximation, so only
  // that approximation needs an observed renewal (admitted as far back as a
  // real 31-day month could start). Every other window has an exact arithmetic
  // boundary; a sample-to-sample dip inside it is measurement noise (for
  // example Command Code derives its share from two vendor reads), not a
  // renewal, and must not discard the series or move the chart's start.
  const approximateMonth = period === 30 * 1440;
  const earliest = approximateMonth ? end - 31 * DAY : boundary;
  if (reading < earliest) return undefined;
  const points: TrendPoint[] = [];
  let previousTime = -Infinity;
  let previousPct: number | undefined;
  let renewed = false;
  for (const sample of history) {
    if (sample.window_name !== window.name || !validPct(sample.used_pct)) continue;
    const ts = Date.parse(sample.probed_at);
    // Ignore out-of-order rows defensively, keeping the time axis monotonic.
    if (!validTime(ts) || ts >= reading || ts <= previousTime) continue;
    if (approximateMonth && previousPct !== undefined && sample.used_pct < previousPct) {
      points.length = 0;
      renewed = ts >= earliest;
    }
    if (renewed || ts >= boundary) points.push({ ts, pct: sample.used_pct });
    previousTime = ts;
    previousPct = sample.used_pct;
  }
  if (approximateMonth && previousPct !== undefined && window.used_pct < previousPct) points.length = 0;
  points.push({ ts: reading, pct: window.used_pct });
  const start = points[0]?.ts ?? reading;

  const elapsed = reading - start;
  const projected = elapsed >= HOUR
    ? window.used_pct / (elapsed / (end - start))
    : undefined;
  let crossing: number | undefined;
  if (projected !== undefined) {
    if (window.used_pct >= 100) crossing = reading;
    else if (projected > 100) {
      // Compute crossing from the actual rate, not the capped display value.
      crossing = reading + Math.floor(elapsed * ((100 - window.used_pct) / window.used_pct));
    }
  }
  const forecast = projected === undefined ? undefined : Math.min(999, projected);
  return { start, end, now: reading, used_pct: window.used_pct, points, forecast, crossing };
}

/** Caller supplies the display offset (from format.ts) so this stays pure. */
function displayDate(ms: number, offsetMinutes: number): Date | undefined {
  const shifted = ms + offsetMinutes * MINUTE;
  return validTime(ms) && validTime(shifted) ? new Date(shifted) : undefined;
}

export function shortDate(ms: number, offsetMinutes: number): string {
  const date = displayDate(ms, offsetMinutes);
  return date ? `${pad(date.getUTCMonth() + 1)}-${pad(date.getUTCDate())}` : "—";
}

const pad = (n: number) => String(n).padStart(2, "0");

export function trendLabel(trend: Trend, ts: number, offsetMinutes: number): string {
  if (trend.end - trend.start < DAY && shortDate(trend.start, offsetMinutes) === shortDate(trend.end, offsetMinutes)) {
    const date = displayDate(ts, offsetMinutes);
    if (date) return `${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())}`;
  }
  return shortDate(ts, offsetMinutes);
}

/** Same minute/hour/day buckets as the historical quota reset line. */
export function resetLine(
  resetsAt: string | null | undefined,
  now: number,
  offsetMinutes: number,
): string | undefined {
  const end = Date.parse(resetsAt ?? "");
  const date = displayDate(end, offsetMinutes);
  if (!date || !validTime(now)) return undefined;
  const remaining = end - now;
  const clock = `${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())}`;
  const time = remaining <= DAY ? clock : `${date.getUTCMonth() + 1}月${date.getUTCDate()}日 ${clock}`;
  const until = remaining <= 0 ? "已到期"
    : remaining < 90 * MINUTE ? `${Math.max(1, Math.floor(remaining / MINUTE))} 分钟后`
    : remaining < 48 * HOUR ? `${Math.ceil(remaining / HOUR)} 小时后`
    : `${Math.ceil(remaining / DAY)} 天后`;
  return `重置 ${time} · ${until}`;
}
