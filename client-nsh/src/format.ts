//! Display helpers shared by every page.

export function compact(value: number | null | undefined): string {
  if (value === null || value === undefined) return "—";
  const abs = Math.abs(value);
  if (abs >= 1e12) return `${(value / 1e12).toFixed(2)}T`;
  if (abs >= 1e9) return `${(value / 1e9).toFixed(2)}B`;
  if (abs >= 1e6) return `${(value / 1e6).toFixed(2)}M`;
  if (abs >= 1e3) return `${(value / 1e3).toFixed(1)}K`;
  return String(value);
}

export function money(micros: number | null | undefined): string {
  if (micros === null || micros === undefined) return "—";
  return `$${(micros / 1_000_000).toFixed(2)}`;
}

export function usd(value: number | null | undefined): string {
  return value === null || value === undefined ? "—" : `$${value.toFixed(4)}`;
}

export function duration(ms: number | null | undefined): string {
  if (ms === null || ms === undefined) return "—";
  return ms >= 1000 ? `${(ms / 1000).toFixed(2)}s` : `${Math.round(ms)}ms`;
}

export function timestamp(value: string | null | undefined): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString("zh-CN", { hour12: false });
}

/** Accept trimmed ±HH:MM, ±HHMM and ±HH fixed offsets. */
export function parseTimezoneOffset(timezone?: string): number | undefined {
  const match = /^([+-])(\d{2})(?::?(\d{2}))?$/.exec(timezone?.trim() ?? "");
  if (!match) return undefined;
  const hours = Number(match[2]);
  const minutes = Number(match[3] ?? 0);
  if (hours > 23 || minutes > 59) return undefined;
  return (match[1] === "-" ? -1 : 1) * (hours * 60 + minutes);
}

/** The current system offset is fixed for display, even for historical dates. */
export function displayOffsetMinutes(timezone?: string, now = new Date()): number {
  return parseTimezoneOffset(timezone) ?? -now.getTimezoneOffset();
}

export function displayTimestamp(value: string | null | undefined, timezone?: string): string {
  if (!value) return "—";
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) return value;
  return new Date(ms + displayOffsetMinutes(timezone) * 60_000).toISOString().slice(0, 19).replace("T", " ");
}

/** Format a cooldown in the display timezone, adding the date only across display days. */
export function cooldownLabel(untilMs: number, timezone?: string, nowMs = Date.now()): string | undefined {
  if (!Number.isFinite(untilMs) || !Number.isFinite(nowMs)) return undefined;
  const until = displayTimestamp(new Date(untilMs).toISOString(), timezone);
  const now = displayTimestamp(new Date(nowMs).toISOString(), timezone);
  if (until === "—" || now === "—") return undefined;
  return until.slice(0, 10) === now.slice(0, 10) ? until.slice(11, 16) : until.slice(5, 16);
}

export function statusText(status: number): string {
  if (status >= 200 && status < 300) return "成功";
  if (status >= 400 && status < 500) return "客户端错误";
  if (status >= 500) return "服务端错误";
  return String(status);
}

/** Dotted path lookup for the generic JSON renderers. */
export function field(row: unknown, path: string): unknown {
  return path.split(".").reduce<unknown>((value, part) => {
    if (value && typeof value === "object") return (value as Record<string, unknown>)[part];
    return undefined;
  }, row);
}

export function text(row: unknown, path: string): string {
  const value = field(row, path);
  if (value === null || value === undefined || value === "") return "—";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

export function errorText(value: unknown): string {
  if (!value) return "";
  if (value instanceof Error) return value.message;
  if (typeof value === "object" && "message" in value) return String((value as { message: unknown }).message);
  return String(value);
}

export function asRows(value: unknown): Array<Record<string, unknown>> {
  if (Array.isArray(value)) return value.filter((row) => row && typeof row === "object") as Array<Record<string, unknown>>;
  if (value && typeof value === "object") {
    const items = (value as Record<string, unknown>).items;
    if (Array.isArray(items)) return items.filter((row) => row && typeof row === "object") as Array<Record<string, unknown>>;
  }
  return [];
}
