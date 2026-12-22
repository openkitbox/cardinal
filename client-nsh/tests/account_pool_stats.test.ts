import { expect, test } from "nsh/test";
import type { AccountView } from "../src/pages/account_cards";
import { poolStats } from "../src/pages/account_pool_stats";
import { trendLabel } from "../src/pages/account_trend";
import { goMembers, now as goNow } from "./pool_forecast";

test("four Go members project each window independently despite staggered drops and sparse probes", () => {
  const stats = poolStats(goMembers(), goNow);
  expect(stats.available).toBe(4);
  expect(stats.windows.map(window => window.usedPct)).toEqual([4, 16, 41]);
  expect(stats.windows.map(window => window.trend?.forecast)).toEqual([5, 40, 83]);
  expect(stats.outlook).toBe("整池本轮预计供给不中断");
  const trends = stats.windows.map(window => window.trend!);
  expect(trends.map(trend => (trend.end - trend.start) / hour)).toEqual([5, 168, 720]);
  expect(trends.map(trend => (trend.end - goNow) / hour)).toEqual([1, 144, 504]);
  expect(trends.every(trend => trend.points.every(point => point.ts >= trend.start && point.ts <= goNow))).toBe(true);
  expect(trends.map(trend => [trendLabel(trend, trend.start, 480), trendLabel(trend, trend.end, 480)])).toEqual([
    ["16:30", "21:30"], ["12-21", "12-28"], ["12-13", "01-12"],
  ]);
});

test("missing weekly samples leave short and monthly projections intact", () => {
  const rows = goMembers();
  for (const row of rows) row.quotaHistory = row.quotaHistory.filter(point => point.window_name !== "7d");
  const stats = poolStats(rows, goNow);
  expect(stats.windows.map(window => window.trend?.forecast)).toEqual([5, undefined, 83]);
  expect(stats.outlook).toBe("整池预测数据不足：7d");
});

const now = Date.parse("2026-06-01T12:00:00Z");
const hour = 3_600_000;
const date = (hours: number) => new Date(now + hours * hour).toISOString();
const quota = (name: string, used_pct: number, reset: number, period_minutes = 300) =>
  ({ name, used_pct, resets_at: date(reset), period_minutes });

function account(id: number, windows: ReturnType<typeof quota>[], fetched = 0): AccountView {
  return {
    key: { id, provider_id: 1, label: String(id), enabled: true, position: id, auth_kind: "oauth", plan_type: String(id) },
    snapshot: { key_id: id, fetched_at: date(fetched), quota: { windows } },
    quotaHistory: [], balanceHistory: [], groups: [], resting: false,
  };
}

function probe(row: AccountView, window_name: string, time: number, used_pct: number) {
  row.quotaHistory.push({ key_id: row.key.id, window_name, probed_at: date(time), used_pct });
}

test("20 accounts keep four capped members in both independent means", () => {
  const rows = Array.from({ length: 20 }, (_, index) => account(index, [
    quota("short", index < 4 ? 100 : 25, 2), quota("week", 10, 96, 10080),
  ]));
  const stats = poolStats(rows, now);
  expect([stats.available, stats.limited, stats.unknown]).toEqual([16, 4, 0]);
  expect(stats.windows.map(window => [window.coverage, window.usedPct])).toEqual([[20, 40], [20, 10]]);
});

test("three dynamic windows require all three, never filling missing values with zero", () => {
  const pair = [quota("short", 30, 1), quota("week", 45, 96, 10080)];
  const stats = poolStats([account(1, [...pair, quota("extra", 100, 3)]), account(2, pair)], now);
  expect([stats.available, stats.limited, stats.unknown]).toEqual([0, 1, 1]);
  expect(stats.windows.map(window => [window.name, window.coverage, window.usedPct])).toEqual([
    ["short", 2, 30], ["week", 2, 45], ["extra", 1, 100],
  ]);
  expect(stats.outlook.includes("数据不足")).toBe(true);
});

test("aligns asynchronous probes without backfill, preserving drops and simultaneous snapshots", () => {
  const left = account(1, [quota("short", 10, 3)], -1);
  const right = account(2, [quota("short", 60, 1)]);
  probe(left, "short", -4, 80);
  probe(left, "short", -2.5, 100);
  probe(left, "short", -1, 99);
  probe(right, "short", -3, 20);
  probe(right, "short", -1, 40);
  const window = poolStats([left, right], now).windows[0]!;
  expect(window.nextReset).toBe(now + hour);
  expect(window.trend?.points).toEqual([
    { ts: now - 3 * hour, pct: 50 }, { ts: now - 2.5 * hour, pct: 60 },
    { ts: now - hour, pct: 25 }, { ts: now, pct: 35 },
  ]);
  expect(window.usedPct).toBe(35);
});

test("staggered resets prevent a single account crossing from becoming a pool outage", () => {
  const busy = account(1, [quota("short", 80, 3)]);
  probe(busy, "short", -1, 60);
  expect(poolStats([busy], now).outlook).toBe("单号预计 1 小时后供给中断，约 3 小时后恢复");
  const spare = account(2, [quota("short", 100, 1)]);
  expect(poolStats([busy, spare], now).outlook).toBe("整池本轮预计供给不中断");
  const blocked = account(3, [quota("short", 100, 2)]);
  expect(poolStats([busy, blocked], now).outlook).toBe("整池预计 1 小时后供给中断，约 2 小时后恢复");
});

test("all capped recover at the first account's last blocking reset", () => {
  const left = account(1, [quota("short", 100, 1), quota("week", 100, 40, 10080)]);
  const right = account(2, [quota("short", 100, 3), quota("week", 100, 2, 10080)]);
  const stats = poolStats([left, right], now);
  expect(stats.limited).toBe(2);
  expect(stats.outlook).toBe("整池当前供给中断，约 3 小时后恢复");
});

test("the pool crossing uses positive consumption, not the net change across a reset", () => {
  const left = account(1, [quota("short", 80, 2)]);
  const right = account(2, [quota("short", 80, 3)]);
  probe(left, "short", -2, 100);
  probe(left, "short", -1, 0);
  probe(right, "short", -2, 80);
  const stats = poolStats([left, right], now);
  expect(stats.windows[0]!.trend?.forecast).toBe(120);
  expect(stats.windows[0]!.trend?.crossing).toBe(now + hour);
  expect(stats.outlook).toBe("整池预计 1 小时后供给中断，约 2 小时后恢复");
});

test("different windows can block different members even with partial weekly history", () => {
  const left = account(1, [quota("short", 80, 3), quota("week", 30, 72, 10080)]);
  const right = account(2, [quota("short", 10, 2), quota("week", 90, 48, 10080)]);
  probe(left, "short", -1, 60);
  probe(right, "short", -1, 10);
  probe(right, "week", -1, 80);
  expect(poolStats([left, right], now).outlook).toBe("整池预计 1 小时后供给中断，约 3 小时后恢复");
  probe(left, "week", -1, 30);
  expect(poolStats([left, right], now).outlook).toBe("整池预计 1 小时后供给中断，约 3 小时后恢复");
});

test("expired, absent, invalid and future readings do not contribute", () => {
  const absent = account(1, []);
  absent.snapshot = undefined;
  const stats = poolStats([absent, account(2, [quota("short", 100, 0)]),
    account(3, [quota("short", NaN, 1)]), account(4, [quota("short", 0, 2)], 1)], now);
  expect([stats.available, stats.limited, stats.unknown]).toEqual([0, 0, 4]);
  expect(stats.windows).toEqual([{ name: "short", coverage: 0 }]);
  expect(stats.outlook.includes("数据不足")).toBe(true);
});

test("cooldown is not a cap, disabled and archived accounts are excluded", () => {
  const disabled = account(1, [quota("unused", 100, 1)]);
  disabled.key.enabled = false;
  const archived = account(2, [quota("short", 100, 2)]);
  archived.key.archived_at = date(-1);
  const cooling = account(3, [quota("short", 20, 2)]);
  probe(cooling, "short", -1, 20);
  cooling.resting = true;
  cooling.restUntil = now + hour;
  const stats = poolStats([disabled, archived, cooling], now);
  expect([stats.available, stats.limited, stats.unknown]).toEqual([0, 0, 0]);
  expect(stats.windows.map(window => window.coverage)).toEqual([1]);
  expect(stats.outlook.includes("冷却")).toBe(true);
  expect(poolStats([cooling], now + hour).available).toBe(1);
  expect(poolStats([disabled, archived], now).windows).toEqual([]);
});
