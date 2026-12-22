import type { AccountView } from "../src/pages/account_cards";

export const now = Date.parse("2026-12-22T12:30:00Z");
const date = (hours: number) => new Date(now + hours * 3_600_000).toISOString();

export function goMembers(): AccountView[] {
  return [1, 2, 3, 4].map(id => {
    const windows = [
      { name: "5h", used_pct: [2, 5, 5, 4][id - 1]!, period_minutes: 300, resets_at: date(id === 1 ? 4 : 1) },
      { name: "7d", used_pct: 16, period_minutes: 10080, resets_at: date(144) },
      { name: "本月", used_pct: 41, period_minutes: 43200, resets_at: date(504) },
    ];
    const probe = (window_name: string, hours: number, used_pct: number) =>
      ({ key_id: id, window_name, probed_at: date(hours), used_pct });
    return {
      key: { id, provider_id: 1, label: `Go ${id}`, enabled: true, position: id, auth_kind: "oauth", plan_type: "OpenCode Go" },
      snapshot: { key_id: id, fetched_at: date(0), quota: { windows } },
      quotaHistory: [
        ...windows.map(window => probe(window.name, -816, 99)),
        probe("本月", -120, 31), probe("7d", -24, 12),
        ...(id === 1 ? [probe("5h", -2, 98), probe("5h", -1, 0)] : [probe("5h", id === 4 ? -0.1 : -2, 3)]),
      ],
      balanceHistory: [], groups: [], resting: false,
    };
  });
}
