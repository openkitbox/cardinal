import { mount, signal, View } from "nsh";
import { Gateway, type Bootstrap } from "../src/api";
import { pageActions } from "../src/page_actions";
import type { AccountPool } from "../src/pages/account_pools";
import { CodexResetActions } from "../src/pages/codex_reset";
import { ProvidersPage } from "../src/pages/providers";

const gateway = new Gateway("https://example.invalid", "");
const pools = signal<AccountPool[]>([]);
const keys = [1, 2, 3].map(id => ({ id, label: `Member${id}`, position: id, enabled: true, auth_kind: "oauth", plan_type: String(id), provider_id: 1 }));
const data = {
  keys, providers: [], routes: [], gateway_keys: [],
  quota_snapshots: keys.map(key => ({ key_id: key.id, fetched_at: new Date().toISOString(), quota: {
    windows: [{ name: "Custom", used_pct: key.id * 20, period_minutes: 300, resets_at: new Date(Date.now() + 3600000).toISOString() }],
  } })),
} as Bootstrap;
const actions = new CodexResetActions(gateway, async () => {});
mount(() => <View style={{ flex: 1 }}>
  <View>{pageActions("账号")?.right()}</View>
  <ProvidersPage gateway={gateway} bootstrap={() => data} reload={() => {}} resetActions={actions}
    pools={pools()} savePools={async next => { pools.set(next); }} />
</View>);
