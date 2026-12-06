import { expect, open, test, type OpenOptions } from "nsh/test";
import type { Bootstrap, UserRow, UsageWindow } from "./src/api";

const bootstrap: Bootstrap = {
  providers: [{ id: 1, name: "Fixture Provider", protocol: "openai_chat", base_url: "https://example.test", auth_scheme: "bearer", dns: "default", enabled: true }],
  keys: [
    { id: 11, provider_id: 1, label: "Fixture Account", enabled: true, position: 0, auth_kind: "static", account: "a@example.test" },
  ],
  routes: [{ alias: "fixture-route", entries: [{ key_id: 11, model: "gpt-test", weight: 1, paused: false }], strategy: "ordered", context_window: 128000, note: "test" }],
  gateway_keys: [
    { id: 21, key: "gsk_fixture", label: "Fixture Key", enabled: true, login: "john", user_id: 41, spent_microus: 1200000, quota_microus: null },
  ],
  key_groups: [],
  rests: [],
  quota_snapshots: [],
  model_success: [],
};

const now = Date.parse("2026-12-05T12:00:00Z");
const user: UserRow = { id: 41, login: "john", display_name: "John", enabled: true, group_id: 51, group_name: "standard", group_rate_bp: 10000, balance_microus: 5000000, max_concurrent: 4, created_at: "2026-12-01T10:00:00Z" };
const usage: UsageWindow = { requests: 7, failed: 1, input_tokens: 1200, output_tokens: 340, cached_input_tokens: 300, cost_usd: 0.01, charged_microus: 10000, timed_output: 340, timed_ms: 10000, decode_ms: 6800 };
const config = '[gateway]\nlisten = "https://gateway.example.test"\ngateway_key = "fixture-admin"\n[gui]\ntimezone = "+00:00"\nsales_mode = true\n';
const options: OpenOptions = {
  width: 1160, height: 900,
  clock: { time: now },
  modules: { "fs/promises": { readFile: () => config, writeFile: () => { throw Error("Unexpected config write"); } } },
};

const network = {
  "*/api/bootstrap": { body: bootstrap },
  "*/api/activity": { headers: { "content-type": "text/event-stream" }, body: `data: ${JSON.stringify({ t: "bootstrap", ...bootstrap })}\n\ndata: ${JSON.stringify({ t: "start", origin: 1, seq: 1, route: "fixture-route", served_model: "gpt-test", account: "Fixture Account", caller: "Fixture Key" })}\n\n` },
  "*/api/usage/window*": { body: usage },
  "*/api/usage/trend*": { body: { items: [
    { category: "fixture-route", bucket: "2026-12-05 10:00", requests: 3, failed: 0, input_tokens: 500, output_tokens: 100, cached_input_tokens: 100, cost_usd: 0.004, charged_microus: 4000, timed_output: 100, timed_ms: 3000, decode_ms: 2000 },
    { category: "fixture-route", bucket: "2026-12-05 11:00", requests: 4, failed: 1, input_tokens: 700, output_tokens: 240, cached_input_tokens: 200, cost_usd: 0.006, charged_microus: 6000, timed_output: 240, timed_ms: 7000, decode_ms: 4800 },
  ] } },
  "*/api/requests*": { body: { items: [{ id: 31, ts: "2026-12-05T11:00:00Z", status: 200, alias: "fixture-route", model: "gpt-test", output_tokens: 120, total_ms: 900, key_label: "Fixture Account" }] } },
  "*/api/users": { body: { items: [user] } },
  "*/api/user-groups": { body: { items: [{ id: 51, name: "standard", rate_bp: 10000, route_aliases: null, user_count: 1 }] } },
  "*/api/key-groups": { body: { items: [] } },
  "*/api/quotas": { body: { items: [] } },
  "*/api/keys/11/models": { body: [{ id: "gpt-test" }] },
  "POST */api/users": { body: { ...user, id: 42, login: "fixture-user", display_name: "", balance_microus: 0 } },
  "POST */api/gateway-keys": { body: { key: "gsk_new" } },
  "PUT */api/routes/*": { body: {} },
  "DELETE */api/routes/*": { body: {} },
  "POST */api/providers": { body: { id: 2 } },
  "POST */api/providers/1/opencode-login": { body: { session: "fixture-session", user_code: "ABCD", verification_url: "https://example.test/verify", expires_in: 600, interval: 5 } },
  "GET */api/opencode-logins/fixture-session": { body: { state: "ok", key_id: 12 } },
  "*/api/portal/settings": {
    body: {
      mail_transport: "smtp",
      mail_url: "",
      mail_token: "********",
      mail_from: "",
      mail_origin: "https://console.example.test",
      smtp_host: "smtp.example.test",
      smtp_port: 587,
      smtp_username: "postmaster",
      smtp_password: "********",
      smtp_tls: "starttls",
      smtp_from: "no-reply@example.test",
    },
  },
  "PUT */api/portal/settings": { body: { mail_transport: "smtp", mail_url: "", mail_token: "********", mail_from: "", mail_origin: "", smtp_host: "smtp.example.test", smtp_port: 587, smtp_username: "", smtp_password: "********", smtp_tls: "starttls", smtp_from: "no-reply@example.test" } },
  "*/api/portal/providers": {
    body: [{ provider: "google", client_id: "fixture-id", client_secret: "********", redirect_uri: "https://example.test/cb", enabled: true, extra: {} }],
  },
};

test("renders the console and loads the overview from the gateway", async () => {
  const app = await open("./App.tsx", { ...options, network });
  await app.waitFor("id:trend-columns");
  expect(app.count("id:tab-row >> text:Cardinal")).toBe(0);
  expect(app.count("id:tab-row >> text:概览")).toBe(1);
  await app.waitFor("Fixture Account/gpt-test");
  expect(app.texts()).toContain("供应商");
  expect(app.texts()).toContain("输入 1.2k · 输出 340 · 缓存 300");
  expect(app.texts()).toContain("1 次失败 · 成功 85.7%");
  expect(app.texts()).toContain("25.0%");
  expect(app.texts()).toContain("50 token/s");
  expect(app.texts()).toContain("营收");
  await app.press("id:trend-bucket-10");
  await app.waitFor("2026-12-05 10:00 · 600");
});

test("opens the account and route pages with live data", async () => {
  const app = await open("./App.tsx", { ...options, network });
  await app.press("id:tab-row >> text:账号");
  await app.waitFor("Fixture Account");
  await app.press("列表");
  await app.waitFor("Fixture Account");
  await app.waitFor("Fixture Provider");
  await app.press("id:tab-row >> text:路由");
  await app.waitFor("fixture-route");
  await app.press("id:tab-row >> text:密钥");
  await app.waitFor("gsk_fixture");
});

test("settings page edits DB-backed mail and OAuth settings", async () => {
  const app = await open("./App.tsx", { ...options, network });
  await app.press("id:tab-row >> text:设置");
  await app.press("id:settings-nav >> text:邮件发送");
  await app.waitFor("保存邮件设置");
  expect(app.texts()).toContain("第三方登录");
  await app.press("保存邮件设置");
  await app.waitFor("text:/保存邮件发送成功/");
  expect(app.requests().some(request => request.method === "PUT" && request.url.endsWith("/api/portal/settings"))).toBe(true);
  await app.press("id:settings-nav >> text:第三方登录");
  await app.waitFor("id:portal-google");
});

test("theme preference can be changed in settings", async () => {
  const app = await open("./App.tsx", { ...options, network });
  await app.press("id:tab-row >> text:设置");
  await app.press("本机选项");
  await app.press("浅色");
  const light = app.viewStyle("id:console-root")?.backgroundColor;
  await app.press("深色");
  await app.waitUntil(() => app.storage()["cardinal.appearance"] === "dark");
  await app.waitUntil(() => app.viewStyle("id:console-root")?.backgroundColor !== light);
  await app.press("跟随系统");
  await app.waitUntil(() => app.storage()["cardinal.appearance"] === "system");
});

test("keyboard shortcuts switch tabs, close forms and refresh", async () => {
  const app = await open("./App.tsx", { ...options, network });
  await app.keyboard.press("mod+5");
  await app.waitFor("新增用户");
  await app.press("新增用户");
  await app.waitFor("登录名（创建后不可改）");
  await app.keyboard.press("escape");
  await app.waitFor("登录名（创建后不可改）", { state: "gone" });
  await app.keyboard.press("mod+r");
  await app.waitFor("网关数据已刷新");
  await app.press("关闭提示");
  await app.waitFor("网关数据已刷新", { state: "gone" });
});

test("long user tables expose all rows through pagination", async () => {
  const users = Array.from({ length: 53 }, (_, i) => ({ ...user, id: i + 1, login: `person-${i + 1}` }));
  const app = await open("./App.tsx", { ...options, network: { ...network, "*/api/users": { body: { items: users } } } });
  await app.press("id:tab-row >> text:用户");
  await app.waitFor("1–25 / 53");
  expect(app.texts()).not.toContain("person-53");
  await app.press("下一页");
  await app.waitFor("26–50 / 53");
  await app.press("下一页");
  await app.waitFor("person-53");
  await app.waitFor("51–53 / 53");
});

test("creates a user through the admin API", async () => {
  const app = await open("./App.tsx", { ...options, network });
  await app.press("id:tab-row >> text:用户");
  await app.waitFor("id:user-table");
  await app.waitFor("新增用户");
  await app.press("新增用户");
  await app.waitFor("登录名（创建后不可改）");
  await app.type("text:登录名（创建后不可改）", "fixture-user");
  await app.press("id:user-group-picker");
  await app.press("text:standard");
  await app.press("保存");
  await app.waitUntil(() => app.requests().some((request) => request.method === "POST" && request.url.endsWith("/api/users")));
  const request = app.requests().find(request => request.method === "POST" && request.url.endsWith("/api/users"));
  expect(JSON.parse(request?.body ?? "null")).toEqual({ login: "fixture-user", display_name: "", group_id: 51, rate_bp: null, route_aliases: null });
});

test("creates a gateway key and saves a route", async () => {
  const app = await open("./App.tsx", { ...options, network });
  await app.press("id:tab-row >> text:密钥");
  await app.waitFor("id:key-table");
  await app.waitFor("新增 Key");
  await app.press("新增 Key");
  await app.waitFor("id:key-editor");
  await app.type("id:key-label", "fixture-key");
  await app.press("保存");
  await app.waitUntil(() => app.requests().some((request) => request.method === "POST" && request.url.endsWith("/api/gateway-keys")));
  const keyRequest = app.requests().find(request => request.method === "POST" && request.url.endsWith("/api/gateway-keys"));
  expect(JSON.parse(keyRequest?.body ?? "null")).toEqual({ label: "fixture-key", user_id: 41, expires_at: null, quota_usd: null, route_aliases: null });

  await app.press("id:tab-row >> text:路由");
  await app.waitFor("添加路由");
  await app.press("添加路由");
  await app.waitFor("id:route-editor");
  await app.type("text:路由别名", "fixture-new-route");
  await app.press("＋ 添加模型");
  await app.press("id:route-picker-1 >> text:Fixture Account · Fixture Provider");
  await app.press("id:route-picker-1 >> text:gpt-test");
  await app.waitFor("id:route-edit-item-0");
  await app.press("保存");
  await app.waitUntil(() => app.requests().some((request) => request.method === "PUT" && request.url.endsWith("/api/routes/fixture-new-route")));
  const routeRequest = app.requests().find(request => request.method === "PUT" && request.url.endsWith("/api/routes/fixture-new-route"));
  expect(JSON.parse(routeRequest?.body ?? "null")).toEqual({ entries: [{ key_id: 11, model: "gpt-test", weight: 1, label: null, paused: false }], strategy: "ordered", context_window: null, note: null });
});

test("deletes a route only after confirmation", async () => {
  const app = await open("./App.tsx", { ...options, network });
  await app.press("id:tab-row >> text:路由");
  await app.waitFor("id:route-stage");
  await app.press("管理");
  await app.waitFor("删除");
  await app.press("删除");
  await app.waitFor("确认删除");
  expect(app.requests().some((request) => request.method === "DELETE")).toEqual(false);
  await app.press("确认删除");
  await app.waitUntil(() => app.requests().some((request) => request.method === "DELETE" && request.url.includes("/api/routes/")));
});

test("creates a provider and starts a device login", async () => {
  const app = await open("./App.tsx", { ...options, network });
  await app.press("id:tab-row >> text:账号");
  await app.press("id:page-actions >> text:全部");
  await app.press("管理供应商 / 分组");
  await app.waitFor("添加供应商");
  await app.press("添加供应商");
  await app.waitFor("name");
  await app.type("text:供应商名", "fixture-provider");
  await app.type("text:https://api.example.test", "https://api.fixture.test");
  await app.press("保存");
  await app.waitUntil(() => app.requests().some((request) => request.method === "POST" && request.url.endsWith("/api/providers")));

  await app.press("id:page-actions >> text:全部");
  await app.waitFor("开始登录");
  await app.press("开始登录");
  await app.waitFor("label (如 主用)");
  await app.type("text:label (如 主用)", "fixture-login");
  await app.press("发起");
  await app.waitUntil(() => app.requests().some((request) => request.method === "POST" && request.url.endsWith("/api/providers/1/opencode-login")));
  await app.press("查询状态");
  await app.waitUntil(() => app.requests().some((request) => request.method === "GET" && request.url.includes("/api/opencode-logins/fixture-session")));
});
