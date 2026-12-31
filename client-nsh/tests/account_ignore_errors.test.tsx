import { expect, open, test } from "nsh/test";

test("toggle ignore_errors on non-Kiro and Kiro cards and in list view", async () => {
  const app = await open("./ignore_errors_page.tsx", { width: 1280, height: 960 });

  // Initial state: non-Kiro account is resting with no ignore_errors tag; Kiro account shows ignore_errors tag.
  expect(app.shows("id:rest-1")).toBe(true);
  expect(app.shows("id:ignore-errors-1")).toBe(false);
  expect(app.shows("id:ignore-errors-2")).toBe(true);
  expect(app.texts("id:ignore-errors-2")).toEqual(["忽略错误"]);

  // Enable ignore_errors on non-Kiro account: sends PATCH { ignore_errors: true }, shows tag, and clears cooldown without extra clearRest call.
  await app.press("id:menu-1");
  await app.waitFor("id:account-menu-ignore-errors-1");
  await app.press("id:account-menu-ignore-errors-1");
  await app.waitFor("id:ignore-errors-1");
  await app.waitUntil(() => !app.shows("id:account-menu-ignore-errors-1"));
  expect(app.texts("id:ignore-errors-1")).toEqual(["忽略错误"]);
  expect(app.shows("id:rest-1")).toBe(false);
  expect(JSON.parse(app.texts("id:patch-log")[0]!)).toEqual([
    { providerId: 10, keyId: 1, body: { ignore_errors: true } },
  ]);
  expect(JSON.parse(app.texts("id:clear-rest-log")[0]!)).toEqual([]);

  // Disable ignore_errors on Kiro account: sends PATCH { ignore_errors: false } and hides tag.
  await app.press("id:menu-2");
  await app.waitFor("id:account-menu-ignore-errors-2");
  await app.press("id:account-menu-ignore-errors-2");
  await app.waitUntil(() => !app.shows("id:ignore-errors-2"));
  await app.waitUntil(() => !app.shows("id:account-menu-ignore-errors-2"));
  expect(app.shows("id:ignore-errors-2")).toBe(false);
  expect(JSON.parse(app.texts("id:patch-log")[0]!)).toEqual([
    { providerId: 10, keyId: 1, body: { ignore_errors: true } },
    { providerId: 20, keyId: 2, body: { ignore_errors: false } },
  ]);

  // List view also exposes the 忽略错误 menu toggle.
  await app.press("列表");
  await app.waitFor("id:accounts-list-header");
  await app.press("id:menu-1");
  await app.waitFor("id:account-menu-ignore-errors-1");
  expect(app.texts("id:account-menu-ignore-errors-1")[0]).toContain("忽略错误");
  await app.press("id:account-menu-ignore-errors-1");
  await app.waitUntil(() => JSON.parse(app.texts("id:patch-log")[0]!).length === 3);
  expect(JSON.parse(app.texts("id:patch-log")[0]!)).toEqual([
    { providerId: 10, keyId: 1, body: { ignore_errors: true } },
    { providerId: 20, keyId: 2, body: { ignore_errors: false } },
    { providerId: 10, keyId: 1, body: { ignore_errors: false } },
  ]);
  expect(JSON.parse(app.texts("id:clear-rest-log")[0]!)).toEqual([]);
});
