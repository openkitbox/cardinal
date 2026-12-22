import { expect, open, test } from "nsh/test";

test("four Go members show all forecasts through the next resets", async () => {
  const app = await open("./pool_forecast_page.tsx", { width: 360, height: 920 });
  const texts = app.texts();
  for (const text of ["可用 4/4 · 限额 0", "已用 4%", "已用 16%", "已用 41%", "预计 5%", "预计 40%", "预计 83%", "下次重置 21:30 · 60 分钟后"]) {
    expect(texts).toContain(text);
  }
  expect(texts.includes("预计 —")).toBe(false);
});

test("merge mixed plans, inspect members, switch list and dissolve on the account page", async () => {
  const app = await open("./pool_page.tsx", { width: 1280, height: 960 });
  await app.press("合并账号");
  await app.type("id:pool-name", "Shared");
  await app.press("id:pool-toggle-1");
  await app.press("id:pool-toggle-2");
  await app.press("确认合并");
  await app.waitFor("Shared");
  expect(app.texts()).toContain("已用 30%");
  expect(app.texts().includes("Member1")).toEqual(false);
  expect(app.texts()).toContain("Member3");
  await app.press("列表");
  expect(app.texts()).toContain("Member1");
  expect(app.texts()).toContain("Member2");
  await app.press("卡片");
  await app.press("成员");
  await app.press("id:pool-toggle-3");
  await app.press("保存");
  await app.waitFor("已用 40%");
  await app.press("成员");
  await app.type("id:pool-name", "New");
  await app.press("id:pool-toggle-1");
  await app.press("保存");
  await app.waitFor("已用 50%");
  expect(app.texts()).toContain("Member1");
  expect(app.texts().some(text => text.includes("New"))).toEqual(true);
  await app.press("成员");
  await app.press("解除账号池");
  await app.press("确认解除");
  await app.waitFor("Member2");
  expect(app.texts()).toContain("Member3");
  expect(app.texts().includes("成员")).toEqual(false);
});
