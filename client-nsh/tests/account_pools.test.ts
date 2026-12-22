import { expect, test } from "nsh/test";
import { readPools, scalar, withPools } from "../src/config";
import { cleanPools, changePool, mixedCards, reorderCards } from "../src/pages/account_pools";

const first = { name: "第一组 #1 \"%\"", ids: [1, 4] };
const second = { name: "第二组", ids: [3, 5] };
const ids = [1, 2, 3, 4, 5, 6];
const rows = ids.map(id => ({ key: { id, archived_at: id === 2 ? "archived" : null } }));

test("pool edits reject overlap and invalid selections, release removed members", () => {
  expect(changePool([], undefined, first)).toEqual([first]);
  expect(changePool([first], undefined, { name: "other", ids: [4, 6] })).toEqual(undefined);
  expect(changePool([], undefined, { name: " ", ids: [1, 3] })).toEqual(undefined);
  expect(changePool([], undefined, { name: "one", ids: [1, 1] })).toEqual(undefined);
  const edited = { name: "新名称", ids: [1, 6] };
  expect(changePool([first, second], first, edited)).toEqual([second, edited]);
  expect(changePool([first, second], first, null)).toEqual([second]);
  expect(cleanPools([null, first, { name: "x", ids: [1, 3, 5, 5, -1, "6"] }])).toEqual([first, { name: "x", ids: [3, 5] }]);
});

test("GUI pools isolate normalized gateways and preserve neighboring settings", () => {
  const raw = "[gui]\ntimezone = \"Asia/Shanghai\"\n[other]\n# marker\nvalue = 7\n";
  const saved = withPools(withPools(raw, "one/", [first]), "https://two", [second]);
  expect(readPools(saved)).toEqual({ "http://one": [first], "https://two": [second] });
  expect(readPools(withPools(saved, "http://one", []))).toEqual({ "https://two": [second] });
  expect(scalar(saved, "gui", "timezone")).toEqual("Asia/Shanghai");
  expect(saved.includes("[other]\n# marker\nvalue = 7")).toEqual(true);
  expect(readPools("[gui]\naccount_pools = \"%\"")).toEqual({});
});

test("filtered mixed cards keep whole pools, reorder visible blocks and retain hidden slots", () => {
  const cards = mixedCards(rows, [first, second], row => [4, 6].includes(row.key.id));
  expect(cards.map(card => card.members.map(row => row.key.id))).toEqual([[1, 4], [6]]);
  expect(reorderCards(ids, cards, 1, { id: 6, side: "after" })).toEqual([6, 2, 3, 1, 5, 4]);
  expect(reorderCards(ids, cards, 1, { id: 6, side: "before" })).toEqual(ids);
  expect(reorderCards(ids, cards, 1, { id: 5, side: "before" })).toEqual(ids);
  const active = mixedCards(rows, [first, second], row => !row.key.archived_at);
  expect(reorderCards(ids, active, 3, { id: 1, side: "before" })).toEqual([3, 2, 5, 1, 4, 6]);
  expect(rows.map(row => row.key.id)).toEqual(ids);
});
