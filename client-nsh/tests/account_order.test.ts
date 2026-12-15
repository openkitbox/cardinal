import { expect, test } from "nsh/test";
import { hitSide, reorderVisible } from "../src/pages/account_order";

test("reorders only visible cards inside their existing slots", () => {
  const all = [11, 12, 13, 14, 15];
  const visible = [11, 13, 15];
  expect(reorderVisible(all, visible, 11, 15, "after")).toEqual([13, 12, 15, 14, 11]);
  expect(reorderVisible(all, visible, 15, 11, "before")).toEqual([15, 12, 11, 14, 13]);
  expect(reorderVisible(all, visible, 11, 13, "before")).toEqual(all);
  expect(reorderVisible(all, visible, 11, 11, "after")).toEqual(all);
  expect(reorderVisible(all, [11, 15, 13], 11, 15, "after")).toEqual(all);
});

test("hit-tests the left and right halves of a card", () => {
  const rect = { x: 10, y: 20, width: 100, height: 40 };
  expect(hitSide(rect, 10, 20)).toBe("before");
  expect(hitSide(rect, 59, 20)).toBe("before");
  expect(hitSide(rect, 60, 20)).toBe("after");
  expect(hitSide(rect, 110, 60)).toBe("after");
  expect(hitSide(rect, 9, 20)).toBeNull();
  expect(hitSide(rect, 10, 61)).toBeNull();
});
