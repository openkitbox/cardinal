import { expect, test } from "nsh/test";
import { backoffDelay, reduceEvent, type FeedRow } from "../src/activity";

const start = {
  t: "start",
  origin: 7,
  seq: 12,
  client_model: "mock-route",
  route: "mock-route",
  served_model: "gpt-mock",
  account: "Mock Account",
  protocol: "openai_chat",
};

test("tracks an attempt through the SSE lifecycle", () => {
  let rows: FeedRow[] = [];
  rows = reduceEvent(rows, start);
  expect(rows.length).toEqual(1);
  expect(rows[0]?.state).toEqual("running");
  expect(rows[0]?.detail).toContain("gpt-mock");
  rows = reduceEvent(rows, { t: "first", origin: 7, seq: 12 });
  expect(rows[0]?.state).toEqual("streaming");
  rows = reduceEvent(rows, { t: "end", origin: 7, seq: 12, status: "error" });
  expect(rows[0]?.state).toEqual("error");
});

test("persisted batches do not create duplicate attempt rows", () => {
  const rows = reduceEvent([], {
    t: "persisted_batch",
    requests: [{ id: 3, route: "mock-route", model: "gpt-mock", status: 200 }],
  });
  expect(rows.length).toEqual(0);
});

test("reconnect backoff grows and caps at 30s", () => {
  expect(backoffDelay(0)).toEqual(500);
  expect(backoffDelay(2)).toEqual(2000);
  expect(backoffDelay(20)).toEqual(30000);
});
