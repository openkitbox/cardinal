import { expect, test } from "nsh/test";
import { cardRows, fromConfigText } from "../src/payment_status";

test("missing payment section is reported as missing", () => {
  const view = fromConfigText("[gateway]\nlisten = \"127.0.0.1:8787\"\n");
  expect(view.state).toEqual("missing");
  expect(cardRows(view)[1]?.[1]).toEqual("—");
});

test("configured payment exposes only public fields", () => {
  const raw = [
    "[gateway.payments.xiaodou]",
    "channel = \"ALIPAY_H5\"",
    "notify_url = \"https://pay.example.test/callback\"",
    "",
    "[gateway.payments.xiaodou.platform_keys.prod]",
    "fingerprint = \"AA:BB\"",
    "private_key = \"must never be shown\"",
  ].join("\n");
  const view = fromConfigText(raw);
  expect(view.state).toEqual("configured");
  expect(view.platformKeys.length).toEqual(1);
  expect(cardRows(view).map((row) => row[1]).join(" ")).not.toContain("must never be shown");
  expect(cardRows(view)[3]?.[1]).toContain("prod → AA:BB");
});

test("http callback is incomplete", () => {
  const raw = "[gateway.payments.xiaodou]\nchannel = \"ALIPAY_H5\"\nnotify_url = \"http://pay.test/cb\"\n";
  expect(fromConfigText(raw).state).toEqual("incomplete");
});
