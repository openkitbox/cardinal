//! Read-only view of the local Xiaodou payment config. Only public fields are read; no key
//! material is ever retained or rendered.

import { readConfigText, scalar } from "./config";

export type PaymentState = "configured" | "incomplete" | "missing" | "unavailable";

export interface PaymentView {
  state: PaymentState;
  channel: string;
  notifyUrl: string;
  platformKeys: Array<[string, string]>;
}

const SECTION = "gateway.payments.xiaodou";

export function fromConfigText(raw: string): PaymentView {
  let hasSection = false;
  for (const line of raw.split(/\r?\n/)) {
    if (line.trim() === `[${SECTION}]`) hasSection = true;
  }
  if (!hasSection) return { state: "missing", channel: "", notifyUrl: "", platformKeys: [] };

  const channel = scalar(raw, SECTION, "channel") ?? "";
  const notifyUrl = scalar(raw, SECTION, "notify_url") ?? "";
  const platformKeys: Array<[string, string]> = [];
  const pattern = new RegExp(`^\\[${SECTION.replace(/\./g, "\\.")}\\.platform_keys\\.([^\\]]+)\\]$`);
  for (const line of raw.split(/\r?\n/)) {
    const match = pattern.exec(line.trim());
    if (match?.[1]) {
      const fingerprint = scalar(raw, `${SECTION}.platform_keys.${match[1]}`, "fingerprint") ?? "";
      if (fingerprint) platformKeys.push([match[1], fingerprint]);
    }
  }
  const valid = channel === "ALIPAY_H5"
    && notifyUrl.startsWith("https://")
    && !notifyUrl.includes("?")
    && !notifyUrl.includes("#")
    && platformKeys.length > 0;
  return { state: valid ? "configured" : "incomplete", channel, notifyUrl, platformKeys };
}

export async function loadPaymentStatus(path: string): Promise<PaymentView> {
  const raw = await readConfigText(path);
  return raw === null
    ? { state: "unavailable", channel: "", notifyUrl: "", platformKeys: [] }
    : fromConfigText(raw);
}

export function cardRows(view: PaymentView): Array<[string, string]> {
  const status = {
    configured: "已配置（本地公开字段校验通过；私钥由 Gateway 环境变量注入，GUI 不可见）",
    incomplete: "配置不完整（本地公开字段缺失或无效）",
    missing: "未配置（本地未找到 [gateway.payments.xiaodou]）",
    unavailable: "无法读取本地配置（状态未知）",
  }[view.state];
  const shown = (value: string) => value || "—";
  return [
    ["配置状态", status],
    ["通道", shown(view.channel)],
    ["回调地址", shown(view.notifyUrl)],
    ["平台公钥", shown(view.platformKeys.map(([kid, fingerprint]) => `${kid} → ${fingerprint}`).join("；"))],
  ];
}
