//! Local `~/.ox/config.toml` access. The client reads the gateway's config;
//! unknown keys and whole sections are left
//! untouched when the settings page writes `[gui]` back.

import fs from "fs/promises";
import { homedir } from "os";
import { cleanPools, type AccountPool } from "./pages/account_pools";

type GatewayPools = Record<string, AccountPool[]>;

export function readPools(raw: string): GatewayPools {
  const value = scalar(raw, "gui", "account_pools");
  if (!value) return {};
  try {
    const parsed = JSON.parse(decodeURIComponent(value));
    return Object.fromEntries(Object.entries(parsed).map(([url, pools]) => [url, cleanPools(pools)]));
  } catch {
    return {};
  }
}

export function withPools(raw: string, gateway: string, pools: AccountPool[]): string {
  const next = readPools(raw);
  const url = normalizeBaseUrl(gateway);
  if (pools.length) next[url] = cleanPools(pools);
  else delete next[url];
  return withScalar(raw, "gui", "account_pools", JSON.stringify(encodeURIComponent(JSON.stringify(next))));
}

export interface AppConfig {
  /** Whatever `[gateway].listen` says, normalized to an absolute URL. */
  baseUrl: string;
  /** Bearer token for the admin API. Never rendered by the UI. */
  adminKey: string;
  /** `[gui].timezone`, or "" for the system zone. */
  timezone: string;
  /** `[gui].sales_mode`; controls the 营收 card on 概览. */
  salesMode: boolean;
  accountPools: GatewayPools;
  /** The file actually opened, for the status bar and the settings page. */
  path: string;
}

function unquote(raw: string): string {
  const value = raw.split("#")[0]?.trim() ?? "";
  if (value.length >= 2 && ((value[0] === '"' && value.at(-1) === '"') || (value[0] === "'" && value.at(-1) === "'"))) {
    return value.slice(1, -1);
  }
  return value;
}

/** Read one scalar from one TOML table. Enough for this file; a full TOML
 *  parser would be overkill for four keys and would still have to preserve
 *  comments on write-back. */
export function scalar(raw: string, section: string, key: string): string | undefined {
  let current = "";
  const pattern = new RegExp(`^${key}\\s*=\\s*(.+)$`);
  for (const line of raw.split(/\r?\n/)) {
    const text = line.trim();
    const table = /^\[([^\]]+)\]$/.exec(text);
    if (table) {
      current = table[1] ?? "";
      continue;
    }
    if (current !== section) continue;
    const match = pattern.exec(text);
    if (match) return unquote(match[1] ?? "");
  }
  return undefined;
}

export function normalizeBaseUrl(listen: string): string {
  const value = listen.trim() || "127.0.0.1:8787";
  return (/^https?:\/\//i.test(value) ? value : `http://${value}`).replace(/\/+$/, "");
}

export async function readConfigText(path: string): Promise<string | null> {
  try {
    return await fs.readFile(path, "utf8");
  } catch {
    return null;
  }
}

export async function loadConfig(path?: string): Promise<AppConfig> {
  let file = path;
  if (!file) {
    try {
      file = `${homedir()}/.ox/config.toml`;
    } catch {
      file = "";
    }
  }
  let raw = "";
  if (file) {
    try {
      raw = await fs.readFile(file, "utf8");
    } catch {
      // A missing config is a valid state: the client must still open and
      // show "gateway unreachable" instead of refusing to start.
      raw = "";
    }
  }
  return {
    baseUrl: normalizeBaseUrl(scalar(raw, "gateway", "listen") ?? "127.0.0.1:8787"),
    adminKey: scalar(raw, "gateway", "gateway_key") ?? "cardinal",
    timezone: scalar(raw, "gui", "timezone") ?? "",
    salesMode: (scalar(raw, "gui", "sales_mode") ?? "false") === "true",
    accountPools: readPools(raw),
    path: file,
  };
}

/** Replace (or insert) one scalar in one TOML table, keeping every other
 *  line and comment byte-for-byte. */
function withScalar(raw: string, section: string, key: string, value: string): string {
  const lines = raw.split(/\r?\n/);
  const pattern = new RegExp(`^\\s*${key}\\s*=`);
  let start = -1;
  let end = lines.length;
  let lastContent = lines.length - 1;
  for (let i = 0; i < lines.length; i += 1) {
    const text = lines[i]?.trim() ?? "";
    const table = /^\[([^\]]+)\]$/.exec(text);
    if (table) {
      if (table[1] === section) {
        start = i;
        end = lines.length;
      } else if (start >= 0 && end === lines.length) {
        end = i;
        break;
      }
    }
    if (text && !text.startsWith("#") && i > lastContent) lastContent = i;
  }
  const assignment = `${key} = ${value}`;
  if (start >= 0) {
    for (let i = start + 1; i < end; i += 1) {
      if (pattern.test(lines[i] ?? "")) {
        lines[i] = assignment;
        return lines.join("\n");
      }
    }
    lines.splice(end, 0, assignment);
    return lines.join("\n");
  }
  while (lines.length && !(lines.at(-1) ?? "").trim()) lines.pop();
  lines.push("", `[${section}]`, assignment, "");
  return lines.join("\n");
}

let pendingWrite = Promise.resolve();
function writeGui(config: AppConfig, update: (raw: string) => string): Promise<void> {
  const write = pendingWrite.then(async () => {
    if (!config.path) throw new Error("没有配置文件路径，无法保存");
    const raw = await fs.readFile(config.path, "utf8");
    await fs.writeFile(config.path, update(raw));
  });
  pendingWrite = write.catch(() => {});
  return write;
}

export function savePools(config: AppConfig, gateway: string, pools: AccountPool[]): Promise<void> {
  return writeGui(config, raw => withPools(raw, gateway, pools));
}

export async function saveGui(config: AppConfig, timezone: string, salesMode: boolean): Promise<void> {
  return writeGui(config, raw => {
    const next = withScalar(raw, "gui", "timezone", JSON.stringify(timezone));
    return withScalar(next, "gui", "sales_mode", salesMode ? "true" : "false");
  });
}
