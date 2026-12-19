//! Pure offline validator for pasted Kiro credential documents, ported from
//! the old GPUI `kiro_import` module. Accepted roots: a JSON array of
//! accounts (each element a flat `kiro.rs` credential object or
//! `{profileArn, credentials: {...}}`), the IDE export
//! `{accounts: [{profileArn, credentials: {...}}]}`, or one flat credential
//! object. The gateway owns the credential format
//! (`cardinal_api::wire::parse_import_credentials`); this module only
//! validates locally and keeps every account's original JSON element, which
//! is what the form sends (wrapped in a one-element array). Error messages
//! are fixed strings and never include a field value, so a token cannot
//! reach an error card accidentally.

export interface ParsedKiroExport {
  /** Original elements wrapped as `[element]`, in document order. */
  items: unknown[];
  /** The API region every account shares. */
  apiRegion: string;
  count: number;
}

export const MIXED_KIRO_REGIONS = "账号的 API region 不一致，请分开导入";
const DEFAULT_REGION = "us-east-1";
const MIN_MILLISECOND_EPOCH = 100_000_000_000;

const isObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

/** Mirror of the gateway's `valid_region`: 3+ dash-separated parts, first
 *  2–4 lowercase letters, middle parts lowercase letters, last all digits. */
function validRegion(region: string): boolean {
  if (!region || region.length > 32) return false;
  const parts = region.split("-");
  if (parts.length < 3) return false;
  const lower = (s: string) => /^[a-z]+$/.test(s);
  if (parts[0]!.length < 2 || parts[0]!.length > 4 || !lower(parts[0]!)) return false;
  for (const part of parts.slice(1, -1)) if (!part || !lower(part)) return false;
  const last = parts[parts.length - 1]!;
  return last.length > 0 && /^[0-9]+$/.test(last);
}

/** A string credential field; absent/null is `undefined`, any other type is
 *  rejected (the gateway rejects it too). */
function stringField(
  obj: Record<string, unknown>,
  name: string,
): string | undefined {
  const v = obj[name];
  if (v === undefined || v === null) return undefined;
  if (typeof v !== "string") throw new Error(`${name} must be a string`);
  return v;
}

/** Accept the raw export's millisecond epoch as well as Unix seconds and
 *  RFC3339 strings, like the gateway. */
function unixSeconds(value: unknown): number | null {
  if (typeof value === "number") {
    if (!Number.isInteger(value) || value < 0) return null;
    return value >= MIN_MILLISECOND_EPOCH ? Math.floor(value / 1000) : value;
  }
  if (typeof value === "string") {
    const ms = Date.parse(value);
    const seconds = Math.floor(ms / 1000);
    return Number.isFinite(seconds) && seconds > 0 ? seconds : null;
  }
  return null;
}

interface Checked {
  apiRegion: string;
}

/** Validate one element the way the gateway will read it once wrapped as
 *  `[element]`: a `credentials` object nests the credential, else the
 *  element itself is the flat credential. Elements of the IDE export's
 *  `accounts` array must nest their credential. */
function checkElement(
  element: unknown,
  index: number,
  fromAccountsArray: boolean,
): Checked {
  const fail = (reason: string): never => {
    throw new Error(`Kiro account ${index + 1} is invalid: ${reason}`);
  };
  if (!isObject(element)) fail("account must be a JSON object");
  const account = element as Record<string, unknown>;
  const nested = isObject(account.credentials) ? account.credentials : undefined;
  if (nested === undefined && fromAccountsArray) fail("credentials object is missing");
  const credentials = nested ?? account;
  try {
    const clientId = stringField(credentials, "clientId") ?? "";
    const clientSecret = stringField(credentials, "clientSecret") ?? "";
    const hasId = clientId.trim() !== "";
    const hasSecret = clientSecret.trim() !== "";
    if (hasId !== hasSecret) fail("clientId and clientSecret must be provided together");
    const idc = hasId && hasSecret;
    const authMethod = stringField(credentials, "authMethod");
    if (authMethod !== undefined) {
      const explicitIdc =
        authMethod === "social"
          ? false
          : ["idc", "IdC", "builder-id", "iam"].includes(authMethod)
            ? true
            : undefined;
      if (explicitIdc === undefined) fail("authMethod is not supported");
      if (explicitIdc !== idc) fail("authMethod does not match the supplied credential fields");
    }
    const refreshToken = stringField(credentials, "refreshToken");
    if (refreshToken === undefined) fail("refreshToken is missing");
    if (refreshToken!.trim() === "") fail("refreshToken is empty");
    if (idc && (stringField(credentials, "accessToken") ?? "").trim() === "")
      fail("accessToken is missing");
    const expiresAt = credentials.expiresAt;
    if (
      expiresAt !== undefined &&
      expiresAt !== null &&
      unixSeconds(expiresAt) === null
    )
      fail("expiresAt is invalid");
    const region = stringField(credentials, "region") ?? DEFAULT_REGION;
    const authRegion = stringField(credentials, "authRegion") ?? region;
    const apiRegion = stringField(credentials, "apiRegion") ?? region;
    if (!validRegion(region) || !validRegion(authRegion) || !validRegion(apiRegion))
      fail("region is not a valid AWS region");
    return { apiRegion };
  } catch (e) {
    if (e instanceof Error && e.message.startsWith("Kiro account")) throw e;
    fail(e instanceof Error ? e.message : "invalid credential");
  }
  throw new Error("unreachable");
}

/** Parse and validate a document without retaining anything but the
 *  elements the import will send. */
export function parseKiroExport(raw: string): ParsedKiroExport {
  let document: unknown;
  try {
    document = JSON.parse(raw);
  } catch {
    throw new Error("Kiro JSON must be an object or an array of objects");
  }
  let elements: unknown[];
  let fromAccountsArray = false;
  if (Array.isArray(document)) {
    elements = document;
  } else if (isObject(document)) {
    const root = document as Record<string, unknown>;
    if ("accounts" in root) {
      if (root.accounts === null) throw new Error("Kiro export has no accounts array");
      if (!Array.isArray(root.accounts))
        throw new Error("Kiro JSON must be an object or an array of objects");
      elements = root.accounts;
      fromAccountsArray = true;
    } else {
      elements = [root];
    }
  } else {
    throw new Error("Kiro JSON must be an object or an array of objects");
  }
  if (elements.length === 0) throw new Error("Kiro JSON contains no accounts");
  const checked = elements.map((el, i) => checkElement(el, i, fromAccountsArray));
  const apiRegion = checked[0]!.apiRegion;
  if (!checked.every((c) => c.apiRegion === apiRegion))
    throw new Error(MIXED_KIRO_REGIONS);
  return {
    items: elements.map((el) => [el]),
    apiRegion,
    count: elements.length,
  };
}

const numberedLabel = (prefix: string, n: number): string =>
  `${prefix}-${String(n).padStart(3, "0")}`;

/** `count` fresh labels `{prefix}-NNN`, numbered after the largest N among
 *  `existing` labels of exactly that form (digits only after `{prefix}-`). */
export function nextKiroLabels(
  prefix: string,
  existing: Iterable<string>,
  count: number,
): string[] {
  let max = 0;
  for (const label of existing) {
    if (!label.startsWith(`${prefix}-`)) continue;
    const digits = label.slice(prefix.length + 1);
    if (!digits || !/^[0-9]+$/.test(digits)) continue;
    const n = Number(digits);
    if (Number.isSafeInteger(n) && n > max) max = n;
  }
  if (!Number.isSafeInteger(max + count)) throw new Error("账号序号过大，请更换名称");
  return Array.from({ length: count }, (_, i) => numberedLabel(prefix, max + 1 + i));
}

/** One account uses its exact name unless an automatic suggestion collides.
 *  A batch always treats the name as a prefix. Only this provider's keys count. */
export function kiroImportLabels(
  label: string,
  existing: readonly string[],
  count: number,
  automatic: boolean,
): string[] {
  const trimmed = label.trim();
  if (!trimmed) throw new Error("请填写账号名称");
  if (count === 1) {
    if (!existing.includes(trimmed)) return [trimmed];
    if (!automatic) throw new Error("该区域已有同名账号，请更换名称");
  }
  if (trimmed.includes("/")) throw new Error("账号名称前缀不能包含 /");
  return nextKiroLabels(trimmed, existing, count);
}
