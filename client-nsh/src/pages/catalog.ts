//! Hardcoded provider catalog for the add-account form, ported from the old
//! GPUI catalog (`client-gui/src/pages/providers/catalog.rs` at `c6edeea^`):
//! endpoints/protocols almost never change, so they are fixed data here
//! instead of editable UI. kimi/glm additionally offer 区域（国内/国际）×
//! Coding Plan variants ([`resolveCatalogTarget`]): the choice is folded into
//! the stored provider `name` (kimi-code-intl 等), so variants coexist as
//! independent provider rows. ZCode's three rows are keyed by upstream
//! endpoint; family/plan chips pick among them.

export interface CatalogSpec {
  name: string;
  display: string;
  baseUrl: string;
  protocol: string;
  authScheme: string;
  dns: "domestic" | "overseas";
  /** Login-flow kind when the vendor's credential normally comes from a
   *  gateway-run account login; absent for pasted-key-only vendors. */
  loginKind?: string;
}

const spec = (
  name: string,
  display: string,
  baseUrl: string,
  protocol: string,
  authScheme: string,
  dns: CatalogSpec["dns"],
  loginKind?: string,
): CatalogSpec => ({ name, display, baseUrl, protocol, authScheme, dns, loginKind });

export const ZCODE_ZAI = spec(
  "zcode-zai-code", "ZCode · Z.ai", "https://api.z.ai/api/anthropic",
  "anthropic_messages", "bearer", "overseas", "zcode",
);
export const ZCODE_BIGMODEL = spec(
  "zcode-bigmodel-code", "ZCode · BigModel", "https://open.bigmodel.cn/api/anthropic",
  "anthropic_messages", "bearer", "domestic", "zcode",
);
export const ZCODE_START = spec(
  "zcode-start", "ZCode · Start", "https://zcode.z.ai/api/v1/zcode-plan/anthropic",
  "anthropic_messages", "bearer", "overseas", "zcode",
);

/** The catalog in picker order. Adding a key picks from this list; the
 *  provider row is created on demand with exactly these parameters. */
export const CATALOG_SPECS: CatalogSpec[] = [
  spec("gemini", "Gemini", "https://generativelanguage.googleapis.com/v1beta", "gemini", "x_goog_api_key", "overseas"),
  spec("antigravity", "Antigravity", "https://daily-cloudcode-pa.googleapis.com", "gemini", "bearer", "overseas"),
  spec("glm", "智谱", "https://open.bigmodel.cn/api/paas/v4", "openai_chat", "bearer", "domestic"),
  ZCODE_ZAI,
  ZCODE_BIGMODEL,
  ZCODE_START,
  spec("anthropic", "Anthropic", "https://api.anthropic.com", "anthropic_messages", "x_api_key", "overseas"),
  spec("openai", "OpenAI", "https://api.openai.com/v1", "openai_chat", "bearer", "overseas"),
  spec("openai-codex", "ChatGPT Codex", "https://chatgpt.com/backend-api", "openai_responses", "bearer", "overseas", "openai"),
  spec("deepseek", "DeepSeek", "https://api.deepseek.com", "openai_chat", "bearer", "domestic"),
  spec("kimi", "Kimi", "https://api.moonshot.cn", "openai_chat", "bearer", "domestic"),
  spec("opencode-go", "OpenCode Go", "https://opencode.ai/zen/go", "openai_chat", "bearer", "overseas", "opencode"),
  spec("commandcode", "Command Code", "https://api.commandcode.ai/provider", "openai_chat", "bearer", "overseas"),
  spec("openai-embed", "OpenAI 向量", "https://api.openai.com/v1", "openai_embeddings", "bearer", "overseas"),
  spec("cursor", "Cursor", "https://api2.cursor.sh", "cursor", "bearer", "overseas", "cursor"),
  spec("workbuddy", "WorkBuddy", "https://copilot.tencent.com", "openai_chat", "bearer", "domestic", "workbuddy"),
  // Kiro's runtime host is derived from the selected account's api_region;
  // the import supplies the derived URL, so the catalog base_url stays empty.
  spec("kiro", "Kiro", "", "kiro", "bearer", "overseas"),
];

/// (name, base_url, DNS) per region × Coding Plan cell, indexed
/// `[codingPlan][international]`. kimi: platform host root vs Kimi Code
/// version root. glm: standard vs Coding Plan (`/api/coding/paas/v4`).
const KIMI_VARIANTS: CatalogSpec[][] = [
  [
    spec("kimi", "Kimi", "https://api.moonshot.cn", "openai_chat", "bearer", "domestic"),
    spec("kimi-intl", "Kimi · 国际", "https://api.moonshot.ai", "openai_chat", "bearer", "overseas"),
  ],
  [
    spec("kimi-code", "Kimi Code", "https://api.kimi.com/coding/v1", "openai_chat", "bearer", "domestic"),
    spec("kimi-code-intl", "Kimi Code · 国际", "https://api.kimi.ai/coding/v1", "openai_chat", "bearer", "overseas"),
  ],
];
const GLM_VARIANTS: CatalogSpec[][] = [
  [
    spec("glm", "智谱", "https://open.bigmodel.cn/api/paas/v4", "openai_chat", "bearer", "domestic"),
    spec("glm-intl", "智谱 · 国际", "https://api.z.ai/api/paas/v4", "openai_chat", "bearer", "overseas"),
  ],
  [
    spec("glm-code", "智谱 Coding", "https://open.bigmodel.cn/api/coding/paas/v4", "openai_chat", "bearer", "domestic"),
    spec("glm-code-intl", "智谱 Coding · 国际", "https://api.z.ai/api/coding/paas/v4", "openai_chat", "bearer", "overseas"),
  ],
];
/// WorkBuddy has regions but no Coding Plan dimension.
const WORKBUDDY_REGIONS: CatalogSpec[] = [
  spec("workbuddy", "WorkBuddy", "https://copilot.tencent.com", "openai_chat", "bearer", "domestic", "workbuddy"),
  spec("workbuddy-intl", "WorkBuddy · 国际", "https://www.workbuddy.ai", "openai_chat", "bearer", "overseas", "workbuddy"),
];

const variantTable = (vendor: string): CatalogSpec[][] | undefined =>
  vendor === "kimi" ? KIMI_VARIANTS : vendor === "glm" ? GLM_VARIANTS : undefined;

/** Whether the vendor folds 区域/Coding Plan chips into stored row names. */
export const hasRegionVariants = (name: string): boolean => {
  const vendor = vendorKey(name);
  return variantTable(vendor) !== undefined || vendor === "workbuddy";
};
export const hasCodingPlan = (name: string): boolean =>
  variantTable(vendorKey(name)) !== undefined;

/** The vendor a stored/catalog name belongs to: variant rows fold back to
 *  their vendor ("glm-code-intl" → "glm", "zcode-start" → "zcode"). */
export function vendorKey(name: string): string {
  if (name.startsWith("kimi")) return "kimi";
  if (name.startsWith("glm")) return "glm";
  if (name.startsWith("workbuddy")) return "workbuddy";
  if (name === "opencode" || name === "opencode-go") return "opencode";
  if (name.startsWith("zcode")) return "zcode";
  if (name.startsWith("kiro")) return "kiro";
  if (name === "codex") return "openai-codex";
  return name;
}

/** Look up a catalog entry by exact name, else by vendor segment (variant
 *  rows resolve to their vendor's entry). The legacy `opencode` row folds
 *  into the `opencode-go` entry. */
export function specForName(name: string): CatalogSpec | undefined {
  const exact = CATALOG_SPECS.find((s) => s.name === name);
  if (exact) return exact;
  const vendor = vendorKey(name);
  if (vendor === "opencode") return CATALOG_SPECS.find((s) => s.name === "opencode-go");
  return CATALOG_SPECS.find((s) => s.name === vendor);
}

/** The login-flow kind a stored/catalog provider name offers, or "static"
 *  when the vendor takes a pasted key only. */
export function loginKindForName(name: string): string {
  if (name.startsWith("opencode")) return "opencode";
  if (name === "antigravity") return "antigravity";
  if (name.startsWith("kiro")) return "kiro";
  if (name.startsWith("zcode")) return "zcode";
  return specForName(name)?.loginKind ?? "static";
}

/** Vendors whose credential may be either a gateway-run account login or a
 *  pasted API key (GPUI's `CredentialMode` picker). Codex and ZCode logins
 *  have no pasted-key alternative, so they never offer the picker. */
export function offersDualMode(name: string): boolean {
  return ["opencode", "cursor", "workbuddy"].includes(loginKindForName(name));
}

/** Picker vendors shown even when no stored provider row exists yet (the
 *  row is then created on demand at save time). `catalogName` is the value
 *  resolution starts from. */
export const CATALOG_VENDORS: { key: string; label: string; catalogName: string }[] = [
  { key: "gemini", label: "Gemini", catalogName: "gemini" },
  { key: "antigravity", label: "Antigravity", catalogName: "antigravity" },
  { key: "glm", label: "智谱", catalogName: "glm" },
  { key: "zcode", label: "ZCode", catalogName: "zcode" },
  { key: "anthropic", label: "Anthropic", catalogName: "anthropic" },
  { key: "openai", label: "OpenAI", catalogName: "openai" },
  { key: "openai-codex", label: "ChatGPT Codex", catalogName: "openai-codex" },
  { key: "deepseek", label: "DeepSeek", catalogName: "deepseek" },
  { key: "kimi", label: "Kimi", catalogName: "kimi" },
  { key: "opencode", label: "OpenCode Go", catalogName: "opencode-go" },
  { key: "commandcode", label: "Command Code", catalogName: "commandcode" },
  { key: "openai-embed", label: "OpenAI 向量", catalogName: "openai-embed" },
  { key: "cursor", label: "Cursor", catalogName: "cursor" },
  { key: "workbuddy", label: "WorkBuddy", catalogName: "workbuddy" },
  { key: "kiro", label: "Kiro", catalogName: "kiro" },
];

export interface VariantChoice {
  catalogName: string;
  region: string;
  codingPlan: boolean;
  zcodeFamily: string;
  zcodePlan: string;
}

/** The (family, plan) a stored ZCode row was created with, so editing or
 *  re-logging in pre-selects its own chips. Defaults to Z.ai individual. */
export function zcodeChoiceForName(name: string): { family: string; plan: string } {
  if (name === "zcode-bigmodel-code") return { family: "bigmodel", plan: "individual" };
  if (name === "zcode-start") return { family: "zai", plan: "start" };
  return { family: "zai", plan: "individual" };
}

/** The ZCode row a (channel, plan) choice lands on: every Start login shares
 *  the Start row; `zai_cn` paid accounts use their linked BigModel row. */
export function zcodeSpec(family: string, plan: string): CatalogSpec {
  if (plan === "start") return ZCODE_START;
  return family === "zai" ? ZCODE_ZAI : ZCODE_BIGMODEL;
}

/** Resolve a form's catalog choice into the stored provider parameters
 *  (name/protocol/base_url/auth_scheme/dns). A stored row (`existing`)
 *  wins verbatim so edits and pre-seeded rows keep their exact shape. */
export function resolveCatalogTarget(
  choice: VariantChoice,
  existing?: { name: string; protocol: string; base_url: string; auth_scheme: string; dns: string },
): CatalogSpec {
  if (existing) {
    return {
      name: existing.name,
      display: existing.name,
      baseUrl: existing.base_url,
      protocol: existing.protocol,
      authScheme: existing.auth_scheme,
      dns: existing.dns === "domestic" ? "domestic" : "overseas",
    };
  }
  const international = choice.region === "international";
  const vendor = vendorKey(choice.catalogName);
  if (vendor === "zcode") return zcodeSpec(choice.zcodeFamily, choice.zcodePlan);
  const table = variantTable(vendor);
  if (table) return table[choice.codingPlan ? 1 : 0]![international ? 1 : 0]!;
  if (vendor === "workbuddy") return WORKBUDDY_REGIONS[international ? 1 : 0]!;
  const found = specForName(choice.catalogName);
  if (found) return found;
  return {
    name: choice.catalogName,
    display: choice.catalogName,
    baseUrl: "",
    protocol: "openai_chat",
    authScheme: "bearer",
    dns: "overseas",
  };
}

/** The `POST /api/providers` body for a resolved catalog row. */
export function providerBodyFromSpec(s: CatalogSpec): Record<string, unknown> {
  return {
    name: s.name,
    protocol: s.protocol,
    base_url: s.baseUrl,
    auth_scheme: s.authScheme,
    dns: s.dns,
    enabled: true,
  };
}

/** Kiro runtime endpoint for one validated account region. */
export const kiroEndpoint = (apiRegion: string): string =>
  `https://runtime.${apiRegion}.kiro.dev`;
