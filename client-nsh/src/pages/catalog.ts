//! Brand keys are for presentation; only a resolved entrance identifies a
//! provider row. Existing custom providers use their numeric IDs, never names.
import type { Provider } from "../api";

export type CredentialKind = "static" | "openai" | "cursor" | "workbuddy" | "opencode" | "zcode" | "kiro" | "antigravity";

export interface CatalogSpec {
  name: string;
  display: string;
  baseUrl: string;
  protocol: string;
  authScheme: string;
  dns: "domestic" | "overseas";
  loginKind?: CredentialKind;
}

function spec(
  name: string,
  display: string,
  baseUrl: string,
  protocol = "openai_chat",
  authScheme = "bearer",
  dns: CatalogSpec["dns"] = "overseas",
  loginKind?: CredentialKind,
): CatalogSpec {
  return { name, display, baseUrl, protocol, authScheme, dns, loginKind };
}

export const OPENAI_ENTRIES = [["openai", "API Key"], ["openai-codex", "Codex 登录"], ["openai-embed", "向量 API"]] as const;
export const ZCODE_FAMILIES = [["zai", "Z.ai"], ["bigmodel", "BigModel"], ["zai_cn", "中国区"]] as const;
export const ZCODE_PLANS = [["individual", "个人"], ["team", "团队"], ["start", "Start"]] as const;
export const CUSTOM_PROTOCOLS = [
  { protocol: "openai_chat", label: "OpenAI Chat", placeholder: "https://host/v1" },
  { protocol: "openai_responses", label: "OpenAI Responses", placeholder: "https://host/v1" },
  { protocol: "anthropic_messages", label: "Anthropic Messages", placeholder: "https://host" },
  { protocol: "openai_embeddings", label: "OpenAI Embeddings", placeholder: "https://host/v1" },
];

function brand<K extends string>(key: K, entries: CatalogSpec[], keywords = "", label = entries[0]!.display) {
  return { key, label, entries, keywords, catalogName: entries[0]?.name ?? key };
}

/** Picker order and the complete set of static storage names. The first
 *  entrance is the default, regardless of the order of bootstrap rows. */
export const CATALOG_VENDORS = [
  brand("openai", [
    spec("openai", "OpenAI", "https://api.openai.com/v1"),
    spec("openai-codex", "OpenAI · Codex", "https://chatgpt.com/backend-api", "openai_responses", "bearer", "overseas", "openai"),
    spec("openai-embed", "OpenAI 向量", "https://api.openai.com/v1", "openai_embeddings"),
  ], "chatgpt embeddings"),
  brand("anthropic", [spec("anthropic", "Anthropic", "https://api.anthropic.com", "anthropic_messages", "x_api_key")], "claude"),
  brand("gemini", [spec("gemini", "Gemini", "https://generativelanguage.googleapis.com/v1beta", "gemini", "x_goog_api_key")], "google"),
  brand("deepseek", [spec("deepseek", "DeepSeek", "https://api.deepseek.com", "openai_chat", "bearer", "domestic")]),
  brand("kimi", [
    spec("kimi", "Kimi", "https://api.moonshot.cn", "openai_chat", "bearer", "domestic"),
    spec("kimi-intl", "Kimi · 国际", "https://api.moonshot.ai"),
    spec("kimi-code", "Kimi Code", "https://api.kimi.com/coding/v1", "openai_chat", "bearer", "domestic"),
    spec("kimi-code-intl", "Kimi Code · 国际", "https://api.kimi.ai/coding/v1"),
  ], "moonshot 月之暗面"),
  brand("glm", [
    spec("glm", "智谱 GLM", "https://open.bigmodel.cn/api/paas/v4", "openai_chat", "bearer", "domestic"),
    spec("glm-intl", "智谱 GLM · 国际", "https://api.z.ai/api/paas/v4"),
    spec("glm-code", "智谱 GLM Coding", "https://open.bigmodel.cn/api/coding/paas/v4", "openai_chat", "bearer", "domestic"),
    spec("glm-code-intl", "智谱 GLM Coding · 国际", "https://api.z.ai/api/coding/paas/v4"),
  ], "zhipu"),
  brand("zcode", [
    spec("zcode-zai-code", "ZCode · Z.ai", "https://api.z.ai/api/anthropic", "anthropic_messages", "bearer", "overseas", "zcode"),
    spec("zcode-bigmodel-code", "ZCode · BigModel", "https://open.bigmodel.cn/api/anthropic", "anthropic_messages", "bearer", "domestic", "zcode"),
    spec("zcode-start", "ZCode · Start", "https://zcode.z.ai/api/v1/zcode-plan/anthropic", "anthropic_messages", "bearer", "overseas", "zcode"),
  ], "中国区", "ZCode"),
  brand("cursor", [spec("cursor", "Cursor", "https://api2.cursor.sh", "cursor", "bearer", "overseas", "cursor")]),
  brand("kiro", [], "aws", "Kiro"),
  brand("workbuddy", [
    spec("workbuddy", "WorkBuddy", "https://copilot.tencent.com", "openai_chat", "bearer", "domestic", "workbuddy"),
    spec("workbuddy-intl", "WorkBuddy · 国际", "https://www.workbuddy.ai", "openai_chat", "bearer", "overseas", "workbuddy"),
  ], "腾讯"),
  brand("opencode", [spec("opencode-go", "OpenCode Go", "https://opencode.ai/zen/go", "openai_chat", "bearer", "overseas", "opencode")]),
  brand("antigravity", [spec("antigravity", "Antigravity", "https://daily-cloudcode-pa.googleapis.com", "gemini", "bearer", "overseas", "antigravity")], "google"),
  brand("commandcode", [spec("commandcode", "Command Code", "https://api.commandcode.ai/provider")]),
];

export type BrandKey = typeof CATALOG_VENDORS[number]["key"];
export type ProviderSelection = BrandKey | number | "custom";
export interface ProviderChoice {
  selection: ProviderSelection;
  openaiEntry?: typeof OPENAI_ENTRIES[number][0];
  region?: string;
  codingPlan?: boolean;
  credentialMode?: "login" | "apiKey";
  zcodeFamily?: string;
  zcodePlan?: string;
  kiroApiRegion?: string;
  customName?: string;
  customBaseUrl?: string;
  customProtocol?: string;
  customDns?: string;
}

// Only the exact AWS region grammar accepted by parseKiroExport is reserved.
function kiroRegion(name: string): string | undefined {
  if (name.length > 37) return undefined;
  return /^kiro-([a-z]{2,4}(?:-[a-z]+)+-[0-9]+)$/.exec(name)?.[1];
}

/** Legacy spellings are display aliases, not substitutes for a DB name. */
export function brandForName(name: string) {
  const key = name === "codex" ? "openai" : kiroRegion(name) ? "kiro" : name;
  return CATALOG_VENDORS.find(b => b.key === key || b.entries.some(e => e.name === name));
}
export const vendorKey = (name: string): string => brandForName(name)?.key ?? name;

function entryForName(name: string): CatalogSpec | undefined {
  const b = brandForName(name);
  const entry = name === "codex" ? "openai-codex" : name;
  return b?.entries.find(e => e.name === entry) ?? b?.entries[0];
}

export function providerTitle(name: string): string {
  const region = kiroRegion(name);
  if (region) return `Kiro · ${region}`;
  return CATALOG_VENDORS.find(b => b.key === name)?.label ?? entryForName(name)?.display ?? name;
}

export function providerChoices(providers: readonly Provider[], search = "") {
  const q = search.trim().toLowerCase();
  const match = (s: string) => s.toLowerCase().includes(q);
  const brands = CATALOG_VENDORS.filter(b => match(b.label) || match(b.key) || match(b.keywords)
    || b.entries.some(e => match(e.name) || match(e.display)));
  const custom = providers.filter(p => match(p.name) && !brandForName(p.name))
    .sort((a, b) => a.name === b.name ? a.id - b.id : a.name < b.name ? -1 : 1);
  return { brands, custom };
}

export const hasCodingPlan = (name: string): boolean => ["kimi", "glm"].includes(vendorKey(name));
export const hasRegionVariants = (name: string): boolean => hasCodingPlan(name) || vendorKey(name) === "workbuddy";
export const offersDualMode = (name: string): boolean => ["cursor", "workbuddy", "opencode"].includes(vendorKey(name));
export const loginKindForName = (name: string): CredentialKind =>
  vendorKey(name) === "kiro" ? "kiro" : entryForName(name)?.loginKind ?? "static";

/** Available before credentials are entered (notably before a Kiro region exists). */
export function credentialKind(choice: ProviderChoice): CredentialKind {
  const key = choice.selection;
  if (typeof key === "number" || key === "custom") return "static";
  if (offersDualMode(key) && choice.credentialMode === "apiKey") return "static";
  return loginKindForName(key === "openai" ? choice.openaiEntry ?? key : key);
}

/** plan_type projects the dispatch family, not the login channel. All Start
 *  channels and both domestic paid channels dispatch through BigModel. */
export function zcodeRelogin(planType?: string | null) {
  const [family, name] = (planType ?? "").split(" · ");
  const plan = ZCODE_PLANS.find(([id]) => id === name)?.[0];
  const channels = plan === "start" ? ZCODE_FAMILIES
    : family === "zai" ? ZCODE_FAMILIES.filter(([id]) => id === "zai")
    : family === "bigmodel" ? ZCODE_FAMILIES.filter(([id]) => id !== "zai")
    : ZCODE_FAMILIES;
  return { plan, channels };
}

export const kiroEndpoint = (region: string): string => "https://runtime." + region + ".kiro.dev";

function builtinSpec(choice: ProviderChoice): CatalogSpec {
  const brand = CATALOG_VENDORS.find(b => b.key === choice.selection);
  if (!brand) throw new Error("请选择供应商");
  if (brand.key === "kiro") {
    const name = "kiro-" + (choice.kiroApiRegion ?? "");
    const region = kiroRegion(name);
    if (!region) throw new Error("请先导入含有效区域的 Kiro 凭据");
    return spec(name, providerTitle(name), kiroEndpoint(region), "kiro", "bearer", "overseas", "kiro");
  }
  let name = brand.catalogName;
  if (brand.key === "openai") name = choice.openaiEntry ?? name;
  if (hasRegionVariants(brand.key)) {
    if (choice.region !== undefined && !["domestic", "international"].includes(choice.region)) throw new Error("请选择有效区域");
    if (choice.codingPlan && hasCodingPlan(brand.key)) name += "-code";
    if (choice.region === "international") name += "-intl";
  }
  if (brand.key === "zcode") {
    const family = choice.zcodeFamily ?? "zai", plan = choice.zcodePlan ?? "individual";
    if (!ZCODE_FAMILIES.some(([id]) => id === family) || !ZCODE_PLANS.some(([id]) => id === plan))
      throw new Error("请选择有效的 ZCode 渠道和套餐");
    // Paid zai_cn logins dispatch through their linked BigModel account.
    if (plan === "start") name = "zcode-start";
    else if (family !== "zai") name = "zcode-bigmodel-code";
  }
  const target = brand.entries.find(e => e.name === name);
  if (!target) throw new Error("请选择有效入口");
  return target;
}

function customSpec(choice: ProviderChoice): CatalogSpec {
  const name = choice.customName?.trim(), base = choice.customBaseUrl?.trim();
  if (!name || name.includes("/")) throw new Error("自定义供应商名称不能为空或包含 /");
  if (brandForName(name.toLowerCase())) throw new Error("名称与内置供应商冲突，请换一个名称");
  if (!base) throw new Error("请填写供应商地址");
  const protocol = choice.customProtocol, dns = choice.customDns ?? "overseas";
  if (!protocol || !CUSTOM_PROTOCOLS.some(c => c.protocol === protocol)) throw new Error("请选择有效协议");
  if (dns !== "domestic" && dns !== "overseas") throw new Error("请选择有效 DNS");
  return spec(name, name, base, protocol, protocol === "anthropic_messages" ? "x_api_key" : "bearer", dns);
}

const root = (url: string) => url.replace(/\/+$/, "");

/** Resolve from this choice and this bootstrap alone. Never fall back to
 *  another entrance, even when a name or brand happens to match. */
export function resolveProvider(choice: ProviderChoice, providers: readonly Provider[]): { spec: CatalogSpec; existing?: Provider } {
  if (typeof choice.selection === "number") {
    const p = providers.find(row => row.id === choice.selection);
    if (!p || brandForName(p.name)) throw new Error("自定义供应商已变更，请重新选择");
    if (!p.base_url.trim() || (p.dns !== "domestic" && p.dns !== "overseas")) throw new Error("自定义供应商配置无效");
    return { existing: p, spec: spec(p.name, p.name, p.base_url, p.protocol, p.auth_scheme, p.dns) };
  }
  const custom = choice.selection === "custom";
  const target = custom ? customSpec(choice) : builtinSpec(choice);
  const rows = providers.filter(p => p.name === target.name);
  const p = rows[0];
  if (!p) return { spec: target };
  if (custom) throw new Error("已有同名供应商，请从左侧选择或换一个名称");
  if (rows.length !== 1 || root(p.base_url) !== root(target.baseUrl) || p.protocol !== target.protocol
      || p.auth_scheme !== target.authScheme || p.dns !== target.dns) {
    throw new Error("同名供应商与所选入口配置冲突，请先检查供应商设置");
  }
  return { existing: p, spec: p.base_url === target.baseUrl ? target : { ...target, baseUrl: p.base_url } };
}

/** Only a known regional endpoint gets badges. DNS is not a region hint. */
export function variantTags(provider?: Provider): string[] {
  if (!provider || !hasRegionVariants(provider.name)) return [];
  const entry = entryForName(provider.name);
  if (!entry || root(provider.base_url) !== entry.baseUrl) return [];
  const tags = [entry.name.endsWith("-intl") ? "国际" : "国内"];
  if (entry.name.includes("-code")) tags.push("Coding Plan");
  return tags;
}

export function providerBodyFromSpec(s: CatalogSpec) {
  if (!s.baseUrl.trim()) throw new Error("供应商地址不能为空");
  return { name: s.name, protocol: s.protocol, base_url: s.baseUrl, auth_scheme: s.authScheme, dns: s.dns, enabled: true };
}

/** Use the same display identity for suggestions as for the selected entrance. */
export function suggestedLabel(choice: ProviderChoice, providers: readonly Provider[]): string {
  const key = choice.selection;
  if (typeof key === "number") return providers.find(p => p.id === key)?.name ?? "";
  if (key === "custom") return "";
  if (key === "kiro" && !choice.kiroApiRegion) return providerTitle(key);
  return builtinSpec(choice).display;
}
