//! The hardcoded provider catalog: endpoints/protocols almost never change,
//! so they are fixed data here instead of editable UI. kimi/glm additionally
//! offer 区域（国内/国际）× Coding Plan variants ([`resolve`]): the choice is
//! folded into the stored provider `name` (kimi-code-intl 等), so variants
//! coexist as independent provider rows.

use crate::assets::provider_logos;
use cardinal_api::catalog::Dns;

/// How a provider's icon is rendered on cards and the picker.
pub(super) enum ProviderIcon {
    /// SVG logo embedded in the binary (width/height patched to 96px at import
    /// so resvg rasterizes crisply), rendered full-color via `img()`.
    Svg(&'static [u8]),
}

/// One entry of the hardcoded provider catalog. `name` is the value stored in
/// `gateway_providers.name`.
pub(super) struct ProviderSpec {
    pub(super) name: &'static str,
    pub(super) display: &'static str,
    pub(super) base_url: &'static str,
    pub(super) protocol: &'static str,
    pub(super) auth_scheme: &'static str,
    pub(super) dns: Dns,
    pub(super) icon: ProviderIcon,
    /// The account's credential may come from a login that the gateway runs
    /// (the kind says which flow), not only from a pasted API key: the add
    /// form shows the login block instead of the key field, and the stored
    /// row has no key to reveal.
    pub(super) login: Option<AccountLogin>,
}

/// The login flow a vendor's account credential comes from. The gateway owns
/// every flow (it talks to the vendor and writes the key row); the kind
/// decides which admin routes the form calls and what the block shows.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum AccountLogin {
    /// OpenCode Console device flow: a user code plus the console URL that
    /// prefills it; the gateway polls the console on its interval.
    OpencodeDevice,
    /// Cursor's browser login: one URL carrying the challenge, no code; the
    /// gateway polls Cursor every 500 ms.
    CursorBrowser,
    /// WorkBuddy's browser login: one URL carrying the challenge, no code.
    WorkbuddyBrowser,
    /// ChatGPT Codex device flow: a user code typed at OpenAI's device page;
    /// the gateway polls the issuer on its interval.
    OpenaiDevice,
    /// ZCode's server-polled browser login: the gateway opens the session on
    /// `zcode.z.ai`, the operator signs in there, and the family/plan chips
    /// decide which of the three ZCode provider rows the account lands on.
    ZcodeBrowser,
}

/// The login channel a ZCode form uses. `zai_cn` is a separate session but
/// its paid plan lands on the BigModel endpoint.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum ZcodeFamily {
    Zai,
    Bigmodel,
    ZaiCn,
}

impl ZcodeFamily {
    pub(super) const ALL: [Self; 3] = [Self::Zai, Self::Bigmodel, Self::ZaiCn];

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Zai => "Z.ai",
            Self::Bigmodel => "BigModel",
            Self::ZaiCn => "中国区",
        }
    }

    /// The wire value the gateway's `family` field expects.
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Zai => "zai",
            Self::Bigmodel => "bigmodel",
            Self::ZaiCn => "zai_cn",
        }
    }
}

/// The Coding Plan purchased on a ZCode account. `Start` is its own shared
/// endpoint irrespective of the login channel.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum ZcodePlan {
    Individual,
    Team,
    Start,
}

impl ZcodePlan {
    pub(super) const ALL: [Self; 3] = [Self::Individual, Self::Team, Self::Start];

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Individual => "个人",
            Self::Team => "团队",
            Self::Start => "Start",
        }
    }

    /// The wire value the gateway's `plan` field expects.
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Individual => "individual",
            Self::Team => "team",
            Self::Start => "start",
        }
    }
}

/// The provider catalog. Adding a key picks from this list; the provider row
/// is created on demand with exactly these parameters.
pub(super) const PROVIDER_SPECS: &[ProviderSpec] = &[
    ProviderSpec {
        name: "gemini",
        display: "Gemini",
        // Google's native Gemini API: the base is the version root; the relay
        // bakes models/{model}:generateContent into the URL, the probe lists at
        // {base}/models with x-goog-api-key.
        base_url: "https://generativelanguage.googleapis.com/v1beta",
        protocol: "gemini",
        auth_scheme: "x_goog_api_key",
        dns: Dns::Overseas,
        icon: ProviderIcon::Svg(provider_logos::GEMINI),
        login: None,
    },
    ProviderSpec {
        name: "antigravity",
        display: "Antigravity",
        base_url: "https://daily-cloudcode-pa.googleapis.com",
        protocol: "gemini",
        auth_scheme: "bearer",
        dns: Dns::Overseas,
        icon: ProviderIcon::Svg(provider_logos::GEMINI),
        login: None,
    },
    ProviderSpec {
        name: "glm",
        display: "智谱",
        base_url: "https://open.bigmodel.cn/api/paas/v4",
        protocol: "openai_chat",
        auth_scheme: "bearer",
        dns: Dns::Domestic,
        icon: ProviderIcon::Svg(provider_logos::GLM),
        login: None,
    },
    // ZCode account logins. The three rows are keyed by upstream endpoint,
    // not by login channel: family/plan chips below pick among them.
    ZCODE_ZAI_SPEC,
    ZCODE_BIGMODEL_SPEC,
    ZCODE_START_SPEC,
    ProviderSpec {
        name: "anthropic",
        display: "Anthropic",
        base_url: "https://api.anthropic.com",
        protocol: "anthropic_messages",
        auth_scheme: "x_api_key",
        dns: Dns::Overseas,
        icon: ProviderIcon::Svg(provider_logos::ANTHROPIC),
        login: None,
    },
    ProviderSpec {
        name: "openai",
        display: "OpenAI",
        base_url: "https://api.openai.com/v1",
        protocol: "openai_chat",
        auth_scheme: "bearer",
        dns: Dns::Overseas,
        icon: ProviderIcon::Svg(provider_logos::OPENAI),
        login: None,
    },
    ProviderSpec {
        name: "openai-codex",
        display: "ChatGPT Codex",
        // The ChatGPT subscription backend: the base is the backend root; the
        // gateway appends /codex/responses and speaks the Responses dialect.
        // Streaming requests only.
        base_url: "https://chatgpt.com/backend-api",
        protocol: "openai_responses",
        auth_scheme: "bearer",
        dns: Dns::Overseas,
        icon: ProviderIcon::Svg(provider_logos::OPENAI),
        login: Some(AccountLogin::OpenaiDevice),
    },
    ProviderSpec {
        name: "deepseek",
        display: "DeepSeek",
        base_url: "https://api.deepseek.com",
        protocol: "openai_chat",
        auth_scheme: "bearer",
        dns: Dns::Domestic,
        icon: ProviderIcon::Svg(provider_logos::DEEPSEEK),
        login: None,
    },
    ProviderSpec {
        name: "kimi",
        display: "Kimi",
        // Host root, not a full endpoint: the capability table appends
        // /v1/chat/completions, /anthropic/v1/messages, /v1/responses.
        base_url: "https://api.moonshot.cn",
        protocol: "openai_chat",
        auth_scheme: "bearer",
        dns: Dns::Domestic,
        icon: ProviderIcon::Svg(provider_logos::KIMI),
        login: None,
    },
    ProviderSpec {
        name: "opencode-go",
        display: "OpenCode Go",
        // OpenCode's subscription relay for open coding models: the gateway
        // root — the capability table
        // appends /v1/chat/completions, /v1/messages, /v1/responses, and the
        // relay adds OpenCode's mandatory x-opencode-session header family for
        // opencode.ai upstreams itself.
        base_url: "https://opencode.ai/zen/go",
        protocol: "openai_chat",
        auth_scheme: "bearer",
        dns: Dns::Overseas,
        icon: ProviderIcon::Svg(provider_logos::OPENCODE),
        // A vendor whose credential is an account, not a key: the add form
        // logs in through OpenCode's console instead of asking for one.
        login: Some(AccountLogin::OpencodeDevice),
    },
    ProviderSpec {
        name: "commandcode",
        display: "Command Code",
        // Command Code's Provider API: the /provider root — the capability
        // table appends
        // /v1/chat/completions, /v1/messages, /v1/responses. Its model list is
        // per-model about which endpoint a model answers on (Claude models
        // /messages alone, the rest chat/responses), like opencode.
        base_url: "https://api.commandcode.ai/provider",
        protocol: "openai_chat",
        auth_scheme: "bearer",
        dns: Dns::Overseas,
        icon: ProviderIcon::Svg(provider_logos::COMMANDCODE),
        login: None,
    },
    // ---- Retrieval (embeddings) providers ----
    // A retrieval row is passthrough-only: the client calls /v1/embeddings and
    // the capability table appends `embeddings` to the version root below.
    ProviderSpec {
        name: "openai-embed",
        display: "OpenAI 向量",
        // A separate row from chat's: a provider row carries ONE protocol, and
        // the relay selects the capability by the client's protocol.
        base_url: "https://api.openai.com/v1",
        protocol: "openai_embeddings",
        auth_scheme: "bearer",
        dns: Dns::Overseas,
        icon: ProviderIcon::Svg(provider_logos::OPENAI),
        login: None,
    },
    ProviderSpec {
        name: "cursor",
        display: "Cursor",
        // Cursor's private agent protocol: the backend origin is fixed in the
        // gateway (the row's base_url is recorded, not consulted). The
        // credential is normally a browser login; an API key from the Cursor
        // dashboard is the alternative (the gateway exchanges it for a
        // bearer).
        base_url: "https://api2.cursor.sh",
        protocol: "cursor",
        auth_scheme: "bearer",
        dns: Dns::Overseas,
        icon: ProviderIcon::Svg(provider_logos::CURSOR),
        login: Some(AccountLogin::CursorBrowser),
    },
    ProviderSpec {
        name: "workbuddy",
        display: "WorkBuddy",
        base_url: "https://copilot.tencent.com",
        protocol: "openai_chat",
        auth_scheme: "bearer",
        dns: Dns::Domestic,
        icon: ProviderIcon::Svg(provider_logos::WORKBUDDY),
        login: Some(AccountLogin::WorkbuddyBrowser),
    },
    ProviderSpec {
        name: "kiro",
        display: "Kiro",
        // Kiro's runtime host is derived from the selected account's
        // api_region; the import form deliberately does not expose an endpoint
        // field and the write flow supplies the derived URL.
        base_url: "",
        protocol: "kiro",
        auth_scheme: "bearer",
        dns: Dns::Overseas,
        icon: ProviderIcon::Svg(provider_logos::KIRO),
        login: None,
    },
];

/// The three ZCode provider rows. Their names and endpoints are the ones the
/// gateway's catalog seeds; the GUI never derives a fourth combination.
const ZCODE_ZAI_SPEC: ProviderSpec = ProviderSpec {
    name: "zcode-zai-code",
    display: "ZCode · Z.ai",
    base_url: "https://api.z.ai/api/anthropic",
    protocol: "anthropic_messages",
    auth_scheme: "bearer",
    dns: Dns::Overseas,
    icon: ProviderIcon::Svg(provider_logos::GLM),
    login: Some(AccountLogin::ZcodeBrowser),
};
const ZCODE_BIGMODEL_SPEC: ProviderSpec = ProviderSpec {
    name: "zcode-bigmodel-code",
    display: "ZCode · BigModel",
    base_url: "https://open.bigmodel.cn/api/anthropic",
    protocol: "anthropic_messages",
    auth_scheme: "bearer",
    dns: Dns::Domestic,
    icon: ProviderIcon::Svg(provider_logos::GLM),
    login: Some(AccountLogin::ZcodeBrowser),
};
const ZCODE_START_SPEC: ProviderSpec = ProviderSpec {
    name: "zcode-start",
    display: "ZCode · Start",
    base_url: "https://zcode.z.ai/api/v1/zcode-plan/anthropic",
    protocol: "anthropic_messages",
    auth_scheme: "bearer",
    dns: Dns::Overseas,
    icon: ProviderIcon::Svg(provider_logos::GLM),
    login: Some(AccountLogin::ZcodeBrowser),
};

/// The endpoint a (channel, plan) choice lands on. `zai_cn` paid accounts use
/// their linked BigModel account; every Start login shares the Start row.
#[must_use]
pub(super) const fn zcode_provider(family: ZcodeFamily, plan: ZcodePlan) -> &'static ProviderSpec {
    match (plan, family) {
        (ZcodePlan::Start, _) => &ZCODE_START_SPEC,
        (_, ZcodeFamily::Zai) => &ZCODE_ZAI_SPEC,
        (_, ZcodeFamily::Bigmodel | ZcodeFamily::ZaiCn) => &ZCODE_BIGMODEL_SPEC,
    }
}

/// The channel/plan a catalog row was opened with, so switching a picker
/// entry pre-selects its own chips.
#[must_use]
pub(super) fn zcode_choice(spec: &ProviderSpec) -> Option<(ZcodeFamily, ZcodePlan)> {
    match spec.name {
        "zcode-zai-code" => Some((ZcodeFamily::Zai, ZcodePlan::Individual)),
        "zcode-bigmodel-code" => Some((ZcodeFamily::Bigmodel, ZcodePlan::Individual)),
        "zcode-start" => Some((ZcodeFamily::Zai, ZcodePlan::Start)),
        _ => None,
    }
}

/// One wire protocol a custom provider may speak. `protocol` is the value
/// stored in `gateway_providers.protocol`; `base_url_placeholder` shows the
/// root shape the gateway expects (it appends the protocol's leaf paths).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct ProtocolChoice {
    pub(super) protocol: &'static str,
    pub(super) display: &'static str,
    pub(super) base_url_placeholder: &'static str,
}

/// Protocols offered for custom providers. Kiro is absent: its rows come
/// only from the OIDC JSON import. Gemini is absent: the gateway serves the
/// gemini protocol only under the `gemini` vendor name.
pub(super) const PROTOCOL_CHOICES: &[ProtocolChoice] = &[
    ProtocolChoice {
        protocol: "openai_chat",
        display: "OpenAI Chat",
        base_url_placeholder: "https://host/v1",
    },
    ProtocolChoice {
        protocol: "openai_responses",
        display: "OpenAI Responses",
        base_url_placeholder: "https://host/v1",
    },
    ProtocolChoice {
        protocol: "anthropic_messages",
        display: "Anthropic Messages",
        base_url_placeholder: "https://host",
    },
    ProtocolChoice {
        protocol: "openai_embeddings",
        display: "OpenAI Embeddings",
        base_url_placeholder: "https://host/v1",
    },
];

/// The custom-provider choice for a stored protocol value, if it is one of
/// the offered protocols.
pub(super) fn protocol_choice(protocol: &str) -> Option<ProtocolChoice> {
    PROTOCOL_CHOICES
        .iter()
        .find(|choice| choice.protocol == protocol)
        .copied()
}

/// A provider row is custom when no catalog entry claims its name and it is
/// not a Kiro import (derived, never stored: the name is the only source).
pub(super) fn is_custom(provider_name: &str, protocol: &str) -> bool {
    spec_for(provider_name).is_none() && protocol != "kiro"
}

/// Look up the catalog entry for a stored provider name: an exact match
/// first ("opencode-go" is a full entry, not vendor + variant), then the
/// first '-'-separated segment — variants (kimi-code-intl, glm-code, …)
/// resolve to their vendor's entry (icon).
pub(super) fn spec_for(provider_name: &str) -> Option<&'static ProviderSpec> {
    PROVIDER_SPECS
        .iter()
        .find(|spec| spec.name == provider_name)
        .or_else(|| {
            let vendor = provider_name.split('-').next().unwrap_or(provider_name);
            PROVIDER_SPECS.iter().find(|spec| spec.name == vendor)
        })
}

/// Brand logo fallback for provider rows whose catalog entry is not available
/// (for example, rows created by an older gateway).
pub(super) fn imported_logo(provider_name: &str) -> Option<&'static [u8]> {
    match provider_name.split('-').next().unwrap_or(provider_name) {
        "kiro" => Some(provider_logos::KIRO),
        "workbuddy" => Some(provider_logos::WORKBUDDY),
        _ => None,
    }
}

/// Kiro runtime endpoint for one validated account region.
pub(super) fn kiro_endpoint(region: &str) -> String {
    format!("https://runtime.{region}.kiro.dev")
}

/// Provider region: picks the base_url host for vendors with regional
/// endpoints (kimi/glm). Vendors without a variant table ignore it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Region {
    Domestic,
    International,
}

impl Region {
    pub(super) const ALL: [Region; 2] = [Region::Domestic, Region::International];

    pub(super) fn label(self) -> &'static str {
        match self {
            Region::Domestic => "国内",
            Region::International => "国际",
        }
    }
}

/// (name, base_url, DNS region) for one vendor's region × Coding Plan combination;
/// indexed `[coding_plan][region]`.
type CodingPlanTable = [[(&'static str, &'static str, Dns); 2]; 2];

/// (name, base_url, DNS region) for one vendor's regional endpoints.
type RegionTable = [(&'static str, &'static str, Dns); 2];

pub(super) enum VariantTable {
    CodingPlan(&'static CodingPlanTable),
    Region(&'static RegionTable),
}

/// kimi：月之暗面平台（host 根，能力路径由网关拼接）与 Kimi Code（base 即版本根）。
const KIMI_VARIANTS: CodingPlanTable = [
    [
        ("kimi", "https://api.moonshot.cn", Dns::Domestic),
        ("kimi-intl", "https://api.moonshot.ai", Dns::Overseas),
    ],
    [
        ("kimi-code", "https://api.kimi.com/coding/v1", Dns::Domestic),
        (
            "kimi-code-intl",
            "https://api.kimi.ai/coding/v1",
            Dns::Overseas,
        ),
    ],
];

/// glm：标准版与 Coding Plan（`/api/coding/paas/v4`），国内/国际各一套。
const GLM_VARIANTS: CodingPlanTable = [
    [
        ("glm", "https://open.bigmodel.cn/api/paas/v4", Dns::Domestic),
        ("glm-intl", "https://api.z.ai/api/paas/v4", Dns::Overseas),
    ],
    [
        (
            "glm-code",
            "https://open.bigmodel.cn/api/coding/paas/v4",
            Dns::Domestic,
        ),
        (
            "glm-code-intl",
            "https://api.z.ai/api/coding/paas/v4",
            Dns::Overseas,
        ),
    ],
];

/// WorkBuddy's domestic and international endpoints have no Coding Plan
/// dimension, so the authoritative region rows are stored only once.
const WORKBUDDY_REGIONS: RegionTable = [
    ("workbuddy", "https://copilot.tencent.com", Dns::Domestic),
    ("workbuddy-intl", "https://www.workbuddy.ai", Dns::Overseas),
];
const WORKBUDDY_VARIANTS: VariantTable = VariantTable::Region(&WORKBUDDY_REGIONS);

/// The region × Coding Plan variant table of a catalog spec, when the vendor
/// has one.
pub(super) fn variants_of(spec: &ProviderSpec) -> Option<&'static VariantTable> {
    match spec.name {
        "kimi" => Some(&VariantTable::CodingPlan(&KIMI_VARIANTS)),
        "glm" => Some(&VariantTable::CodingPlan(&GLM_VARIANTS)),
        "workbuddy" => Some(&WORKBUDDY_VARIANTS),
        _ => None,
    }
}

/// Inverse of [`resolve`]: parse a stored provider row (name folded by
/// `provider_kind`: "glm-code-intl" → vendor glm) back into its (region,
/// coding_plan) — for pre-filling the variant chips when editing an existing
/// provider's endpoint. `None` when the vendor has no variant table (or the
/// name/base_url pair is not a catalog variant); callers then simply hide the
/// chips.
pub(super) fn variant_of_row(name: &str, base_url: &str) -> Option<(Region, bool)> {
    let vendor = name.split('-').next().unwrap_or(name);
    let table = match vendor {
        "kimi" => &VariantTable::CodingPlan(&KIMI_VARIANTS),
        "glm" => &VariantTable::CodingPlan(&GLM_VARIANTS),
        "workbuddy" => &WORKBUDDY_VARIANTS,
        _ => return None,
    };
    let base = base_url.trim_end_matches('/');
    match table {
        VariantTable::CodingPlan(table) => {
            for (coding_index, row) in table.iter().enumerate() {
                for (region_index, (variant_name, variant_url, _)) in row.iter().enumerate() {
                    if *variant_name == name && *variant_url == base {
                        return Some((Region::ALL[region_index], coding_index == 1));
                    }
                }
            }
        }
        VariantTable::Region(table) => {
            for (region_index, (variant_name, variant_url, _)) in table.iter().enumerate() {
                if *variant_name == name && *variant_url == base {
                    return Some((Region::ALL[region_index], false));
                }
            }
        }
    }
    None
}

/// Resolve the catalog spec + 区域/Coding Plan choice into the stored
/// (name, base_url, DNS region). Vendors without a variant table keep the
/// catalog entry (region/plan are not rendered for them).
pub(super) fn resolve(
    spec: &'static ProviderSpec,
    region: Region,
    coding_plan: bool,
) -> (&'static str, &'static str, Dns) {
    match variants_of(spec) {
        Some(VariantTable::CodingPlan(table)) => table[coding_plan as usize][region as usize],
        Some(VariantTable::Region(table)) => table[region as usize],
        None => (spec.name, spec.base_url, spec.dns),
    }
}
