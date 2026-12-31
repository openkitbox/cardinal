//! Per-candidate upstream body preparation and conversion-loss gate.

#[cfg(test)]
mod translation_alloc;

use super::ProtocolId;
use super::dialects::{ChatFixups, fill_missing_reasoning, join_split_tool_call_turns};

use super::prompt_cache;
use crate::capabilities;
use crate::protocol::{self, ProtocolError, TargetView};
use crate::translation;
use crate::translation::effort_dial::EffortDial;
use crate::translation::ir::Effort;
use serde_json::Value;
use std::collections::HashSet;

/// Tracing target for effort-clamp decisions (one debug line per clamped attempt).
pub(super) const EFFORT_TARGET: &str = "cardinal::relay::effort";

/// Candidate-specific wire adjustments for the translation path.
#[derive(Clone, Copy)]
pub(super) struct WireTweaks<'a> {
    /// Optional fields the upstream is known to refuse.
    pub(super) skip: &'a [&'a str],
    /// Vendor Chat-body adaptations.
    pub(super) fixups: ChatFixups,
    /// The target model's supported effort levels; `None` = unconstrained.
    pub(super) supported_efforts: Option<&'a [Effort]>,
    /// 路由层固定 effort 档位;`None` = legacy(快照 clamp)。
    pub(super) route_efforts: Option<&'a [Effort]>,
    /// 当前候选的 effort 方言。
    pub(super) dial: EffortDial,
    /// Chat wire dialect for vendor-specific passthrough and translation.
    pub(super) chat_dialect: protocol::openai_chat::ChatDialect,
    /// Kiro only: the KAS body's `profileArn` — the live bundle's account
    /// identity, resolved by the token manager before preparing (a refresh may
    /// have rotated it). `None` for every other target, and also when this
    /// login carried no profile.
    pub(super) kiro_profile_arn: Option<&'a str>,
    /// Kiro only: digest the translated prompt for the simulated cache.
    pub(super) prompt_scope: Option<prompt_cache::Scope<'a>>,
    /// Cursor only: ask for Max Mode (set on the one retry after Cursor said
    /// the model requires it).
    pub(super) cursor_max_mode: bool,
}

pub(super) fn chat_dialect(
    provider_name: &str,
    target_model: &str,
    body: &Value,
    workbuddy: bool,
    upstream: ProtocolId,
    effort: &Value,
) -> protocol::openai_chat::ChatDialect {
    if workbuddy && upstream == ProtocolId::OpenAiChat {
        protocol::openai_chat::ChatDialect::WORKBUDDY
    } else if upstream == ProtocolId::OpenAiChat {
        // OpenAI's sampling decision reads only reasoning_effort. It must see
        // the normalized off marker, even when that field will be skipped.
        let effective = if effort.get("reasoning_effort").is_some() {
            effort
        } else {
            body
        };
        capabilities::openai::chat_dialect(provider_name, target_model, effective)
    } else {
        protocol::openai_chat::ChatDialect::NATIVE
    }
}

/// One prepared upstream body.
pub(super) struct PreparedBody {
    pub(super) prepared: protocol::Prepared,
    /// Kiro only: the prompt's prefix digest, when a cache scope was given.
    pub(super) prompt_prefix: Option<prompt_cache::Prefix>,
}

/// The client body's IR, translated at most once per dispatch.
///
/// The client body never changes during a dispatch and `to_ir` is a pure
/// function of it, so every translated preparation (each candidate, each
/// optional-field strip round, the Kiro 401 re-prepare) reads the same IR. The
/// slot stays empty on a passthrough-only dispatch. A translation error is
/// kept too: the same body fails the same way for every candidate.
#[derive(Default)]
pub(super) struct ConversionLossSink {
    seen: HashSet<(&'static str, ProtocolId, ProtocolId, &'static str)>,
}

impl ConversionLossSink {
    fn record(
        &mut self,
        stage: &'static str,
        source: ProtocolId,
        target: ProtocolId,
        label: &'static str,
    ) {
        if self.seen.insert((stage, source, target, label)) {
            tracing::warn!(
                stage,
                source = source.as_str(),
                target = target.as_str(),
                label,
                "translated request field dropped"
            );
        }
    }
}

#[derive(Default)]
pub(super) struct ClientIr {
    value: Option<Result<(translation::ir::IrRequest, Vec<&'static str>), ProtocolError>>,
    losses: ConversionLossSink,
    /// A loss the source dialect itself recorded while parsing. It applies to
    /// every translated candidate and survives IR caching.
    critical: bool,
}

impl ClientIr {
    /// The IR of `body`, translated with `dialect` on first use.
    fn get_or_translate(
        &mut self,
        dialect: &translation::Dialect,
        body: &Value,
        source: ProtocolId,
        target: ProtocolId,
    ) -> Result<&mut translation::ir::IrRequest, ProtocolError> {
        let slot = self
            .value
            .get_or_insert_with(|| (dialect.to_ir)(body, translation::ir::NO_DECLARED_LIMIT));
        if let Ok((_, labels)) = slot {
            for &label in labels.iter() {
                self.losses.record("request", source, target, label);
                self.critical |= translation::is_critical_loss(label);
            }
        }
        match slot {
            Ok((ir, _)) => Ok(ir),
            Err(error) => Err(*error),
        }
    }

    fn record_emitter_losses(
        &mut self,
        source: ProtocolId,
        target: ProtocolId,
        labels: &[&'static str],
    ) -> bool {
        let mut critical = false;
        for &label in labels {
            self.losses.record("emit", source, target, label);
            critical |= translation::is_critical_loss(label);
        }
        critical
    }
}

/// Request preparation for the translation path: source to_ir → target from_ir → target prepare.
/// The source IR comes from `client_ir` (translated once per dispatch); the
/// per-candidate effort clamp is applied for this preparation only and undone
/// before returning, so the next candidate starts from the client's own level.
/// `skip` passes through to the target kernel (learned refusals, vendor fixups).
/// `fixups` are the vendor Chat-body adaptations (see [`ChatFixups`]).
/// With a `prompt_scope`, the IR prompt's prefix digest comes back too.
pub(super) fn prepare_translated(
    source_body: &Value,
    client_ir: &mut ClientIr,
    source: ProtocolId,
    upstream: ProtocolId,
    target: &TargetView<'_>,
    stream: bool,
    tweaks: WireTweaks<'_>,
) -> Result<PreparedBody, ProtocolError> {
    let source_dialect = translation::dialect(source)?;
    let upstream_dialect = translation::dialect(upstream)?;
    let ir = client_ir.get_or_translate(&source_dialect, source_body, source, upstream)?;
    let client_effort = ir.effort;
    // 与 passthrough 同一套归一:路由列表(已配置)或 legacy 快照 → 方言
    // 可接受集。显式 off 不在此 clamp——它在下方按厂商标记注入。
    if let Some(effort) = ir.effort {
        let effort_target = translation::effort_clamp::EffortTarget {
            route: tweaks.route_efforts,
            snapshot: tweaks.supported_efforts.unwrap_or(&[]),
            // IR 路径无原始字符串,修复值用不到;占位即可。
            default: Effort::Medium,
            dial: tweaks.dial,
        };
        let resolved = translation::effort_clamp::resolve_level(effort, &effort_target);
        if resolved != effort {
            tracing::debug!(
                target: EFFORT_TARGET,
                model = target.upstream_model,
                from = ?effort,
                to = ?resolved,
                "effort clamped to upstream model support"
            );
            ir.effort = Some(resolved);
        }
    }
    // Emit and digest against the clamped IR, then undo the clamp (it belongs
    // to this candidate only) before any early return.
    let emitted = (upstream_dialect.from_ir)(ir, target.upstream_model).map(|(value, dropped)| {
        let prompt_prefix = tweaks
            .prompt_scope
            .map(|scope| prompt_cache::Prefix::of(scope, ir));
        (value, prompt_prefix, dropped)
    });
    let effort_off = matches!(ir.effort, Some(Effort::None));
    ir.effort = client_effort;
    let (mut upstream_value, prompt_prefix, dropped) = emitted?;
    // Record every note before gating: a rejected candidate still contributes
    // its warnings, and another candidate may still serve the request.
    let emitter_critical = client_ir.record_emitter_losses(source, upstream, &dropped);
    if client_ir.critical || emitter_critical {
        return Err(ProtocolError::TranslationLossUnrepresentable);
    }
    // Chat 发射器对显式 off 省略字段;按厂商方言注入 off 标记,让"关思考"
    // 在翻译路径真正生效(纯思考模型由方言降级为最低档)。
    if upstream == ProtocolId::OpenAiChat && effort_off {
        upstream_value["reasoning_effort"] =
            Value::String(translation::effort_clamp::off_wire_name(tweaks.dial).to_owned());
    }
    // Same for a Responses upstream, where the dial lives under `reasoning`;
    // `from_ir` already wrote `summary` when it wrote an effort, and an off
    // request carries neither, so the nested object is created here.
    if upstream == ProtocolId::OpenAiResponses && effort_off {
        upstream_value["reasoning"] = serde_json::json!({
            "effort": translation::effort_clamp::off_wire_name(tweaks.dial),
        });
    }
    // The rebuilt tree is already owned, so the DeepSeek dialect edits land in
    // place: a calling assistant turn must be followed straight away by its
    // tool results, and a partially-reasoning history still needs the gaps
    // backfilled (the emitter only writes `reasoning_content` for turns whose
    // IR carried thinking). The GLM image strip needs nothing here — it rides
    // the wire render below.
    if tweaks.fixups.deepseek_dialect {
        join_split_tool_call_turns(&mut upstream_value);
        fill_missing_reasoning(&mut upstream_value);
    }
    if upstream == ProtocolId::Kiro {
        // A KAS request body has no `stream` field at all: whether the client
        // asked to stream is cardinal's reading of the AWS event-stream
        // response, not a request knob. Injecting the Chat field here would
        // hand KAS a body shape it never sends.
        if let Some(profile_arn) = tweaks.kiro_profile_arn {
            // The candidate's own login is the only profile identity — there is
            // no provider-level cache to read (two keys of one provider are two
            // accounts).
            upstream_value["profileArn"] = Value::String(profile_arn.to_owned());
        }
        if upstream_value.get("stream").is_some() {
            return Err(ProtocolError::InvalidRequest);
        }
    } else if upstream == ProtocolId::Cursor {
        // A Cursor Run is always a stream on the wire (the relay aggregates
        // for a non-streaming client), so the Chat `stream` field is never
        // injected; the Max Mode flag is the only per-attempt knob.
        //
        // This is Max Mode's only writer: the retry loop decides to ask for
        // it when Cursor refuses a model without it, `from_ir` leaves the
        // field out of the staged body, and the kernel's `unwrap_or(false)`
        // reads that absence as off, so the default needs no writing.
        if tweaks.cursor_max_mode {
            upstream_value["max_mode"] = Value::Bool(true);
        }
    } else if stream {
        // The IR has no stream concept, so `from_ir` never emits it; the client
        // asked for a stream, and both kernels whitelist the field — inject it
        // here or the upstream answers with one non-streaming JSON blob.
        upstream_value["stream"] = Value::Bool(true);
    }
    protocol::prepare(
        upstream,
        &upstream_value,
        target,
        stream,
        tweaks.skip,
        tweaks.fixups.strip_glm_images,
        tweaks.chat_dialect,
    )
    .map(|prepared| PreparedBody {
        prepared,
        prompt_prefix,
    })
}
