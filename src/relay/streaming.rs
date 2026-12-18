//! Streaming relay pump: the pre-commit hold and the frame loop.
//!
//! Transport mechanics only — frames arrive from a `StreamReader`, buffer behind
//! the commit hold (an upstream that dies before the commit point can still be
//! failed over invisibly), then flush to the client as SSE byte chunks. No
//! vendor or dialect knowledge lives here (see [`super::dialects`]).

use std::ops::ControlFlow;

use tokio_util::sync::CancellationToken;

use crate::protocol::openai_responses::ResponsesFailureDiagnostic;
use crate::protocol::sse::RawFrame;
use crate::protocol::wire::WireFrame;
use crate::protocol::{self, ProtocolId, Terminal};

use crate::activity::ActivitySink;
use crate::body_log::CapturedBody;
use crate::translation;
use crate::upstream::transport::{self, StreamReader};

use super::dispatcher::SlotGuard;
use super::payload::{PAYLOAD_TARGET, truncate_payload};
use super::prompt_cache::{self, PendingRead};

/// Client-facing stream: the pump's frame channel, nothing more.
///
/// It deliberately does not own the account-level slot: the HTTP server drops
/// this stream the moment the client disconnects, while the upstream request
/// may still be running (see [`OnClientGone::DrainUsage`]). The slot lives in
/// the pump task instead, so its lifetime is the upstream request's, not the
/// client's response body.
pub struct StreamFrames {
    frames: tokio::sync::mpsc::Receiver<Result<bytes::Bytes, std::io::Error>>,
}

impl StreamFrames {
    pub fn new(frames: tokio::sync::mpsc::Receiver<Result<bytes::Bytes, std::io::Error>>) -> Self {
        Self { frames }
    }
}

impl futures::Stream for StreamFrames {
    type Item = Result<bytes::Bytes, std::io::Error>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.frames.poll_recv(cx)
    }
}

/// Relay result: non-streaming JSON or streaming SSE.
pub(super) enum RelayOutcome {
    /// Non-streaming: JSON bytes to return plus observation.
    Json {
        status: u16,
        body: Vec<u8>,
        observed: protocol::ObservedResponse,
    },
    /// Streaming: the upstream 200 response is ready; the handler takes over streaming from here.
    Stream {
        status: u16,
        reader: Box<StreamReader>,
        /// Passthrough observer (same protocol) or translation synthesizer (cross-protocol).
        pump: StreamPump,
        /// Cursor only: what the settlement needs to reconcile the usage of
        /// a Run that reported none inline.
        cursor: Option<CursorHandle>,
    },
}

/// A Cursor Run's settlement handle: the Run's report (delivered once the Run
/// closes), the bearer it ran under (the dashboard is read as that account)
/// and the process's reconciler. Carried from the attempt to the settlement
/// task so the ledger row of a Run that carried no usage inline can take the
/// dashboard's count.
pub(super) struct CursorHandle {
    pub(super) report: tokio::sync::oneshot::Receiver<crate::upstream::cursor_run::RunReport>,
    pub(super) bearer: std::sync::Arc<crate::upstream::cursor_tokens::CursorBearer>,
    pub(super) usage: std::sync::Arc<crate::upstream::CursorUsage>,
    pub(super) key_id: i64,
    pub(super) dns: crate::upstream::Dns,
}

impl CursorHandle {
    /// The Run's usage: what it reported inline (`#14` when the turn ended
    /// with counters),
    /// else the dashboard's count when it shows in time, else the reference's
    /// estimate from the Run's sizes. `None` only when the Run's driver died
    /// without a report.
    pub(super) async fn settle(self) -> Option<crate::protocol::usage::UsageCounts> {
        use crate::upstream::cursor_usage::{self, Resolved};
        // The report follows the last frame by microseconds; the bound only
        // guards a driver that never got to send it.
        let report = tokio::time::timeout(std::time::Duration::from_secs(10), self.report)
            .await
            .ok()?
            .ok()?;
        if let Some(usage) = report.inline_usage {
            return Some(usage);
        }
        let resolved = self
            .usage
            .resolve(
                self.key_id,
                &self.bearer,
                &report.conversation_id,
                report.started_at,
                self.dns,
            )
            .await;
        Some(match resolved {
            Resolved::Dashboard(counts) => counts,
            Resolved::Missing | Resolved::Unreadable => {
                tracing::debug!(
                    key_id = self.key_id,
                    conversation_id = %report.conversation_id,
                    verdict = ?resolved,
                    "Cursor dashboard gave no count for the Run; estimating"
                );
                cursor_usage::estimate(report.prompt_chars, report.output_chars)
            }
        })
    }
}

/// What one attempt settled into before post-processing. Unlike
/// [`RelayOutcome`], a stream appears here only after the pump's hold
/// committed (the 200 headers alone no longer count as success).
pub(super) enum AttemptSuccess {
    /// Non-streaming success (see [`RelayOutcome::Json`]).
    Json {
        status: u16,
        body: Vec<u8>,
        observed: protocol::ObservedResponse,
    },
    /// Committed streaming success: the client is receiving frames; the usage
    /// rides in when the pump ends.
    Stream {
        status: u16,
        frames: tokio::sync::mpsc::Receiver<Result<bytes::Bytes, std::io::Error>>,
        usage_rx: tokio::sync::oneshot::Receiver<StreamOutcome>,
        /// Cursor only: the settlement's reconciliation handle.
        cursor: Option<CursorHandle>,
    },
}

/// Streaming relay pump.
pub(super) enum StreamPump {
    /// Same-protocol passthrough: forward upstream frames verbatim, observing usage on the side.
    PassThrough {
        decoder: protocol::Decoder,
        /// Cloud Code wraps every Gemini SSE data payload in `response`.
        cloudcode: bool,
    },
    /// Cross-protocol translation: synthesize upstream events into source-protocol SSE frames.
    Translated {
        upstream: ProtocolId,
        translator: translation::stream::StreamTranslator,
        /// The served model's declared context window, handed to the upstream
        /// decoder (Kiro derives prompt tokens from it).
        context_window: Option<u64>,
        /// Kiro only: the simulated cache read, settled when the stream reaches
        /// its terminal; the hit then applies wherever the decoder's usage
        /// leaves the pump (client frames and the ledger). A stream that
        /// fails first drops it unsettled.
        cache_read: Option<PendingRead>,
        /// Cloud Code wraps every Gemini SSE data payload in `response`.
        cloudcode: bool,
    },
}

/// The pump's one-shot verdict to the dispatcher, sent exactly once per
/// streaming attempt (a dropped channel means the pump panicked and reads as
/// `Aborted`).
pub(super) enum HoldSignal {
    /// The commit point passed: the buffered frames flush right after this
    /// signal and the client receives the stream. The attempt is locked in —
    /// no more failover. Signaled before the flush: the frame channel is not
    /// drained until the dispatcher sees this, so flushing first would
    /// deadlock past 32 buffered frames (see [`commit_hold`]).
    Committed,
    /// The upstream died before the commit point: nothing reached the client,
    /// so the attempt may fail over invisibly.
    Aborted,
    /// The upstream emitted a terminal failure before the commit point. It must
    /// not fail over as an indistinguishable stream death or become success.
    UpstreamTerminal {
        terminal: Terminal,
        diagnostic: Option<ResponsesFailureDiagnostic>,
    },
    /// The client disconnected while the pump was still holding: stop the
    /// dispatch, blame nobody. Defensive and practically unreachable: the
    /// frame channel's receiver is only dropped after the dispatcher sees a
    /// signal, so its sends can never fail while the hold stands.
    ClientGone,
}

impl HoldSignal {
    fn upstream_terminal(terminal: Terminal, decoder: &protocol::Decoder) -> Self {
        Self::UpstreamTerminal {
            terminal,
            diagnostic: decoder.responses_failure_diagnostic(),
        }
    }
}

/// Pre-commit buffer cap: past it the hold commits with what it has (memory
/// safety outranks failover coverage).
const HOLD_MAX_BYTES: usize = 1024 * 1024;
/// Pre-commit wait cap: past it the hold commits with what it has (a slow
/// upstream is not a dead one). The request deadline bounds the hold window
/// from above — the reader never outlives the request budget.
const HOLD_MAX_WAIT: std::time::Duration = std::time::Duration::from_secs(15);
/// How long the pump waits for the upstream to close after its terminal
/// event. KAS sends its usage tail (`contextUsageEvent`, `meteringEvent`)
/// after `metadataEvent`, so the pump cannot stop at the terminal; the bound
/// keeps an upstream that holds its socket open from stalling the close.
const TAIL_DRAIN: std::time::Duration = std::time::Duration::from_secs(2);

/// Streaming hold: client frames are buffered until the
/// response provably commits — first content, a terminal frame, a full
/// buffer, or the wait cap — so an upstream that dies before the commit point
/// can be failed over without the client ever seeing a byte.
struct HoldState {
    buf: Vec<RawFrame>,
    bytes: usize,
    started: std::time::Instant,
    max_bytes: usize,
    max_wait: std::time::Duration,
}

impl HoldState {
    fn new() -> Self {
        Self::with_limits(HOLD_MAX_BYTES, HOLD_MAX_WAIT)
    }

    /// Explicit limits — the test hook for the cap/timeout commit paths.
    fn with_limits(max_bytes: usize, max_wait: std::time::Duration) -> Self {
        Self {
            buf: Vec::new(),
            bytes: 0,
            started: std::time::Instant::now(),
            max_bytes,
            max_wait,
        }
    }

    /// Buffer one client frame. Takes ownership: the caller is done with it,
    /// and a clone would re-allocate the `event`/`id` strings.
    fn push(&mut self, frame: RawFrame) {
        self.bytes += frame.data.len() + frame.event.as_deref().map_or(0, str::len);
        self.buf.push(frame);
    }

    /// Remaining pre-commit read wait (zero once the window expired).
    fn remaining(&self) -> std::time::Duration {
        self.max_wait.saturating_sub(self.started.elapsed())
    }

    /// Commit test after buffering: real content or a terminal frame commits
    /// the response (an empty response is a legal response and must be
    /// delivered); a full buffer commits degenerately. `content`/`terminal`
    /// come from the protocol decoder or the translated event stream — the
    /// relay never sniffs bytes.
    fn commits(&self, content: bool, terminal: bool) -> bool {
        content || terminal || self.bytes >= self.max_bytes
    }

    /// EOF-while-holding test: only a Completed stream is delivered (possibly
    /// empty); anything else means the upstream died before producing a
    /// response — abort for failover.
    fn delivers(finish: protocol::Terminal) -> bool {
        matches!(finish, protocol::Terminal::Completed)
    }
    /// A stream that never saw its terminal event has an interrupted EOF;
    /// every observed verdict is preserved for the translated close.
    fn eof_verdict(verdict: protocol::Terminal, terminal_seen: bool) -> (protocol::Terminal, bool) {
        if terminal_seen {
            (verdict, false)
        } else {
            (protocol::Terminal::Incomplete, true)
        }
    }
}

fn explicit_non_success_terminal(verdict: protocol::Terminal) -> bool {
    matches!(
        verdict,
        protocol::Terminal::Incomplete | protocol::Terminal::Failed | protocol::Terminal::Cancelled
    )
}

/// Hold the first Responses tool event and every event after it until the
/// terminal verdict is known. A tool delta is executable only as part of the
/// validated completed snapshot; releasing only the tool deltas would reorder
/// them behind later text or reasoning.
fn stage_responses_chat_events(
    events: Vec<protocol::StreamEvent>,
    pending: &mut Vec<protocol::StreamEvent>,
    terminal: protocol::Terminal,
) -> Vec<protocol::StreamEvent> {
    let mut safe = Vec::with_capacity(events.len());
    for event in events {
        if !pending.is_empty() {
            match event {
                protocol::StreamEvent::Finish { reason } => {
                    if terminal == protocol::Terminal::Completed {
                        safe.append(pending);
                    } else {
                        // A tool delta is executable only after a completed
                        // Responses snapshot validates it. Non-tool events are
                        // safe evidence and may share this terminal frame.
                        safe.extend(pending.drain(..).filter(|event| {
                            !matches!(event, protocol::StreamEvent::ToolCallDelta { .. })
                        }));
                    }
                    safe.push(protocol::StreamEvent::Finish { reason });
                }
                event => pending.push(event),
            }
        } else {
            match event {
                event @ protocol::StreamEvent::ToolCallDelta { .. } => pending.push(event),
                event => safe.push(event),
            }
        }
    }
    safe
}

/// One read step of the pump loop.
enum PumpRead {
    Frame(WireFrame),
    Eof,
    /// The hold's commit window expired while waiting: commit with whatever was
    /// buffered and continue as a normal stream.
    WindowExpired,
    Transport(transport::TransportError),
    /// The HTTP surface stopped (graceful shutdown cut the stream): stop
    /// reading and settle with the usage observed so far.
    ServerStopped,
}

/// One read step of the pump loop, bounding the wait by the remaining commit
/// window while the hold stands. The read future is passed in (the caller
/// borrows the reader) so unit tests can drive the timing with a fake read.
async fn read_frame(
    read: impl std::future::Future<Output = Result<Option<WireFrame>, transport::TransportError>>,
    hold: Option<&HoldState>,
) -> PumpRead {
    let result = match hold {
        Some(hold) => {
            let remaining = hold.remaining();
            if remaining.is_zero() {
                return PumpRead::WindowExpired;
            }
            match tokio::time::timeout(remaining, read).await {
                Ok(result) => result,
                Err(_elapsed) => return PumpRead::WindowExpired,
            }
        }
        None => read.await,
    };
    match result {
        Ok(Some(frame)) => PumpRead::Frame(frame),
        Ok(None) => PumpRead::Eof,
        Err(error) => PumpRead::Transport(error),
    }
}

/// Read the upstream to EOF after the terminal event, observing frames but
/// never forwarding them.
///
/// The terminal event is not the end of the wire: KAS reports its context
/// usage and billing after `metadataEvent`, and the usage estimate (ledger and,
/// for Kiro, the client's finish chunk) comes from those frames. Every failure here is diagnostics only — the
/// response already completed, so a broken, truncated or silent tail must
/// not mark the stream interrupted or synthesize an error frame. Bounded by
/// `TAIL_DRAIN` so a lingering upstream only costs that much.
async fn drain_tail(reader: &mut StreamReader, upstream: &mut protocol::Decoder) {
    let deadline = tokio::time::Instant::now() + TAIL_DRAIN;
    while let Ok(Ok(Some(frame))) =
        tokio::time::timeout_at(deadline, reader.next_wire_frame()).await
    {
        let _ = upstream.observe_wire(&frame);
    }
}

/// The client- and ledger-facing note for a post-commit upstream read failure.
/// One wording for both pumps, so the requests page and the log agree.
fn interruption_note(error: &transport::TransportError) -> String {
    format!("upstream stream interrupted: {error}")
}

/// Flush the held buffer to the client and lift the hold. `false` = the
/// client is gone (the buffer is dropped either way). Flushed frames count
/// toward the activity feed like post-commit frames.
async fn flush_hold(
    tx: &tokio::sync::mpsc::Sender<Result<bytes::Bytes, std::io::Error>>,
    hold: &mut Option<HoldState>,
    activity: &mut Option<PumpActivity>,
    wire: &mut bytes::BytesMut,
) -> bool {
    let Some(held) = hold.take() else { return true };
    for frame in &held.buf {
        match send_frame(tx, frame, wire).await {
            Ok(bytes) => {
                if let Some(activity) = activity {
                    activity.frame(bytes);
                }
            }
            Err(_) => return false,
        }
    }
    true
}

/// Send the commit verdict exactly once; after that (or if the dispatcher
/// stopped listening). Returns whether the dispatcher actually received it.
fn signal_hold(
    commit_tx: &mut Option<tokio::sync::oneshot::Sender<HoldSignal>>,
    signal: HoldSignal,
) -> bool {
    if let Some(tx) = commit_tx.take() {
        return tx.send(signal).is_ok();
    }
    false
}

/// Commit the hold: signal FIRST, then flush. The frame channel holds 32
/// slots and the dispatcher does not drain it until after `commit_rx`
/// resolves — flushing first would deadlock the pump once a commit fires
/// past 32 buffered frames, which would be wrong on every commit reason.
/// After the signal the dispatcher returns the Stream outcome and the HTTP
/// layer starts draining, so the flush merely waits for capacity and no
/// frame is lost; a flush failure is the pre-existing post-commit truncation
/// (the attempt is already locked in — no failover).
async fn commit_hold(
    tx: &tokio::sync::mpsc::Sender<Result<bytes::Bytes, std::io::Error>>,
    hold: &mut Option<HoldState>,
    commit_tx: &mut Option<tokio::sync::oneshot::Sender<HoldSignal>>,
    activity: &mut Option<PumpActivity>,
    wire: &mut bytes::BytesMut,
    client_gone: &mut bool,
) {
    if !signal_hold(commit_tx, HoldSignal::Committed) {
        // The dispatcher future was dropped while the attempt was held (the
        // client went away): its abandonment guard already ended the live row
        // and queued the abandoned request. Nobody owns the response or the
        // settlement, so drop the held frames instead of publishing a stale
        // `first` event after that `end`.
        *activity = None;
        *client_gone = true;
        let _ = hold.take();
        return;
    }
    if let Some(activity) = activity {
        activity.committed();
    }
    if !flush_hold(tx, hold, activity, wire).await {
        *client_gone = true;
        tracing::info!(
            "client disconnected while flushing the commit buffer; delivering the truncation"
        );
    }
}

/// Observed summary of one stream (for writing the requests row).
#[derive(Clone, Copy, Debug)]
pub(super) struct StreamUsage {
    pub(super) input_tokens: i64,
    pub(super) output_tokens: i64,
    pub(super) cached_input_tokens: Option<i64>,
    pub(super) cache_creation_input_tokens: Option<i64>,
    pub(super) cache_creation_1h_input_tokens: Option<i64>,
}

impl From<crate::protocol::usage::UsageCounts> for StreamUsage {
    fn from(counts: crate::protocol::usage::UsageCounts) -> Self {
        Self {
            input_tokens: counts.input_tokens as i64,
            output_tokens: counts.output_tokens as i64,
            cached_input_tokens: counts.cached_input_tokens.map(|v| v as i64),
            cache_creation_input_tokens: counts.cache_creation_input_tokens.map(|v| v as i64),
            cache_creation_1h_input_tokens: counts.cache_creation_1h_input_tokens.map(|v| v as i64),
        }
    }
}

/// What the pump hands back when the stream ends: the observed usage plus the
/// captured response body (`Some` only when payload capture is on). An
/// aborted attempt's outcome is dropped unread with its receiver.
pub(super) struct StreamOutcome {
    pub(super) usage: Option<StreamUsage>,
    /// Attempt start → first content frame (text/reasoning/tool-call), from
    /// the attempt's own clock. None until the first content arrives; stays
    /// None for a stream that died contentless.
    pub(super) ttft_ms: Option<i64>,
    pub(super) captured: Option<CapturedBody>,
    /// Post-commit upstream truncation note, recorded to the ledger's error
    /// column; None on a clean stream.
    pub(super) interrupted: Option<String>,
    /// True only when the pump reached a normal upstream-ended completion;
    /// false on client disconnect, server shutdown and early abort returns.
    /// Independent from `interrupted` because client-gone clears the ledger
    /// note while still not being a clean success for failure-streak reset.
    pub(super) completed: bool,
}

/// Live-activity reporter for one streaming attempt: counts client-bound
/// wire bytes/frames, publishes First at the commit point and throttled
/// Progress after it. Purely additive — a publish failure never touches the
/// stream (the sink is fire-and-forget).
struct PumpActivity {
    sink: ActivitySink,
    seq: u64,
    bytes: u64,
    frames: u64,
}

impl PumpActivity {
    fn new(sink: ActivitySink, seq: u64) -> Self {
        Self {
            sink,
            seq,
            bytes: 0,
            frames: 0,
        }
    }

    /// The hold committed: the client starts receiving bytes.
    fn committed(&self) {
        self.sink.first(self.seq);
    }

    /// One frame (of `bytes` wire bytes) reached the client.
    fn frame(&mut self, bytes: usize) {
        self.bytes += bytes as u64;
        self.frames += 1;
        self.sink.progress(self.seq, self.bytes, self.frames);
    }
}

/// Optional side-channel plumbing for the stream pump: payload logging,
/// body capture, the live-activity feed, and the attempt's start clock (the
/// ttft baseline — the pump reads frames after connect+opening, so it cannot
/// re-derive this).
pub(super) struct PumpSide {
    pub(super) payload_log: bool,
    pub(super) captured: Option<CapturedBody>,
    pub(super) activity: Option<(ActivitySink, u64)>,
    pub(super) started: std::time::Instant,
    /// Dispatch request id, so a post-commit upstream death can be traced back
    /// to its ledger row and routing trace.
    pub(super) request_id: String,
    /// What the pump does once a committed stream's client disconnects.
    pub(super) on_client_gone: OnClientGone,
    /// Cancelled when the HTTP surface has stopped (the graceful-shutdown
    /// grace expired and the server cut the remaining streams). A pump that
    /// is draining the upstream for usage must then settle immediately with
    /// the last observed usage: the settlement drain that follows is far
    /// shorter than the upstream idle/total limits, so lingering here would
    /// drop the attempt row and undercharge the caller.
    pub(super) server_stopped: CancellationToken,
}

/// The pump's reaction to a client that disconnects after the commit point.
/// The pre-commit hold is unaffected: a client that leaves while held always
/// stops the dispatch ([`HoldSignal::ClientGone`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OnClientGone {
    /// Stop reading the upstream at once and report the usage observed so
    /// far (free and in-process callers: nothing to charge).
    Stop,
    /// Stop forwarding but keep reading and observing the upstream until it
    /// ends (EOF, terminal or transport error, still idle-bounded), so a
    /// billed caller is charged for the generation it caused. OpenAI Chat
    /// sends its usage chunk after `finish_reason`: a client that hangs up at
    /// the finish would otherwise be served for free.
    DrainUsage,
}

/// Start the streaming relay pump: a background task turns upstream frames
/// into client SSE byte chunks pushed via `tx`; when the stream ends it sends
/// the usage to `usage_tx`. `commit_tx` carries the one-shot hold verdict the
/// dispatcher waits on before locking the attempt in.
///
/// `slot_rx` receives the dispatcher slot once the attempt commits (before
/// the commit the dispatcher keeps it for failover; an aborted attempt drops
/// the sender instead). The task holds the slot until the upstream read ends,
/// so a client that hangs up mid-stream does not free its concurrency while
/// the upstream is still generating.
pub(super) fn spawn_stream_pump(
    mut reader: Box<StreamReader>,
    pump: StreamPump,
    usage_tx: tokio::sync::oneshot::Sender<StreamOutcome>,
    commit_tx: tokio::sync::oneshot::Sender<HoldSignal>,
    slot_rx: tokio::sync::oneshot::Receiver<SlotGuard>,
    side: PumpSide,
) -> tokio::sync::mpsc::Receiver<Result<bytes::Bytes, std::io::Error>> {
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<bytes::Bytes, std::io::Error>>(32);
    tokio::spawn(async move {
        let (usage, ttft_ms, captured, interrupted, completed) =
            drive_stream(&mut reader, pump, &tx, commit_tx, side).await;
        drop(reader); // release the upstream response
        drop(tx); // close the client stream
        // The upstream request is over: release the slot. The dispatcher
        // sends it right after reading the commit verdict and drops the
        // sender on every other path, so this wait is momentary.
        drop(slot_rx.await);
        let _ = usage_tx.send(StreamOutcome {
            usage,
            ttft_ms,
            captured,
            interrupted,
            completed,
        });
    });
    rx
}

/// Pump main loop: process frame by frame until upstream EOF or client
/// disconnect. Returns the observed usage.
///
/// The streaming hold (see [`HoldState`]): client frames are buffered until
/// the response commits; the one-shot verdict goes to `commit_tx` so the
/// dispatcher can fail an aborted attempt over invisibly. Once committed,
/// behavior is exactly the pre-hold pump.
async fn drive_stream(
    reader: &mut StreamReader,
    pump: StreamPump,
    tx: &tokio::sync::mpsc::Sender<Result<bytes::Bytes, std::io::Error>>,
    commit_tx: tokio::sync::oneshot::Sender<HoldSignal>,
    side: PumpSide,
) -> (
    Option<StreamUsage>,
    Option<i64>,
    Option<CapturedBody>,
    Option<String>,
    bool,
) {
    let PumpSide {
        payload_log,
        mut captured,
        activity,
        started,
        request_id,
        on_client_gone,
        server_stopped,
    } = side;
    // Set once a post-commit send fails: later frames are no longer sent
    // (see [`deliver`]), and the stream's interruption note is dropped — a
    // client that left is not an upstream truncation.
    let mut client_gone = false;
    let mut activity = activity.map(|(sink, seq)| PumpActivity::new(sink, seq));
    let mut usage: Option<crate::protocol::usage::UsageCounts> = None;
    // Attempt start → first content frame. The kernel decoders' content_seen
    // is protocol-aware (text, reasoning or a
    // tool-call delta — role-only deltas don't count); the pump just reads the
    // flag after each observe.
    let mut ttft_ms: Option<i64> = None;
    // Post-commit upstream truncation note (see [`StreamOutcome::interrupted`]):
    // set only on the paths where the client's stream ends without the
    // upstream's own terminal frame.
    let mut interrupted: Option<String> = None;
    // True only when the pump reaches a normal upstream-ended completion;
    // error breaks, client gone, server shutdown and early abort returns leave
    // it false.
    let mut upstream_completed = false;
    let mut hold = Some(HoldState::new());
    let mut commit_tx = Some(commit_tx);
    // One SSE render buffer for the whole pump: every send freezes its bytes
    // out of it (`split()`), so the client-held `Bytes` stay independent while
    // the allocation is reused (held frames re-render from their own `RawFrame`
    // clones — `split()` is what makes that safe).
    let mut wire = bytes::BytesMut::new();
    match pump {
        StreamPump::PassThrough {
            mut decoder,
            cloudcode,
        } => {
            // Responses diagnostics are enabled at the relay boundary for both
            // passthrough and translated streams; other decoders ignore it.
            decoder.set_payload_log(payload_log);
            loop {
                // A client that left mid-hold never commits: stop, don't fail over.
                if hold.is_some() && tx.is_closed() {
                    signal_hold(&mut commit_tx, HoldSignal::ClientGone);
                    return (None, ttft_ms, captured, None, false);
                }
                let mut read = tokio::select! {
                    biased;
                    () = server_stopped.cancelled() => PumpRead::ServerStopped,
                    read = read_frame(reader.next_wire_frame(), hold.as_ref()) => read,
                };
                // Passthrough only ever serves SSE protocols (Kiro and Cursor
                // have no client endpoint), so a non-SSE frame here is a wire
                // mismatch. It is a terminal framing failure, not a frame to
                // skip: dropping it and continuing would dress the corruption
                // up as a clean EOF.
                if matches!(
                    &read,
                    PumpRead::Frame(WireFrame::Aws(_) | WireFrame::Connect(_))
                ) {
                    tracing::warn!(
                        "passthrough stream received a non-SSE frame; failing the upstream wire"
                    );
                    read = PumpRead::Transport(transport::TransportError::InvalidBody);
                }
                match read {
                    PumpRead::WindowExpired => {
                        // The wait cap commits the hold with whatever was buffered.
                        commit_hold(
                            tx,
                            &mut hold,
                            &mut commit_tx,
                            &mut activity,
                            &mut wire,
                            &mut client_gone,
                        )
                        .await;
                    }
                    PumpRead::ServerStopped => {
                        // The HTTP surface stopped and cut this stream: settle
                        // now with the usage observed so far instead of
                        // draining past the accounting window. A client that
                        // left is not an upstream truncation.
                        if hold.is_some() {
                            signal_hold(&mut commit_tx, HoldSignal::ClientGone);
                            return (None, ttft_ms, captured, None, false);
                        }
                        tracing::info!(
                            request_id = %request_id,
                            "server shutdown cut the stream; settling with the last observed usage"
                        );
                        client_gone = true;
                        break;
                    }
                    PumpRead::Frame(frame) => {
                        let frame = match frame {
                            WireFrame::Sse(frame) => {
                                if cloudcode {
                                    match crate::antigravity::wire::unwrap_sse_frame(&frame) {
                                        Ok(frame) => frame,
                                        Err(error) => {
                                            if hold.is_some() {
                                                signal_hold(&mut commit_tx, HoldSignal::Aborted);
                                                return (None, ttft_ms, captured, None, false);
                                            }
                                            interrupted = Some(format!(
                                                "invalid Cloud Code SSE payload: {error}"
                                            ));
                                            break;
                                        }
                                    }
                                } else {
                                    frame
                                }
                            }
                            // Normalized above; stop rather than panic if that
                            // invariant ever changes.
                            WireFrame::Aws(_) | WireFrame::Connect(_) => {
                                return (None, ttft_ms, captured, None, false);
                            }
                        };
                        if payload_log {
                            tracing::debug!(
                              target: PAYLOAD_TARGET,
                              direction = "upstream_frame",
                              event = frame.event.as_deref().unwrap_or(""),
                              data = %truncate_payload(&String::from_utf8_lossy(&frame.data), frame.data.len()),
                            );
                        }
                        // Body capture: the client receives held frames verbatim too
                        // (flushed on commit), so capture at read time either way.
                        if let Some(captured) = &mut captured {
                            captured.push(&frame.data);
                        }
                        let observation = decoder.observe_raw_for_relay(&frame);
                        if let Err(error) = observation {
                            if decoder.upstream_error_event() {
                                if hold.is_some() {
                                    signal_hold(
                                        &mut commit_tx,
                                        HoldSignal::upstream_terminal(Terminal::Failed, &decoder),
                                    );
                                    return (None, ttft_ms, captured, None, false);
                                }
                                if deliver(
                                    tx,
                                    &frame,
                                    &mut wire,
                                    &mut activity,
                                    &mut client_gone,
                                    on_client_gone,
                                )
                                .await
                                .is_break()
                                {
                                    break;
                                }
                                interrupted =
                                    Some(format!("upstream Responses error event: {error}"));
                                break;
                            }
                            if hold.is_some() {
                                signal_hold(&mut commit_tx, HoldSignal::Aborted);
                                return (None, ttft_ms, captured, None, false);
                            }
                            let message = "upstream stream contained an invalid frame";
                            for error_frame in decoder.stream_error_frames(message) {
                                if deliver(
                                    tx,
                                    &error_frame,
                                    &mut wire,
                                    &mut activity,
                                    &mut client_gone,
                                    on_client_gone,
                                )
                                .await
                                .is_break()
                                {
                                    break;
                                }
                            }
                            interrupted = Some(format!("{message}: {error}"));
                            break;
                        }
                        if ttft_ms.is_none() && decoder.content_seen() {
                            ttft_ms = Some(started.elapsed().as_millis() as i64);
                        }
                        // Passthrough observation: raw observation yields no events; usage comes from the decoder.
                        if let Some(counts) = decoder.usage_if_changed(usage.as_ref()) {
                            usage = Some(counts);
                        }
                        if decoder.upstream_error_event() {
                            if hold.is_some() {
                                signal_hold(
                                    &mut commit_tx,
                                    HoldSignal::upstream_terminal(Terminal::Failed, &decoder),
                                );
                                return (None, ttft_ms, captured, None, false);
                            }
                            if deliver(
                                tx,
                                &frame,
                                &mut wire,
                                &mut activity,
                                &mut client_gone,
                                on_client_gone,
                            )
                            .await
                            .is_break()
                            {
                                break;
                            }
                            interrupted =
                                Some("upstream Responses error event observed".to_owned());
                            break;
                        }
                        if let Some(held) = &mut hold {
                            held.push(frame);
                            if held.commits(decoder.content_seen(), decoder.terminal_seen()) {
                                commit_hold(
                                    tx,
                                    &mut hold,
                                    &mut commit_tx,
                                    &mut activity,
                                    &mut wire,
                                    &mut client_gone,
                                )
                                .await;
                            }
                        } else if deliver(
                            tx,
                            &frame,
                            &mut wire,
                            &mut activity,
                            &mut client_gone,
                            on_client_gone,
                        )
                        .await
                        .is_break()
                        {
                            break;
                        }
                    }
                    PumpRead::Eof => {
                        if hold.is_some() {
                            if HoldState::delivers(decoder.finish()) {
                                // A Completed stream is a legal (possibly empty) response:
                                // deliver it, never fail it over.
                                commit_hold(
                                    tx,
                                    &mut hold,
                                    &mut commit_tx,
                                    &mut activity,
                                    &mut wire,
                                    &mut client_gone,
                                )
                                .await;
                            } else {
                                // Died before the commit point: nothing reached the client.
                                tracing::info!(
                                    "stream ended before the commit point; aborting for failover"
                                );
                                signal_hold(&mut commit_tx, HoldSignal::Aborted);
                                return (None, ttft_ms, captured, None, false);
                            }
                        }
                        // EOF without any closing signal (no finish_reason
                        // chunk, no [DONE]) is still a truncation (B §4.2):
                        // end the client stream with an explicit error frame
                        // instead of a bare close.
                        if !decoder.wire_terminal_seen() {
                            let message = "upstream stream ended without terminal frame";
                            for frame in decoder.stream_error_frames(message) {
                                if let Some(captured) = &mut captured {
                                    captured.push(&frame.data);
                                }
                                if deliver(
                                    tx,
                                    &frame,
                                    &mut wire,
                                    &mut activity,
                                    &mut client_gone,
                                    on_client_gone,
                                )
                                .await
                                .is_break()
                                {
                                    break;
                                }
                            }
                            interrupted = Some(message.to_owned());
                        }
                        upstream_completed = decoder.wire_terminal_seen();
                        break;
                    }
                    PumpRead::Transport(error) => {
                        if hold.is_some() {
                            tracing::info!(
                                "stream read failed before the commit point ({error}); aborting for failover"
                            );
                            signal_hold(&mut commit_tx, HoldSignal::Aborted);
                            return (None, ttft_ms, captured, None, false);
                        }
                        tracing::warn!(
                            request_id = %request_id,
                            elapsed_ms = started.elapsed().as_millis() as u64,
                            "upstream stream interrupted: {error}"
                        );
                        let message = interruption_note(&error);
                        for frame in decoder.stream_error_frames(&message) {
                            if let Some(captured) = &mut captured {
                                captured.push(&frame.data);
                            }
                            if deliver(
                                tx,
                                &frame,
                                &mut wire,
                                &mut activity,
                                &mut client_gone,
                                on_client_gone,
                            )
                            .await
                            .is_break()
                            {
                                break;
                            }
                        }
                        interrupted = Some(message);
                        break;
                    }
                }
            }
        }
        StreamPump::Translated {
            upstream: upstream_protocol,
            mut translator,
            context_window,
            mut cache_read,
            cloudcode,
        } => {
            let mut cache_hit = None;
            // Responses tool deltas are provisional until the completed snapshot
            // validates them. Chat consumers may execute valid JSON even on a
            // length finish, so never expose partial calls before that verdict.
            // Decoder events are provisional: argument deltas may arrive before the
            // completed snapshot has authenticated identity and the final argument
            // string. Keep this small pump-side staging buffer so no tool call can
            // reach Chat before the decoder's terminal validation succeeds.
            let mut pending_responses_tools = Vec::new();
            let mut upstream = protocol::Decoder::new(upstream_protocol, context_window);
            upstream.set_payload_log(payload_log);
            // The source decoder emits its terminal usage snapshot. The translator
            // owns the client-facing usage shape; absent evidence stays absent.
            let tail_before_finish = upstream.usage_follows_terminal();
            let mut done = false;
            while !done {
                if hold.is_some() && tx.is_closed() {
                    signal_hold(&mut commit_tx, HoldSignal::ClientGone);
                    return (None, ttft_ms, captured, None, false);
                }
                let mut read = tokio::select! {
                    biased;
                    () = server_stopped.cancelled() => PumpRead::ServerStopped,
                    read = read_frame(reader.next_wire_frame(), hold.as_ref()) => read,
                };
                // AWS/Connect framing and event failures are terminal: a
                // malformed KAS or Cursor frame means the wire cannot be
                // trusted, so it takes the same path as a broken socket
                // (pre-commit abort for failover; post-commit interrupted +
                // Incomplete close). SSE keeps its historical leniency below: a
                // bad payload is skipped, never fatal.
                let mut decoded: Option<Vec<protocol::StreamEvent>> = None;
                if let PumpRead::Frame(frame @ (WireFrame::Aws(_) | WireFrame::Connect(_))) = &read
                {
                    match upstream.observe_wire(frame) {
                        Ok(events) => decoded = Some(events),
                        Err(error) => {
                            tracing::warn!(
                                request_id = %request_id,
                                error = %error,
                                "translated stream: binary frame failed to decode; failing the upstream wire"
                            );
                            read = PumpRead::Transport(transport::TransportError::InvalidBody);
                        }
                    }
                }
                match read {
                    PumpRead::WindowExpired => {
                        commit_hold(
                            tx,
                            &mut hold,
                            &mut commit_tx,
                            &mut activity,
                            &mut wire,
                            &mut client_gone,
                        )
                        .await;
                    }
                    PumpRead::ServerStopped => {
                        // Same as passthrough: settle now; the decoder's final
                        // usage below is still read.
                        if hold.is_some() {
                            signal_hold(&mut commit_tx, HoldSignal::ClientGone);
                            return (None, ttft_ms, captured, None, false);
                        }
                        tracing::info!(
                            request_id = %request_id,
                            "server shutdown cut the stream; settling with the last observed usage"
                        );
                        client_gone = true;
                        break;
                    }
                    PumpRead::Frame(frame) => {
                        let frame = match frame {
                            WireFrame::Sse(frame) if cloudcode => {
                                match crate::antigravity::wire::unwrap_sse_frame(&frame) {
                                    Ok(frame) => WireFrame::Sse(frame),
                                    Err(error) => {
                                        if hold.is_some() {
                                            signal_hold(&mut commit_tx, HoldSignal::Aborted);
                                            return (None, ttft_ms, captured, None, false);
                                        }
                                        interrupted = Some(format!(
                                            "invalid Cloud Code SSE payload: {error}"
                                        ));
                                        break;
                                    }
                                }
                            }
                            other => other,
                        };
                        if payload_log {
                            match &frame {
                                WireFrame::Sse(frame) => tracing::debug!(
                                    target: PAYLOAD_TARGET,
                                    direction = "upstream_frame",
                                    event = frame.event.as_deref().unwrap_or(""),
                                    data = %truncate_payload(&String::from_utf8_lossy(&frame.data), frame.data.len()),
                                ),
                                WireFrame::Aws(message) => tracing::debug!(
                                    target: PAYLOAD_TARGET,
                                    direction = "upstream_frame",
                                    event = "",
                                    data = %truncate_payload(&String::from_utf8_lossy(&message.payload), message.payload.len()),
                                ),
                                // Protobuf: the bytes are not text; log the shape only.
                                WireFrame::Connect(frame) => tracing::debug!(
                                    target: PAYLOAD_TARGET,
                                    direction = "upstream_frame",
                                    event = if frame.is_end() { "end" } else { "message" },
                                    data = %frame.payload.len(),
                                ),
                            }
                        }
                        // AWS events were decoded before the frame could be
                        // downgraded to a transport failure; SSE is observed here.
                        let events = match decoded {
                            Some(events) => events,
                            None => match upstream.observe_wire(&frame) {
                                Ok(events) => events,
                                Err(error) => {
                                    if upstream_protocol == ProtocolId::OpenAiResponses
                                        && upstream.upstream_error_event()
                                    {
                                        tracing::warn!(
                                            request_id = %request_id,
                                            error = %error,
                                            "translated stream: upstream Responses error event observed"
                                        );
                                        interrupted = Some(
                                            "upstream Responses error event observed".to_owned(),
                                        );
                                        let frames =
                                            if translator.client() == ProtocolId::OpenAiChat {
                                                protocol::openai_chat::stream_error_frames(
                                                    None,
                                                    None,
                                                    "Upstream response failed",
                                                    0,
                                                )
                                            } else {
                                                let Ok(frames) = translator
                                                    .close_after_eof(protocol::Terminal::Failed)
                                                else {
                                                    break;
                                                };
                                                frames
                                            };
                                        for frame in frames {
                                            if deliver(
                                                tx,
                                                &frame,
                                                &mut wire,
                                                &mut activity,
                                                &mut client_gone,
                                                on_client_gone,
                                            )
                                            .await
                                            .is_break()
                                            {
                                                break;
                                            }
                                        }
                                        break;
                                    }
                                    if upstream_protocol == ProtocolId::OpenAiResponses
                                        && matches!(
                                            error,
                                            protocol::ProtocolError::InvalidUpstreamResponse
                                        )
                                    {
                                        if hold.is_some() {
                                            signal_hold(&mut commit_tx, HoldSignal::Aborted);
                                            return (None, ttft_ms, captured, None, false);
                                        }
                                        interrupted = Some("invalid upstream response".to_owned());
                                        let Ok(frames) = translator
                                            .close_after_eof(protocol::Terminal::Incomplete)
                                        else {
                                            break;
                                        };
                                        for frame in frames {
                                            if deliver(
                                                tx,
                                                &frame,
                                                &mut wire,
                                                &mut activity,
                                                &mut client_gone,
                                                on_client_gone,
                                            )
                                            .await
                                            .is_break()
                                            {
                                                break;
                                            }
                                        }
                                        break;
                                    }
                                    tracing::warn!(
                                        "translated stream: undecodable upstream frame skipped"
                                    );
                                    continue;
                                }
                            },
                        };
                        let terminal_verdict = upstream.finish();
                        let responses_chat = upstream_protocol == ProtocolId::OpenAiResponses
                            && translator.client() == ProtocolId::OpenAiChat;
                        let explicit_length = responses_chat && terminal_verdict == Terminal::Incomplete
                            && events.iter().any(|event| matches!(event, protocol::StreamEvent::Finish { reason } if reason == "length"));
                        let terminal_error = upstream.terminal_seen()
                            && explicit_non_success_terminal(terminal_verdict)
                            && !explicit_length;
                        if terminal_error {
                            if hold.is_some() {
                                signal_hold(
                                    &mut commit_tx,
                                    HoldSignal::upstream_terminal(terminal_verdict, &upstream),
                                );
                                return (None, ttft_ms, captured, None, false);
                            }
                            interrupted = Some(
                                "upstream Responses stream ended with an explicit terminal error"
                                    .to_owned(),
                            );
                            let frames = if responses_chat
                                && matches!(
                                    terminal_verdict,
                                    Terminal::Failed | Terminal::Cancelled
                                ) {
                                protocol::openai_chat::stream_error_frames(
                                    None,
                                    None,
                                    "Upstream response failed",
                                    0,
                                )
                            } else {
                                let Ok(frames) = translator.close_after_eof(terminal_verdict)
                                else {
                                    break;
                                };
                                frames
                            };
                            for frame in frames {
                                if deliver(
                                    tx,
                                    &frame,
                                    &mut wire,
                                    &mut activity,
                                    &mut client_gone,
                                    on_client_gone,
                                )
                                .await
                                .is_break()
                                {
                                    break;
                                }
                            }
                            break;
                        }
                        if events.is_empty() {
                            continue;
                        }
                        let terminal_at_eof = events
                            .iter()
                            .any(|event| matches!(event, protocol::StreamEvent::Finish { .. }));
                        if terminal_at_eof
                            && hold.is_some()
                            && explicit_non_success_terminal(upstream.finish())
                            && !explicit_length
                        {
                            signal_hold(
                                &mut commit_tx,
                                HoldSignal::upstream_terminal(upstream.finish(), &upstream),
                            );
                            return (None, ttft_ms, captured, None, false);
                        }
                        if terminal_at_eof {
                            // Settle once: a second terminal sighting never erases the hit.
                            if let Some(read) = cache_read.take() {
                                cache_hit = read.settle();
                            }
                        }
                        let mut tail_drained = false;
                        let mut events = if tail_before_finish && terminal_at_eof {
                            drain_tail(reader, &mut upstream).await;
                            tail_drained = true;
                            translation::stream::usage_before_finish(
                                events,
                                prompt_cache::with_hit(upstream.usage(), cache_hit),
                            )
                        } else {
                            events
                        };
                        if responses_chat {
                            events = stage_responses_chat_events(
                                events,
                                &mut pending_responses_tools,
                                terminal_verdict,
                            );
                        }
                        if let Some(counts) = upstream.usage_if_changed(usage.as_ref()) {
                            usage = Some(counts);
                        }
                        let content = events.iter().any(|event| {
                            matches!(
                                event,
                                protocol::StreamEvent::TextDelta(_)
                                    | protocol::StreamEvent::ReasoningDelta(_)
                                    | protocol::StreamEvent::ToolCallDelta { .. }
                            )
                        });
                        if ttft_ms.is_none() && content {
                            ttft_ms = Some(started.elapsed().as_millis() as i64);
                        }
                        // Event → source-protocol client frame. Translation errors are
                        // wire failures, not ignorable per-frame noise: before the hold
                        // commits they remain eligible for failover; after commit the
                        // client receives the protocol's honest incomplete/error close.
                        let frames = match translator.translate(events) {
                            Ok(frames) => frames,
                            Err(error) => {
                                if !responses_chat {
                                    // Preserve the historical leniency for translated
                                    // pairs other than Responses → Chat: an isolated
                                    // dialect event is skipped, not converted into a
                                    // new terminal contract.
                                    tracing::warn!(
                                        request_id = %request_id,
                                        error = %error,
                                        "translated stream: event failed to translate; frame skipped"
                                    );
                                    continue;
                                }
                                tracing::warn!(
                                    request_id = %request_id,
                                    error = %error,
                                    "translated stream: Responses → Chat event failed to translate"
                                );
                                if hold.is_some() {
                                    signal_hold(&mut commit_tx, HoldSignal::Aborted);
                                    return (None, ttft_ms, captured, None, false);
                                }
                                interrupted = Some("translated stream failed".to_owned());
                                let frames = if translator.client() == ProtocolId::OpenAiChat {
                                    // Chat's error terminal deliberately has no [DONE].
                                    protocol::openai_chat::stream_error_frames(
                                        None,
                                        None,
                                        "Upstream response failed",
                                        0,
                                    )
                                } else {
                                    match translator.close_after_eof(Terminal::Incomplete) {
                                        Ok(frames) => frames,
                                        Err(close_error) => {
                                            tracing::warn!(
                                                request_id = %request_id,
                                                error = %close_error,
                                                "translated stream: failed to synthesize incomplete terminal"
                                            );
                                            break;
                                        }
                                    }
                                };
                                for frame in frames {
                                    if deliver(
                                        tx,
                                        &frame,
                                        &mut wire,
                                        &mut activity,
                                        &mut client_gone,
                                        on_client_gone,
                                    )
                                    .await
                                    .is_break()
                                    {
                                        break;
                                    }
                                }
                                break;
                            }
                        };
                        // Body capture records the CLIENT-facing (translated) frames.
                        if let Some(captured) = &mut captured {
                            for frame in &frames {
                                captured.push(&frame.data);
                            }
                        }
                        if let Some(held) = &mut hold {
                            for frame in frames {
                                held.push(frame);
                            }
                            if held.commits(content, terminal_at_eof) {
                                commit_hold(
                                    tx,
                                    &mut hold,
                                    &mut commit_tx,
                                    &mut activity,
                                    &mut wire,
                                    &mut client_gone,
                                )
                                .await;
                            }
                        } else {
                            for frame in frames {
                                if deliver(
                                    tx,
                                    &frame,
                                    &mut wire,
                                    &mut activity,
                                    &mut client_gone,
                                    on_client_gone,
                                )
                                .await
                                .is_break()
                                {
                                    break;
                                }
                            }
                            if client_gone && on_client_gone == OnClientGone::Stop {
                                break;
                            }
                        }
                        if terminal_at_eof {
                            if !tail_drained {
                                drain_tail(reader, &mut upstream).await;
                            }
                            upstream_completed = true;
                            done = true;
                        }
                    }
                    PumpRead::Eof => {
                        // A stream whose decoder saw it complete reached its
                        // terminal even without a finish event in the frames.
                        if matches!(upstream.finish(), protocol::Terminal::Completed) {
                            // Settle once: a second terminal sighting never erases the hit.
                            if let Some(read) = cache_read.take() {
                                cache_hit = read.settle();
                            }
                        }
                        if hold.is_some() {
                            let ceiling = upstream.output_ceiling_reached();
                            if HoldState::delivers(upstream.finish()) || ceiling {
                                // A Completed stream — or an explicit output
                                // ceiling, which is a legitimate truncated
                                // terminal — is a legal (possibly empty)
                                // response: deliver it, never fail it over.
                                let closed = if ceiling {
                                    translator.close_after_limit()
                                } else {
                                    translator.close_after_eof(protocol::Terminal::Completed)
                                };
                                let close_ok = closed.is_ok();
                                if let Ok(frames) = closed {
                                    if let Some(captured) = &mut captured {
                                        for frame in &frames {
                                            captured.push(&frame.data);
                                        }
                                    }
                                    if let Some(held) = &mut hold {
                                        for frame in frames {
                                            held.push(frame);
                                        }
                                    }
                                }
                                commit_hold(
                                    tx,
                                    &mut hold,
                                    &mut commit_tx,
                                    &mut activity,
                                    &mut wire,
                                    &mut client_gone,
                                )
                                .await;
                                upstream_completed = close_ok;
                            } else if upstream.terminal_seen() {
                                let verdict = upstream.finish();
                                tracing::info!(
                                    ?verdict,
                                    "translated stream ended after a non-completed terminal before the commit point"
                                );
                                signal_hold(
                                    &mut commit_tx,
                                    HoldSignal::upstream_terminal(verdict, &upstream),
                                );
                                return (None, ttft_ms, captured, None, false);
                            } else {
                                tracing::info!(
                                    "translated stream ended before the commit point; aborting for failover"
                                );
                                signal_hold(&mut commit_tx, HoldSignal::Aborted);
                                return (None, ttft_ms, captured, None, false);
                            }
                            break;
                        }
                        // Upstream EOF: the decoder's verdict decides the close
                        // (B §4.2) — a stream that never saw its terminal event
                        // is Incomplete, never a "stop".
                        let (verdict, missing_terminal) =
                            HoldState::eof_verdict(upstream.finish(), upstream.terminal_seen());
                        if missing_terminal {
                            interrupted =
                                Some("upstream stream ended without terminal frame".to_owned());
                        }
                        // An explicit ceiling closes as length; a broken EOF
                        // keeps the generic truncation marker.
                        let closed = if upstream.output_ceiling_reached() {
                            translator.close_after_limit()
                        } else {
                            translator.close_after_eof(verdict)
                        };
                        let close_ok = closed.is_ok();
                        if let Ok(frames) = closed {
                            if let Some(captured) = &mut captured {
                                for frame in &frames {
                                    captured.push(&frame.data);
                                }
                            }
                            for frame in frames {
                                if deliver(
                                    tx,
                                    &frame,
                                    &mut wire,
                                    &mut activity,
                                    &mut client_gone,
                                    on_client_gone,
                                )
                                .await
                                .is_break()
                                {
                                    break;
                                }
                            }
                        }
                        upstream_completed = !missing_terminal && close_ok;
                        done = true;
                    }
                    PumpRead::Transport(error) => {
                        if hold.is_some() {
                            tracing::info!(
                                "translated stream read failed before the commit point ({error}); aborting for failover"
                            );
                            signal_hold(&mut commit_tx, HoldSignal::Aborted);
                            return (None, ttft_ms, captured, None, false);
                        }
                        tracing::warn!(
                            request_id = %request_id,
                            elapsed_ms = started.elapsed().as_millis() as u64,
                            "upstream stream interrupted: {error}"
                        );
                        interrupted = Some(interruption_note(&error));
                        if let Ok(frames) =
                            translator.close_after_eof(protocol::Terminal::Incomplete)
                        {
                            if let Some(captured) = &mut captured {
                                for frame in &frames {
                                    captured.push(&frame.data);
                                }
                            }
                            for frame in frames {
                                if deliver(
                                    tx,
                                    &frame,
                                    &mut wire,
                                    &mut activity,
                                    &mut client_gone,
                                    on_client_gone,
                                )
                                .await
                                .is_break()
                                {
                                    break;
                                }
                            }
                        }
                        done = true;
                    }
                }
            }
            // The decoder's final state is authoritative: KAS reports its
            // context usage only in the tail drained above, and every other
            // kernel's last observed counts are the same ones its `Usage`
            // events already delivered.
            if let Some(counts) = prompt_cache::with_hit(upstream.usage(), cache_hit) {
                usage = Some(counts);
            }
        }
    }
    // A client that left is not an upstream truncation: its stream's
    // interruption note never reaches the ledger. It is still not a clean
    // completed stream for failure-streak reset.
    if client_gone {
        interrupted = None;
    }
    let completed = stream_completed(upstream_completed, client_gone);
    let usage = usage.map(StreamUsage::from);
    (usage, ttft_ms, captured, interrupted, completed)
}

/// A normal upstream completion is clean only when the client did not leave
/// (or the server did not cut the stream) before the upstream finished.
fn stream_completed(upstream_completed: bool, client_gone: bool) -> bool {
    upstream_completed && !client_gone
}

/// Send one post-commit frame to the client. After the first failed send the
/// client counts as gone and no frame is sent again; `Break` then tells the
/// pump to stop reading (only under [`OnClientGone::Stop`]). Frames that
/// reached the client count toward the activity feed.
async fn deliver(
    tx: &tokio::sync::mpsc::Sender<Result<bytes::Bytes, std::io::Error>>,
    frame: &RawFrame,
    wire: &mut bytes::BytesMut,
    activity: &mut Option<PumpActivity>,
    client_gone: &mut bool,
    on_client_gone: OnClientGone,
) -> ControlFlow<()> {
    if !*client_gone {
        match send_frame(tx, frame, wire).await {
            Ok(bytes) => {
                if let Some(activity) = activity {
                    activity.frame(bytes);
                }
                return ControlFlow::Continue(());
            }
            Err(_) => {
                *client_gone = true;
                if on_client_gone == OnClientGone::DrainUsage {
                    tracing::info!(
                        "client disconnected mid-stream; draining the upstream for usage"
                    );
                }
            }
        }
    }
    match on_client_gone {
        OnClientGone::Stop => ControlFlow::Break(()),
        OnClientGone::DrainUsage => ControlFlow::Continue(()),
    }
}

/// Maximum time one frame waits for capacity in the client channel (32 slots).
/// A downstream that stays connected but stops reading would otherwise park
/// the pump here forever: no further upstream read, no usage report and no
/// activity `end`, rendering as an endless "streaming · 0B" row. A timeout is
/// treated like a client disconnect so the normal settlement path closes the
/// attempt.
const CLIENT_SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(600);

/// Render one frame into SSE wire bytes. `wire` is a render buffer reused
/// across frames: each send reserves into it and freezes its bytes out with
/// `split()`, so the `Bytes` the client channel holds are independent of the
/// buffer while the allocation is amortized instead of fresh per frame.
async fn send_frame(
    tx: &tokio::sync::mpsc::Sender<Result<bytes::Bytes, std::io::Error>>,
    frame: &RawFrame,
    wire: &mut bytes::BytesMut,
) -> Result<usize, std::io::Error> {
    wire.reserve(frame.data.len() + 8 + frame.event.as_deref().map_or(0, |event| event.len() + 8));
    if let Some(event) = &frame.event {
        wire.extend_from_slice(b"event: ");
        wire.extend_from_slice(event.as_bytes());
        wire.extend_from_slice(b"\n");
    }
    wire.extend_from_slice(b"data: ");
    wire.extend_from_slice(&frame.data);
    wire.extend_from_slice(b"\n\n");
    let len = wire.len();
    let ready = Ok(wire.split().freeze());
    match tokio::time::timeout(CLIENT_SEND_TIMEOUT, tx.send(ready)).await {
        Ok(Ok(())) => Ok(len),
        Ok(Err(_)) => Err(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "client gone",
        )),
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "client send timed out",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn commit_hold_with_dropped_dispatcher_drops_buffer_without_activity() {
        let (tx, _frames) = tokio::sync::mpsc::channel(4);
        let mut hold = Some(HoldState::new());
        let (commit_tx, commit_rx) = tokio::sync::oneshot::channel();
        drop(commit_rx);
        let mut commit_tx = Some(commit_tx);
        let mut activity = Some(PumpActivity::new(ActivitySink::new(), 9));
        let mut wire = bytes::BytesMut::new();
        let mut client_gone = false;

        commit_hold(
            &tx,
            &mut hold,
            &mut commit_tx,
            &mut activity,
            &mut wire,
            &mut client_gone,
        )
        .await;

        assert!(commit_tx.is_none(), "the verdict channel must be consumed");
        assert!(
            hold.is_none(),
            "the orphaned pump must discard held frames instead of flushing"
        );
        assert!(
            activity.is_none(),
            "an orphaned pump must not publish a first event after the end"
        );
        assert!(
            client_gone,
            "the pump must stop delivering to a response nobody owns"
        );
    }
}
