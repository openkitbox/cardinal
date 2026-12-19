//! Bounded payload rendering and the diagnostic body-capture bridge.

use crate::body_log::BodyLog;
use crate::body_log::CapturedBodies;
use serde_json::Value;
use std::borrow::Cow;
/// Payload logs are truncated: bodies can carry whole conversations.
pub(super) const MAX_PAYLOAD_LOG_BYTES: usize = 64 * 1024;

/// The tracing target for payload logs — RUST_LOG can tune it independently
/// (`gateway::payload=off` silences bodies without hiding the relay's warns).
pub(super) const PAYLOAD_TARGET: &str = "gateway::payload";

/// Char-boundary-safe truncation (slicing a multibyte char would panic).
/// Payload-log rendering cap: one small slack above body_log's capture limit,
/// so the capture's own boundary-accurate cut still sees the same bytes an
/// unbounded render would have given it.
pub(super) const PAYLOAD_RENDER_LIMIT: usize = crate::body_log::CALL_BODY_LIMIT + 4;

/// A bounded rendering of a JSON body for payload logging: `text` stops at
/// [`PAYLOAD_RENDER_LIMIT`] bytes while `total_bytes` keeps the true size for
/// the log line. A long-context body costs the capped buffer plus a counter —
/// never a second full copy of itself.
pub(super) struct RenderedPayload {
    pub(super) text: String,
    pub(super) total_bytes: usize,
}

/// A `Vec<u8>` sink that retains only the first `cap` bytes yet counts every
/// byte written, so the caller learns the full size without holding it.
pub(super) struct BoundedWriter {
    buf: Vec<u8>,
    cap: usize,
    total: usize,
}

impl BoundedWriter {
    fn new(cap: usize) -> Self {
        Self {
            buf: Vec::new(),
            cap,
            total: 0,
        }
    }
}

impl std::io::Write for BoundedWriter {
    fn write(&mut self, chunk: &[u8]) -> std::io::Result<usize> {
        self.total = self.total.saturating_add(chunk.len());
        let room = self.cap.saturating_sub(self.buf.len());
        self.buf.extend_from_slice(&chunk[..chunk.len().min(room)]);
        Ok(chunk.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Render a JSON body for payload logging, bounded (see [`RenderedPayload`]).
/// Serializing a `Value` into this always-OK writer cannot fail, so the
/// discarded `Result` is unreachable.
pub(super) fn render_payload_bounded(body: &Value) -> RenderedPayload {
    let mut writer = BoundedWriter::new(PAYLOAD_RENDER_LIMIT);
    let _ = serde_json::to_writer(&mut writer, body);
    // A cut can land inside a UTF-8 character; lossy decoding repairs the tail
    // (a stray U+FFFD in a diagnostic capture, never anything on the wire).
    let text = String::from_utf8(writer.buf)
        .unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned());
    RenderedPayload {
        text,
        total_bytes: writer.total,
    }
}

/// Cut a rendered payload down to the log-line cap. `total_bytes` is the FULL
/// body size — the caller may have rendered a bounded prefix (see
/// [`render_payload_bounded`]) while still owing the log the true total.
pub(super) fn truncate_payload(text: &str, total_bytes: usize) -> Cow<'_, str> {
    if text.len() <= MAX_PAYLOAD_LOG_BYTES {
        return Cow::Borrowed(text);
    }
    let end = text.floor_char_boundary(MAX_PAYLOAD_LOG_BYTES);
    Cow::Owned(format!(
        "{}… [truncated, {} bytes total]",
        &text[..end],
        total_bytes
    ))
}

/// Diagnostic body capture of one in-flight request: the
/// client body is snapshotted at dispatch entry; the response side lands when
/// the attempt settles. Carried through the attempt loop and consumed by
/// whichever terminal path persists the final row.
pub(crate) struct RequestCapture {
    pub(super) request_text: String,
    pub(super) request_truncated: bool,
    pub(super) streaming: bool,
    pub(super) started: jiff::Timestamp,
}
/// Attach the captured bodies to the settling dispatch, keyed by its request
/// id (`req_<uuid>`): the ledger writer batches inserts, so no DB row id exists
/// at capture time. Failover writes one row per attempt, and only the settled
/// request carries bodies (intermediate failures stay uncaptured on purpose).
pub(super) fn push_capture(
    body_log: &BodyLog,
    request_id: &str,
    capture: RequestCapture,
    response: Option<(String, bool)>,
) {
    let (response, response_truncated) = match response {
        Some((text, truncated)) => (Some(text), truncated),
        None => (None, false),
    };
    // Credentials can ride inside the captured bodies (auth translations,
    // upstream error echoes): the payload log is operator-readable, so mask
    // secrets before they ever hit disk.
    let request = crate::body_log::mask_secrets(capture.request_text);
    let response = response.map(crate::body_log::mask_secrets);
    body_log.push(
        request_id,
        CapturedBodies {
            request,
            response,
            request_truncated: capture.request_truncated,
            response_truncated,
            streaming: capture.streaming,
            captured_at: capture.started,
        },
    );
}
