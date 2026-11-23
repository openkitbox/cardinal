//! Pure Cloud Code inference envelope and response unwrapping.
//!
//! The relay owns the request lifecycle and token headers; this module only
//! converts the Gemini wire body to and from Cloud Code's outer JSON object.
//! Streaming responses are unwrapped one SSE frame at a time.

use bytes::Bytes;
use serde_json::Value;

use crate::protocol::sse::RawFrame;
use crate::protocol::{Prepared, ProtocolError};

/// Wrap one prepared Gemini request in the Cloud Code inference envelope.
///
/// `prepared.body` is consumed and replaced with the envelope bytes. The
/// existing request metadata (URL, streaming flag, and headers) is retained.
pub fn wrap_request(
    mut prepared: Prepared,
    project: &str,
    request_id: &str,
    model: &str,
) -> Result<Prepared, ProtocolError> {
    if project.trim().is_empty() || request_id.trim().is_empty() || model.trim().is_empty() {
        return Err(ProtocolError::InvalidRequest);
    }
    let request: Value =
        serde_json::from_slice(&prepared.body).map_err(|_| ProtocolError::InvalidRequest)?;
    if !request.is_object() {
        return Err(ProtocolError::InvalidRequest);
    }
    let envelope = serde_json::json!({
        "project": project,
        "requestId": request_id,
        "request": request,
        "model": model,
        "userAgent": "antigravity",
        "requestType": "agent"
    });
    prepared.body =
        Bytes::from(serde_json::to_vec(&envelope).map_err(|_| ProtocolError::InvalidRequest)?);
    Ok(prepared)
}

/// Remove Cloud Code's outer response object from a complete response body.
pub fn unwrap_response(body: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let value: Value =
        serde_json::from_slice(body).map_err(|_| ProtocolError::InvalidUpstreamResponse)?;
    let response = value
        .as_object()
        .and_then(|object| object.get("response"))
        .ok_or(ProtocolError::InvalidUpstreamResponse)?;
    serde_json::to_vec(response).map_err(|_| ProtocolError::InvalidUpstreamResponse)
}

/// Unwrap one Cloud Code SSE payload without changing its event or id.
pub fn unwrap_sse_frame(frame: &RawFrame) -> Result<RawFrame, ProtocolError> {
    if frame.data.iter().all(u8::is_ascii_whitespace) {
        return Ok(frame.clone());
    }
    let value: Value =
        serde_json::from_slice(&frame.data).map_err(|_| ProtocolError::InvalidUpstreamResponse)?;
    let response = value
        .as_object()
        .and_then(|object| object.get("response"))
        .ok_or(ProtocolError::InvalidUpstreamResponse)?;
    let data = serde_json::to_vec(response).map_err(|_| ProtocolError::InvalidUpstreamResponse)?;
    Ok(RawFrame {
        event: frame.event.clone(),
        id: frame.id.clone(),
        data: Bytes::from(data),
    })
}
