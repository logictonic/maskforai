//! SSE streaming rehydration and OpenAI Responses WebSocket tunnel masking.

use crate::config::Config;
use crate::mask;
use crate::patterns::{CompiledCustomPatterns, MaskOptions, MaskResult, Sensitivity};
use crate::proxy::{build_upstream_url, redact_uri_for_log, ProxyState};
use crate::whistledown::WhistledownMap;
use axum::extract::ws::{Message as AxumWsMsg, WebSocket};
use axum::http::HeaderMap;
use futures::stream::StreamExt;
use futures::SinkExt;
use serde_json::Value;
use std::sync::Arc;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

/// SSE rehydrator: incrementally decodes UTF-8 bytes, guards split `[[...]]` placeholders,
/// and restores original values (JSON-escaped inside `data:` lines) without corrupting JSON.
pub(crate) struct SseRehydrator {
    map: WhistledownMap,
    byte_buf: Vec<u8>,
    text_buf: String,
    hold_tail_bytes: usize,
}

impl SseRehydrator {
    pub(crate) fn new(map: WhistledownMap) -> Self {
        Self {
            map,
            byte_buf: Vec::new(),
            text_buf: String::new(),
            hold_tail_bytes: 64,
        }
    }

    fn restore_sse_segment(&self, segment: &str) -> String {
        let mut out = String::with_capacity(segment.len());
        for chunk in segment.split_inclusive('\n') {
            let trimmed = chunk.trim_start();
            if trimmed.starts_with("data:") {
                out.push_str(&self.map.restore_json_escaped(chunk));
            } else {
                out.push_str(&self.map.restore(chunk));
            }
        }
        out
    }

    pub(crate) fn process_bytes(&mut self, bytes: &[u8]) -> String {
        self.byte_buf.extend_from_slice(bytes);
        let valid_len = match std::str::from_utf8(&self.byte_buf) {
            Ok(_) => self.byte_buf.len(),
            Err(e) => e.valid_up_to(),
        };
        if valid_len > 0 {
            let valid_str = std::str::from_utf8(&self.byte_buf[..valid_len])
                .expect("valid_up_to guarantees valid UTF-8");
            self.text_buf.push_str(valid_str);
            self.byte_buf.drain(..valid_len);
        }

        if self.text_buf.len() <= self.hold_tail_bytes {
            return String::new();
        }

        let raw_emit_end = self.text_buf.len() - self.hold_tail_bytes;
        let mut emit_end = self.text_buf.floor_char_boundary(raw_emit_end);
        if emit_end == 0 && raw_emit_end > 0 {
            emit_end = self.text_buf.ceil_char_boundary(raw_emit_end);
        }

        // Prefer splitting on a newline boundary so complete `data:` lines are restored atomically.
        let mut split_at = self.text_buf[..emit_end]
            .rfind('\n')
            .map(|p| p + 1)
            .unwrap_or(emit_end);

        // Guard against splitting inside an incomplete `[[...` token (or a `[` right at the edge).
        if let Some(open_pos) = self.text_buf[..split_at].rfind("[[") {
            if !self.text_buf[open_pos..split_at].contains("]]") {
                split_at = open_pos;
            }
        } else if split_at > 0 && self.text_buf.as_bytes()[split_at - 1] == b'[' {
            split_at -= 1;
        }

        if split_at == 0 {
            return String::new();
        }

        let to_emit = self.text_buf[..split_at].to_string();
        self.text_buf.drain(..split_at);
        self.restore_sse_segment(&to_emit)
    }

    pub(crate) fn flush(&mut self) -> String {
        if !self.byte_buf.is_empty() {
            let rem = String::from_utf8_lossy(&self.byte_buf);
            self.text_buf.push_str(&rem);
            self.byte_buf.clear();
        }
        let to_emit = std::mem::take(&mut self.text_buf);
        self.restore_sse_segment(&to_emit)
    }
}

fn https_to_ws_url(https_url: &str) -> Option<String> {
    if let Some(rest) = https_url.strip_prefix("https://") {
        Some(format!("wss://{}", rest))
    } else {
        https_url
            .strip_prefix("http://")
            .map(|rest| format!("ws://{}", rest))
    }
}

pub(crate) fn mask_ws_text_frame(
    text: &str,
    config: &Config,
    custom_patterns: &CompiledCustomPatterns,
    wmap: Option<&mut WhistledownMap>,
) -> Result<String, String> {
    let Ok(mut json) = serde_json::from_str::<Value>(text) else {
        return Ok(text.to_string());
    };
    if !config.dry_run {
        if let Some(map) = wmap {
            map.apply_responses(&mut json);
        }
    }
    let opts = MaskOptions {
        min_score: config.min_score,
        allowlist: &config.allowlist,
        sensitivity: Sensitivity::parse(&config.sensitivity),
        custom_patterns: Some(custom_patterns),
    };
    let block_res = mask::mask_responses_request_body_with_options(&mut json, &opts, &mut None);
    if !config.dry_run {
        if let Some(MaskResult::Blocked { mask_type, .. }) = block_res {
            return Err(mask_type);
        }
        return serde_json::to_string(&json).map_err(|_| "serialization_error".to_string());
    }
    Ok(text.to_string())
}

pub(crate) fn restore_ws_text_frame(text: &str, wmap: &WhistledownMap) -> String {
    if !wmap.has_mappings() {
        return text.to_string();
    }
    if serde_json::from_str::<Value>(text).is_ok() {
        wmap.restore_json_escaped(text)
    } else {
        wmap.restore(text)
    }
}

pub(crate) async fn tunnel_openai_responses_ws(
    state: ProxyState,
    client: WebSocket,
    client_uri: axum::http::Uri,
    client_headers: HeaderMap,
) {
    let upstream_https = build_upstream_url(state.config.as_ref(), &client_uri);
    let Some(upstream_ws) = https_to_ws_url(&upstream_https) else {
        tracing::error!(%upstream_https, "WebSocket tunnel requires upstream URL starting with http:// or https://");
        return;
    };

    let uri: http::Uri = match upstream_ws.parse() {
        Ok(u) => u,
        Err(e) => {
            tracing::error!(error = %e, "invalid WebSocket URI");
            return;
        }
    };

    let mut builder = tokio_tungstenite::tungstenite::ClientRequestBuilder::new(uri);

    // Intentionally exclude `sec-websocket-extensions` (prevents `permessage-deflate` bypass)
    // and `x-forwarded-*` spoofing headers.
    for name in [
        axum::http::header::AUTHORIZATION.as_str(),
        "x-api-key",
        "openai-organization",
        "openai-beta",
        axum::http::header::USER_AGENT.as_str(),
        axum::http::header::SEC_WEBSOCKET_PROTOCOL.as_str(),
    ] {
        if let Some(val) = client_headers.get(name) {
            if let Ok(s) = val.to_str() {
                builder = builder.with_header(name, s);
            }
        }
    }

    let ws_req = match builder.into_client_request() {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, "failed to build upstream WebSocket request");
            return;
        }
    };

    let (upstream, _resp) = match tokio_tungstenite::connect_async(ws_req).await {
        Ok(x) => x,
        Err(e) => {
            tracing::error!(error = %e, "upstream WebSocket connect failed");
            return;
        }
    };

    tracing::info!(
        path = %redact_uri_for_log(&client_uri),
        "OpenAI Responses WebSocket tunnel established"
    );

    use tokio_tungstenite::tungstenite::Message as TungMsg;

    let shared_wmap: Option<Arc<tokio::sync::Mutex<WhistledownMap>>> =
        if state.config.whistledown && !state.config.dry_run {
            Some(Arc::new(tokio::sync::Mutex::new(WhistledownMap::new(
                state.whistledown_patterns.clone(),
                state.config.allowlist.clone(),
            ))))
        } else {
            None
        };

    let (mut up_write, mut up_read) = upstream.split();
    let (mut cx_write, mut cx_read) = client.split();

    let cfg_in = state.config.clone();
    let custom_in = state.custom_patterns.clone();
    let wmap_in = shared_wmap.clone();
    let client_to_upstream = async move {
        while let Some(msg) = cx_read.next().await {
            let Ok(msg) = msg else { break };
            let tung = match msg {
                AxumWsMsg::Text(t) => {
                    if t.len() > cfg_in.max_body_bytes {
                        tracing::warn!(len = t.len(), "WS text frame exceeded max_body_bytes");
                        let _ = up_write
                            .send(TungMsg::Close(Some(
                                tokio_tungstenite::tungstenite::protocol::CloseFrame {
                                    code: tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Size,
                                    reason: std::borrow::Cow::Borrowed("frame too large"),
                                },
                            )))
                            .await;
                        break;
                    }
                    let masked_res = if let Some(lock) = &wmap_in {
                        let mut guard = lock.lock().await;
                        mask_ws_text_frame(&t, &cfg_in, &custom_in, Some(&mut *guard))
                    } else {
                        mask_ws_text_frame(&t, &cfg_in, &custom_in, None)
                    };
                    match masked_res {
                        Ok(masked) => TungMsg::Text(masked),
                        Err(mask_type) => {
                            tracing::warn!(mask_type = %mask_type, "WS frame blocked by policy");
                            let _ = up_write
                                .send(TungMsg::Close(Some(
                                    tokio_tungstenite::tungstenite::protocol::CloseFrame {
                                        code: tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Policy,
                                        reason: std::borrow::Cow::Borrowed("blocked sensitive content"),
                                    },
                                )))
                                .await;
                            break;
                        }
                    }
                }
                AxumWsMsg::Binary(b) => {
                    if b.len() > cfg_in.max_body_bytes {
                        tracing::warn!(len = b.len(), "WS binary frame exceeded max_body_bytes");
                        break;
                    }
                    TungMsg::Binary(b)
                }
                AxumWsMsg::Ping(p) => TungMsg::Ping(p),
                AxumWsMsg::Pong(p) => TungMsg::Pong(p),
                AxumWsMsg::Close(f) => TungMsg::Close(f.map(|c| {
                    tokio_tungstenite::tungstenite::protocol::CloseFrame {
                        code: c.code.into(),
                        reason: std::borrow::Cow::Owned(c.reason.into_owned()),
                    }
                })),
            };
            if up_write.send(tung).await.is_err() {
                break;
            }
        }
        let _ = up_write.close().await;
    };

    let wmap_out = shared_wmap;
    let upstream_to_client = async move {
        while let Some(msg) = up_read.next().await {
            let Ok(msg) = msg else { break };
            let axum_msg = match msg {
                TungMsg::Text(t) => {
                    let restored = if let Some(lock) = &wmap_out {
                        let guard = lock.lock().await;
                        restore_ws_text_frame(&t, &guard)
                    } else {
                        t
                    };
                    AxumWsMsg::Text(restored)
                }
                TungMsg::Binary(b) => AxumWsMsg::Binary(b),
                TungMsg::Ping(p) => AxumWsMsg::Ping(p),
                TungMsg::Pong(p) => AxumWsMsg::Pong(p),
                TungMsg::Close(f) => AxumWsMsg::Close(f.map(|c| axum::extract::ws::CloseFrame {
                    code: c.code.into(),
                    reason: std::borrow::Cow::Owned(c.reason.into_owned()),
                })),
                TungMsg::Frame(_) => continue,
            };
            if cx_write.send(axum_msg).await.is_err() {
                break;
            }
        }
        let _ = cx_write.close().await;
    };

    tokio::join!(client_to_upstream, upstream_to_client);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        FilterLogLevel, PatternsConfig, ProviderType, WhistledownPatternDef, DEFAULT_MAX_BODY_BYTES,
    };
    use crate::whistledown::WhistledownPatternSet;

    fn cfg(upstream: &str, ptype: ProviderType) -> Config {
        Config {
            provider_name: "t".into(),
            provider_type: ptype,
            port: 1,
            upstream_url: upstream.into(),
            bind: "127.0.0.1".into(),
            filter_log: FilterLogLevel::Off,
            min_score: 0.0,
            allowlist: vec![],
            audit_log: false,
            custom_patterns: PatternsConfig::default(),
            whistledown: true,
            sensitivity: "medium".into(),
            dry_run: false,
            web_port: 0,
            http1_only: false,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        }
    }

    #[test]
    fn sse_rehydrator_handles_split_utf8_split_token_and_json_quotes() {
        let cfg = PatternsConfig {
            whistledown_pattern: vec![WhistledownPatternDef {
                regex: r#"Q"VAL\\X"#.to_string(),
                entity_type: "QTOK".to_string(),
            }],
            ..Default::default()
        };
        let set = WhistledownPatternSet::compile_from_patterns_config(&cfg);
        let mut map = WhistledownMap::new(Arc::new(set), vec![]);
        let mut body = serde_json::json!({
            "messages": [{"role": "user", "content": r#"Mail user@test.com and Q"VAL\X"#}]
        });
        map.apply(&mut body);

        let mut rehydrator = SseRehydrator::new(map);
        let full = "data: {\"text\":\"Привет [[EMAIL_1]] и [[QTOK_1]]\"}\n\n";
        let bytes = full.as_bytes();
        let cut1 = "data: {\"text\":\"При".len() + 1;
        let cut2 = full.find("[[EMAIL_1]]").unwrap() + 4;
        let mut out = String::new();
        out.push_str(&rehydrator.process_bytes(&bytes[..cut1]));
        out.push_str(&rehydrator.process_bytes(&bytes[cut1..cut2]));
        out.push_str(&rehydrator.process_bytes(&bytes[cut2..]));
        out.push_str(&rehydrator.flush());

        assert!(out.contains("Привет user@test.com"), "got: {}", out);
        assert!(!out.contains('\u{FFFD}'), "UTF-8 corrupted: {}", out);
        assert!(!out.contains("[[EMAIL_1]]"), "token leaked: {}", out);
        let json_line = out.trim().strip_prefix("data: ").unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(json_line).expect("SSE JSON must stay valid");
        assert_eq!(
            parsed["text"].as_str().unwrap(),
            "Привет user@test.com и Q\"VAL\\X"
        );
    }

    #[test]
    fn ws_frame_helpers_mask_and_restore() {
        let c = cfg("https://api.openai.com/v1", ProviderType::Openai);
        let custom = CompiledCustomPatterns::default();
        let mut map = WhistledownMap::test_builtins();
        let incoming = r#"{"type":"response.create","input":[{"role":"user","content":"Reach ops@corp.com"}]}"#;
        let masked = mask_ws_text_frame(incoming, &c, &custom, Some(&mut map)).unwrap();
        assert!(masked.contains("[[EMAIL_1]]"), "got: {}", masked);
        assert!(!masked.contains("ops@corp.com"), "got: {}", masked);

        let reply = r#"{"type":"response.output_text.delta","delta":"[[EMAIL_1]]"}"#;
        let restored = restore_ws_text_frame(reply, &map);
        assert!(restored.contains("ops@corp.com"), "got: {}", restored);
    }
}
