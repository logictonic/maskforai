//! HTTP proxy logic: mask request body and forward to upstream.
//! Supports whistledown (reversible masking), dry-run, and SSE streaming modes.
//! Part of MaskForAI.

use crate::config::{Config, FilterLogLevel, ProviderType};
use crate::filter_log::FilterLogger;
use crate::mask;
use crate::patterns::{CompiledCustomPatterns, MaskOptions, MaskResult, Sensitivity};
use crate::web::WebState;
use crate::whistledown::{WhistledownMap, WhistledownPatternSet};
use crate::ws_sse::{tunnel_openai_responses_ws, SseRehydrator};
use axum::body::Bytes;
use axum::extract::FromRequestParts;
use axum::extract::{State, WebSocketUpgrade};
use axum::http::{HeaderMap, HeaderName, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use futures::stream::StreamExt;
use reqwest::{Client, NoProxy, Proxy};
use serde_json::Value;
use std::sync::Arc;
use tracing::info;

/// Shared proxy state.
#[derive(Clone)]
pub struct ProxyState {
    pub config: Arc<Config>,
    pub client: Client,
    pub web_state: Option<WebState>,
    pub whistledown_patterns: Arc<WhistledownPatternSet>,
    pub custom_patterns: Arc<CompiledCustomPatterns>,
}

fn first_env(names: &[&'static str]) -> Option<String> {
    for name in names {
        if let Ok(v) = std::env::var(name) {
            let t = v.trim();
            if !t.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

fn no_proxy_value() -> Option<NoProxy> {
    first_env(&["NO_PROXY", "no_proxy"])
        .as_ref()
        .and_then(|s| NoProxy::from_string(s))
}

fn base_client_builder(config: &Config) -> reqwest::ClientBuilder {
    let mut b = Client::builder().redirect(reqwest::redirect::Policy::none());
    if config.http1_only {
        b = b.http1_only();
    }
    b
}

/// Build reqwest with explicit `HTTP(S)_PROXY` / `ALL_PROXY` from the environment.
/// `reqwest` only applies the default system/env proxy matcher if you never call
/// [`ClientBuilder::proxy`]; that path is easy to get wrong, so we configure proxies
/// explicitly when any of the usual env vars is set.
/// Redirects are always disabled so upstream 30x responses never leak auth headers.
fn build_reqwest_from_env(config: &Config) -> reqwest::Client {
    let no = no_proxy_value();

    if let Some(url) = first_env(&["ALL_PROXY", "all_proxy"]) {
        match Proxy::all(&url) {
            Ok(p) => {
                if let Ok(c) = base_client_builder(config)
                    .proxy(p.no_proxy(no.clone()))
                    .build()
                {
                    return c;
                }
                tracing::warn!(
                    "Failed to build client with ALL_PROXY; trying HTTP/HTTPS or default"
                );
            }
            Err(e) => tracing::warn!(error = %e, "Invalid ALL_PROXY"),
        }
    }

    let mut b = base_client_builder(config);
    let mut n = 0;
    if let Some(url) = first_env(&["HTTP_PROXY", "http_proxy"]) {
        match Proxy::http(&url) {
            Ok(p) => {
                b = b.proxy(p.no_proxy(no.clone()));
                n += 1;
            }
            Err(e) => tracing::warn!(error = %e, "Invalid HTTP_PROXY"),
        }
    }
    if let Some(url) = first_env(&["HTTPS_PROXY", "https_proxy"]) {
        match Proxy::https(&url) {
            Ok(p) => {
                b = b.proxy(p.no_proxy(no));
                n += 1;
            }
            Err(e) => tracing::warn!(error = %e, "Invalid HTTPS_PROXY"),
        }
    }
    if n == 0 {
        return base_client_builder(config)
            .build()
            .expect("Failed to create HTTP client");
    }
    b.build()
        .expect("Failed to create HTTP client with explicit env proxies")
}

impl ProxyState {
    pub fn new(config: Config) -> Self {
        let has_proxy_env = first_env(&[
            "ALL_PROXY",
            "all_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
        ])
        .is_some();
        if has_proxy_env {
            tracing::info!(
                provider = %config.provider_name,
                "Upstream HTTP client: using HTTP_PROXY / HTTPS_PROXY / ALL_PROXY from process environment (URLs not logged)"
            );
        }
        let client = build_reqwest_from_env(&config);
        if config.http1_only {
            tracing::info!(
                provider = %config.provider_name,
                "Upstream HTTP client: HTTP/1.1 only (MASKFORAI_HTTP1_ONLY)"
            );
        }
        let whistledown_patterns = Arc::new(WhistledownPatternSet::compile_from_patterns_config(
            &config.custom_patterns,
        ));
        let custom_patterns = Arc::new(CompiledCustomPatterns::compile(
            &config.custom_patterns.pattern,
        ));
        Self {
            config: Arc::new(config),
            client,
            web_state: None,
            whistledown_patterns,
            custom_patterns,
        }
    }

    pub fn with_web_state(mut self, web_state: WebState) -> Self {
        self.web_state = Some(web_state);
        self
    }
}

/// Redact sensitive query parameters (`?key=`, `?api_key=`, `?token=`, etc.) before logging URIs.
pub fn redact_uri_for_log(uri: &axum::http::Uri) -> String {
    let path = uri.path();
    let Some(query) = uri.query() else {
        return path.to_string();
    };
    let sanitized: Vec<String> = query
        .split('&')
        .map(|pair| {
            let mut parts = pair.splitn(2, '=');
            let k = parts.next().unwrap_or("");
            let kl = k.to_ascii_lowercase();
            let sensitive = matches!(
                kl.as_str(),
                "key" | "api_key" | "apikey" | "token" | "access_token" | "auth" | "secret"
            );
            match parts.next() {
                Some(_) if sensitive => format!("{}=[REDACTED]", k),
                Some(v) => format!("{}={}", k, v),
                None => k.to_string(),
            }
        })
        .collect();
    format!("{}?{}", path, sanitized.join("&"))
}

/// Drop hop-by-hop / framing headers before attaching a new streamed body.
/// Hyper sets `Transfer-Encoding` for the client; forwarding upstream
/// `Connection`, `Transfer-Encoding`, or `Content-Length` breaks some clients (e.g. SSE consumers).
fn sanitize_streaming_response_headers(headers: &mut HeaderMap) {
    headers.remove(axum::http::header::CONNECTION);
    headers.remove(axum::http::header::TRANSFER_ENCODING);
    headers.remove(axum::http::header::CONTENT_LENGTH);
    headers.remove(HeaderName::from_static("keep-alive"));
    headers.remove(axum::http::header::TE);
    headers.remove(axum::http::header::TRAILER);
    headers.remove(axum::http::header::UPGRADE);
}

/// Compose upstream URL from configured base and the client request URI.
///
/// Maps bare `/responses` (used by some Codex transports) to `/v1/responses`.  
/// If `upstream_url` ends with `/v1` and the path already starts with `/v1/`, strips the
/// duplicate segment so we never request `/v1/v1/...`.
pub(crate) fn build_upstream_url(config: &Config, uri: &axum::http::Uri) -> String {
    let base = config.upstream_url.trim_end_matches('/');
    let mut path = uri.path().to_string();
    let query = uri.query().map(|q| format!("?{}", q)).unwrap_or_default();

    if config.provider_type == ProviderType::Openai && path == "/responses" {
        path = "/v1/responses".to_string();
    }

    let path_for_join = if base.ends_with("/v1") && path.starts_with("/v1/") {
        path.strip_prefix("/v1")
            .map(|p| format!("/{}", p.trim_start_matches('/')))
            .unwrap_or(path)
    } else {
        path
    };

    format!("{}{}{}", base, path_for_join, query)
}

fn is_openai_responses_path(path: &str) -> bool {
    path == "/responses"
        || path.ends_with("/responses")
        || path == "/v1/responses"
        || path.ends_with("/v1/responses")
}

fn is_gemini_path(path: &str) -> bool {
    path.ends_with(":generateContent")
        || path.ends_with(":streamGenerateContent")
        || path.ends_with(":countTokens")
        || path == "/interactions"
        || path.ends_with("/interactions")
}

/// HTTP entry for every provider listener. When `provider_type` is Openai and the request is a
/// valid GET WebSocket upgrade on the Responses API paths, tunnels to upstream `wss://`; otherwise
/// delegates to [`proxy_handler`].
pub async fn openai_smart_proxy(
    State(state): State<ProxyState>,
    req: Request<axum::body::Body>,
) -> Response {
    if state.config.provider_type != ProviderType::Openai {
        return proxy_handler(State(state), req).await;
    }

    let (mut parts, body) = req.into_parts();
    let path = parts.uri.path().to_string();
    if parts.method == axum::http::Method::GET && is_openai_responses_path(&path) {
        let uri = parts.uri.clone();
        let client_headers = parts.headers.clone();
        if let Ok(ws_up) = WebSocketUpgrade::from_request_parts(&mut parts, &state).await {
            return ws_up
                .on_upgrade(move |socket| {
                    let st = state.clone();
                    async move { tunnel_openai_responses_ws(st, socket, uri, client_headers).await }
                })
                .into_response();
        }
    }

    let req = Request::from_parts(parts, body);
    proxy_handler(State(state), req).await
}

/// Proxy handler: intercept, mask, and forward.
pub async fn proxy_handler(
    State(state): State<ProxyState>,
    req: Request<axum::body::Body>,
) -> Response {
    let path = req.uri().path().to_string();
    let safe_uri_log = redact_uri_for_log(req.uri());
    let method = req.method().as_str().to_string();
    let provider_tag = format!("[{}]", state.config.provider_name);
    let request_label = format!("{} {} {}", provider_tag, method, safe_uri_log);
    let content_type = req
        .headers()
        .get("content-type")
        .cloned()
        .unwrap_or_else(|| axum::http::HeaderValue::from_static("application/json"));

    info!(
        provider = %state.config.provider_name,
        provider_type = %state.config.provider_type.as_str(),
        %method,
        uri = %safe_uri_log,
        "Proxying request"
    );

    if let Some(web_state) = &state.web_state {
        web_state.send_log(&format!("[request] {}", request_label));
    }

    let is_claude_messages = path == "/v1/messages"
        || path.ends_with("/v1/messages")
        || path == "/v1/messages/count_tokens"
        || path.ends_with("/v1/messages/count_tokens");
    let is_openai_chat = path == "/v1/chat/completions" || path.ends_with("/v1/chat/completions");
    let is_responses = path == "/responses"
        || path.ends_with("/responses")
        || path == "/v1/responses"
        || path.ends_with("/v1/responses");
    let is_gemini = is_gemini_path(&path);

    let is_messages = match state.config.provider_type {
        ProviderType::Claude => is_claude_messages,
        ProviderType::Openai => is_openai_chat,
        ProviderType::Gemini => false,
        ProviderType::Compatible => is_claude_messages || is_openai_chat,
    };

    let is_gemini_masked = match state.config.provider_type {
        ProviderType::Gemini | ProviderType::Compatible => is_gemini,
        ProviderType::Claude | ProviderType::Openai => false,
    };

    let is_responses_masked = match state.config.provider_type {
        ProviderType::Openai | ProviderType::Compatible => is_responses,
        ProviderType::Claude | ProviderType::Gemini => false,
    };

    let is_masked_path = is_messages || is_responses_masked || is_gemini_masked;

    let upstream = build_upstream_url(&state.config, req.uri());

    // Forward headers while stripping hop-by-hop and spoofing headers.
    let mut forwarded_headers = req.headers().clone();
    for hdr in [
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "forwarded",
    ] {
        forwarded_headers.remove(hdr);
    }
    // Prevent compressed upstream bodies when Whistledown needs to inspect/restore text.
    if is_masked_path && state.config.whistledown && !state.config.dry_run {
        forwarded_headers.remove(axum::http::header::ACCEPT_ENCODING);
    }

    let upstream_req = state
        .client
        .request(req.method().clone(), &upstream)
        .headers(forwarded_headers);

    let body = match axum::body::to_bytes(req.into_body(), state.config.max_body_bytes).await {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(error = %e, max_bytes = state.config.max_body_bytes, "Request body rejected");
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                "Request body too large or unreadable",
            )
                .into_response();
        }
    };

    let dry_run = state.config.dry_run;
    let should_collect_events = state.web_state.is_some() || state.config.filter_log.is_enabled();
    let should_emit_filter_logs = state.config.filter_log.is_enabled();
    let logger_detailed = state.config.filter_log == FilterLogLevel::Detailed;
    let mut logger = if should_collect_events {
        Some(if should_emit_filter_logs && state.config.audit_log {
            FilterLogger::with_audit(logger_detailed)
        } else {
            FilterLogger::new(logger_detailed)
        })
    } else {
        None
    };
    let mut request_masked = false;
    let mut mask_types: Vec<String> = Vec::new();

    let (body_to_send, whistledown_map) = if is_masked_path {
        if let Ok(mut json) = serde_json::from_slice::<Value>(&body) {
            let min_score = state.config.min_score;
            let allowlist = &state.config.allowlist;
            let whistledown_enabled = state.config.whistledown;

            // Whistledown: reversible tokens on Messages, chat completions, Responses, or Gemini API shapes.
            let wmap = if whistledown_enabled
                && !dry_run
                && (is_messages || is_responses_masked || is_gemini_masked)
            {
                let mut map = WhistledownMap::new(
                    state.whistledown_patterns.clone(),
                    state.config.allowlist.clone(),
                );
                if is_messages {
                    map.apply(&mut json);
                } else if is_gemini_masked {
                    map.apply_gemini(&mut json);
                } else {
                    map.apply_responses(&mut json);
                }
                if map.has_mappings() {
                    tracing::info!(
                        path = %path,
                        count = map.mappings_count(),
                        tokens = %map.summary(),
                        "Whistledown applied"
                    );
                }
                Some(map)
            } else {
                None
            };

            // Standard masking: Messages API vs Responses API vs Gemini API structure
            let mask_opts = MaskOptions {
                min_score,
                allowlist,
                sensitivity: Sensitivity::parse(&state.config.sensitivity),
                custom_patterns: Some(&state.custom_patterns),
            };
            let block_result = if let Some(logger) = logger.as_mut() {
                let mut log = Some(&mut *logger);
                let block_result = if is_gemini_masked {
                    mask::mask_gemini_request_body_with_options(&mut json, &mask_opts, &mut log)
                } else if is_responses_masked {
                    mask::mask_responses_request_body_with_options(&mut json, &mask_opts, &mut log)
                } else {
                    mask::mask_request_body_with_options(&mut json, &mask_opts, &mut log)
                };
                let summary = logger.summary();
                request_masked = !summary.is_empty();
                mask_types = summary.keys().cloned().collect();

                if logger.has_events() {
                    if dry_run && should_emit_filter_logs {
                        tracing::info!(path = %path, "[DRY-RUN] would have masked");
                    }
                    if should_emit_filter_logs {
                        logger.emit(&path);
                    }
                    if let Some(web_state) = &state.web_state {
                        for event in logger.events() {
                            web_state.send_log(&format!("[mask] {} :: {}", request_label, event));
                        }
                    }
                }

                block_result
            } else if is_gemini_masked {
                mask::mask_gemini_request_body_with_options(&mut json, &mask_opts, &mut None)
            } else if is_responses_masked {
                mask::mask_responses_request_body_with_options(&mut json, &mask_opts, &mut None)
            } else {
                mask::mask_request_body_with_options(&mut json, &mask_opts, &mut None)
            };

            if !dry_run {
                if let Some(MaskResult::Blocked {
                    mask_type,
                    matched_sha256_prefix,
                }) = block_result
                {
                    tracing::warn!(
                        mask_type = %mask_type,
                        sha256_prefix = %matched_sha256_prefix,
                        path = %path,
                        "Request BLOCKED: sensitive content detected"
                    );
                    if let Some(web_state) = &state.web_state {
                        web_state.record_request(
                            &state.config.provider_name,
                            request_masked,
                            true,
                            &mask_types,
                        );
                        web_state.send_log(&format!(
                            "[blocked] {} :: {} detected",
                            request_label, mask_type
                        ));
                    }
                    return (
                        StatusCode::BAD_REQUEST,
                        format!("Request blocked: {} detected", mask_type),
                    )
                        .into_response();
                }
            }

            if let Some(web_state) = &state.web_state {
                web_state.record_request(
                    &state.config.provider_name,
                    request_masked,
                    false,
                    &mask_types,
                );
            }

            if dry_run {
                // In dry-run, send original body unmodified
                (body, None)
            } else {
                match serde_json::to_vec(&json) {
                    Ok(v) => (Bytes::from(v), wmap),
                    Err(e) => {
                        tracing::error!(error = %e, "Failed to serialize masked body");
                        return (StatusCode::INTERNAL_SERVER_ERROR, "Serialization error")
                            .into_response();
                    }
                }
            }
        } else {
            if let Some(web_state) = &state.web_state {
                web_state.record_request(&state.config.provider_name, false, false, &[]);
            }
            (body, None)
        }
    } else {
        if let Some(web_state) = &state.web_state {
            web_state.record_request(&state.config.provider_name, false, false, &[]);
        }
        (body, None)
    };

    let upstream_req = upstream_req
        .header("content-type", content_type)
        .body(body_to_send);

    let upstream_request = upstream_req
        .build()
        .expect("Failed to build upstream request");
    match state.client.execute(upstream_request).await {
        Ok(resp) => {
            let status = resp.status();
            if !status.is_success() {
                tracing::warn!(
                    provider = %state.config.provider_name,
                    path = %path,
                    status = %status,
                    "Upstream returned non-success status (Codex may retry and show 'high demand')"
                );
            }
            if let Some(web_state) = &state.web_state {
                let masked_suffix = if request_masked {
                    format!(" masked={}", mask_types.join(","))
                } else {
                    String::new()
                };
                web_state.send_log(&format!(
                    "[response] {} -> {}{}",
                    request_label, status, masked_suffix
                ));
            }
            let headers = resp.headers().clone();
            let is_sse = headers
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .map(|ct| ct.contains("text/event-stream"))
                .unwrap_or(false);

            if let Some(wmap) = whistledown_map {
                if is_sse && wmap.has_mappings() {
                    // SSE streaming rehydration with overlap buffer
                    let mut rehydrator = SseRehydrator::new(wmap);
                    let byte_stream = resp.bytes_stream();

                    let mapped_stream = byte_stream
                        .map(|r| r.map(Some))
                        .chain(futures::stream::once(async {
                            Ok::<_, reqwest::Error>(None)
                        }))
                        .map(move |chunk_result| {
                            match chunk_result {
                                Ok(Some(bytes)) => {
                                    let output = rehydrator.process_bytes(&bytes);
                                    Ok::<_, reqwest::Error>(Bytes::from(output))
                                }
                                Ok(None) => {
                                    // Stream ended — flush remaining buffer
                                    let output = rehydrator.flush();
                                    Ok(Bytes::from(output))
                                }
                                Err(e) => Err(e),
                            }
                        });

                    // We need to flush the buffer at the end
                    // Use a wrapper that flushes on stream end
                    let body = axum::body::Body::from_stream(mapped_stream);
                    let mut response = Response::new(body);
                    *response.status_mut() = status;
                    let mut resp_headers = headers;
                    sanitize_streaming_response_headers(&mut resp_headers);
                    *response.headers_mut() = resp_headers;
                    response
                } else if is_responses_masked && !wmap.has_mappings() {
                    // Streaming JSON/chunked Responses API: buffering the full body stalls Codex (RST).
                    let body = axum::body::Body::from_stream(resp.bytes_stream());
                    let mut response = Response::new(body);
                    *response.status_mut() = status;
                    let mut resp_headers = headers;
                    sanitize_streaming_response_headers(&mut resp_headers);
                    *response.headers_mut() = resp_headers;
                    response
                } else {
                    // Non-SSE whistledown with mappings: must buffer to restore tokens.
                    match resp.bytes().await {
                        Ok(body_bytes) => {
                            let body_str = String::from_utf8_lossy(&body_bytes);
                            let unmasked = wmap.restore(&body_str);
                            if wmap.has_mappings() {
                                tracing::info!(
                                    count = wmap.mappings_count(),
                                    "Whistledown restored tokens in response"
                                );
                            }
                            let mut response =
                                Response::new(axum::body::Body::from(unmasked.clone()));
                            *response.status_mut() = status;
                            *response.headers_mut() = headers;
                            response.headers_mut().remove("content-length");
                            response.headers_mut().insert(
                                "content-length",
                                axum::http::HeaderValue::from_str(&unmasked.len().to_string())
                                    .unwrap(),
                            );
                            response
                        }
                        Err(e) => {
                            tracing::error!(error = %e, "Failed to read upstream response for whistledown");
                            (StatusCode::BAD_GATEWAY, format!("Response error: {}", e))
                                .into_response()
                        }
                    }
                }
            } else {
                // Stream all non-whistledown replies, including `/responses` (Codex expects chunks).
                let body = axum::body::Body::from_stream(resp.bytes_stream());
                let mut response = Response::new(body);
                *response.status_mut() = status;
                let mut resp_headers = headers;
                sanitize_streaming_response_headers(&mut resp_headers);
                *response.headers_mut() = resp_headers;
                response
            }
        }
        Err(e) => {
            tracing::error!(error = ?e, "Upstream request failed");
            if let Some(web_state) = &state.web_state {
                web_state.send_log(&format!("[error] {} :: upstream {}", request_label, e));
            }
            (StatusCode::BAD_GATEWAY, format!("Upstream error: {}", e)).into_response()
        }
    }
}

#[cfg(test)]
mod build_upstream_url_tests {
    use super::{build_upstream_url, redact_uri_for_log};
    use crate::config::{
        Config, FilterLogLevel, PatternsConfig, ProviderType, DEFAULT_MAX_BODY_BYTES,
    };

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
            whistledown: false,
            sensitivity: "medium".into(),
            dry_run: false,
            web_port: 0,
            http1_only: false,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        }
    }

    #[test]
    fn openai_no_double_v1_when_base_has_v1() {
        let c = cfg("https://example/v1", ProviderType::Openai);
        let u: axum::http::Uri = "/v1/responses".parse().unwrap();
        assert_eq!(build_upstream_url(&c, &u), "https://example/v1/responses");
    }

    #[test]
    fn openai_bare_responses_becomes_v1() {
        let c = cfg("https://example", ProviderType::Openai);
        let u: axum::http::Uri = "/responses".parse().unwrap();
        assert_eq!(build_upstream_url(&c, &u), "https://example/v1/responses");
    }

    #[test]
    fn openai_bare_responses_with_base_suffix_v1() {
        let c = cfg("https://example/v1", ProviderType::Openai);
        let u: axum::http::Uri = "/responses".parse().unwrap();
        assert_eq!(build_upstream_url(&c, &u), "https://example/v1/responses");
    }

    #[test]
    fn compatible_keeps_bare_responses_path() {
        let c = cfg("https://example", ProviderType::Compatible);
        let u: axum::http::Uri = "/responses".parse().unwrap();
        assert_eq!(build_upstream_url(&c, &u), "https://example/responses");
    }

    #[test]
    fn redact_uri_masks_sensitive_query_params() {
        let u: axum::http::Uri =
            "/v1beta/models/gemini-2.5-flash:generateContent?alt=sse&key=AIzaSecretValue123"
                .parse()
                .unwrap();
        let redacted = redact_uri_for_log(&u);
        assert!(!redacted.contains("AIzaSecretValue123"));
        assert!(redacted.contains("alt=sse"));
        assert!(redacted.contains("key=[REDACTED]"));
    }
}
