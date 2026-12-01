//! Web UI API routes for MaskForAI configuration management.
//!
//! Provides REST API on a separate port for:
//! - Viewing/editing configuration
//! - Viewing masking statistics
//! - Managing custom patterns
//! - Viewing filter logs
//! - Live log streaming via WebSocket

use axum::body::Body;
use axum::extract::{ws, State, WebSocketUpgrade};
use axum::http::{Method, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::broadcast;

#[derive(Debug, Clone, Default, Serialize)]
pub struct ProviderStats {
    pub requests_total: u64,
    pub requests_masked: u64,
    pub requests_blocked: u64,
    pub masks_by_type: HashMap<String, u64>,
}

/// Stats tracked by the proxy.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ProxyStats {
    pub requests_total: u64,
    pub requests_masked: u64,
    pub requests_blocked: u64,
    pub masks_by_type: HashMap<String, u64>,
    pub by_provider: HashMap<String, ProviderStats>,
    pub uptime_secs: u64,
}

/// Snapshot of runtime settings exposed safely by `/api/config`.
#[derive(Debug, Clone, Serialize)]
pub struct WebConfigSnapshot {
    pub sensitivity: String,
    pub min_score: f32,
    pub whistledown: bool,
    pub dry_run: bool,
    pub audit_log: bool,
    pub filter_log: String,
}

/// Shared state for the web UI.
#[derive(Clone)]
pub struct WebState {
    pub stats: Arc<Mutex<ProxyStats>>,
    pub config_path: String,
    pub providers_path: String,
    pub providers: Arc<Vec<crate::config::ProviderInfo>>,
    pub log_tx: broadcast::Sender<String>,
    pub start_time: std::time::Instant,
    pub web_token: Option<String>,
    pub config_snapshot: WebConfigSnapshot,
    pub custom_patterns: crate::config::PatternsConfig,
    pub allowlist: Vec<String>,
}

impl WebState {
    pub fn new(runtime: &crate::config::RuntimeConfig) -> Self {
        let (log_tx, _) = broadcast::channel(256);
        Self {
            stats: Arc::new(Mutex::new(ProxyStats::default())),
            config_path: crate::config::PatternsConfig::config_path_string(),
            providers_path: runtime.providers_path.clone(),
            providers: Arc::new(runtime.provider_infos()),
            log_tx,
            start_time: std::time::Instant::now(),
            web_token: runtime.web_token.clone(),
            config_snapshot: WebConfigSnapshot {
                sensitivity: runtime.sensitivity.clone(),
                min_score: runtime.min_score,
                whistledown: runtime.whistledown,
                dry_run: runtime.dry_run,
                audit_log: runtime.audit_log,
                filter_log: format!("{:?}", runtime.filter_log),
            },
            custom_patterns: runtime.custom_patterns.clone(),
            allowlist: runtime.allowlist.clone(),
        }
    }

    /// Record a proxy request.
    pub fn record_request(
        &self,
        provider_name: &str,
        masked: bool,
        blocked: bool,
        mask_types: &[String],
    ) {
        if let Ok(mut stats) = self.stats.lock() {
            stats.requests_total += 1;
            if masked {
                stats.requests_masked += 1;
            }
            if blocked {
                stats.requests_blocked += 1;
            }
            for t in mask_types {
                *stats.masks_by_type.entry(t.clone()).or_insert(0) += 1;
            }

            let provider_stats = stats
                .by_provider
                .entry(provider_name.to_string())
                .or_default();
            provider_stats.requests_total += 1;
            if masked {
                provider_stats.requests_masked += 1;
            }
            if blocked {
                provider_stats.requests_blocked += 1;
            }
            for t in mask_types {
                *provider_stats.masks_by_type.entry(t.clone()).or_insert(0) += 1;
            }
        }
    }

    /// Send a log event to all WebSocket subscribers.
    pub fn send_log(&self, msg: &str) {
        let _ = self.log_tx.send(msg.to_string());
    }
}

fn is_loopback_host(host_header: &str) -> bool {
    let trimmed = host_header.trim();
    if trimmed.is_empty() {
        return false;
    }
    let host_only = if trimmed.starts_with('[') {
        trimmed
            .split(']')
            .next()
            .map(|h| format!("{}]", h))
            .unwrap_or_default()
    } else {
        trimmed.split(':').next().unwrap_or("").to_string()
    };
    matches!(
        host_only.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "[::1]" | "::1"
    )
}

fn is_loopback_origin(origin: &str) -> bool {
    let trimmed = origin.trim();
    if trimmed.eq_ignore_ascii_case("null") || trimmed.is_empty() {
        return false;
    }
    let rest = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"));
    let Some(rest) = rest else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    is_loopback_host(authority)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn security_guard(State(state): State<WebState>, req: Request<Body>, next: Next) -> Response {
    // 1. Block DNS rebinding via Host header check.
    let host_ok = req
        .headers()
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(is_loopback_host)
        .unwrap_or(false);
    if !host_ok {
        return (StatusCode::FORBIDDEN, "Forbidden: invalid Host header").into_response();
    }

    let path = req.uri().path();
    let is_mutating = matches!(
        *req.method(),
        Method::POST | Method::PUT | Method::DELETE | Method::PATCH
    );
    let is_ws = path.starts_with("/ws/");

    // 2. Block cross-origin and `Origin: null` CSRF on mutating endpoints and WebSocket logs.
    if is_mutating || is_ws {
        if let Some(origin) = req.headers().get(axum::http::header::ORIGIN) {
            let valid = origin
                .to_str()
                .ok()
                .map(is_loopback_origin)
                .unwrap_or(false);
            if !valid {
                return (StatusCode::FORBIDDEN, "Forbidden: cross-origin request").into_response();
            }
        }
        if let Some(sfs) = req.headers().get("sec-fetch-site") {
            let ok = sfs
                .to_str()
                .ok()
                .map(|v| {
                    let vl = v.trim().to_ascii_lowercase();
                    vl == "same-origin" || vl == "none"
                })
                .unwrap_or(false);
            if !ok {
                return (StatusCode::FORBIDDEN, "Forbidden: cross-site fetch").into_response();
            }
        }
    }

    // 3. Optional Bearer token auth when MASKFORAI_WEB_TOKEN is configured.
    if let Some(expected) = &state.web_token {
        if path.starts_with("/api/") || path.starts_with("/ws/") {
            let auth_header = req
                .headers()
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "));
            let authorized = auth_header
                .map(|tok| constant_time_eq(tok.as_bytes(), expected.as_bytes()))
                .unwrap_or(false);
            if !authorized {
                return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
            }
        }
    }

    next.run(req).await
}

/// Build the web UI router.
pub fn web_router(state: WebState) -> Router {
    Router::new()
        .route("/", get(index_handler))
        .route("/api/status", get(status_handler))
        .route("/api/stats", get(stats_handler))
        .route("/api/providers", get(get_providers_handler))
        .route("/api/config", get(get_config_handler))
        .route("/api/config", post(update_config_handler))
        .route("/api/patterns", get(get_patterns_handler))
        .route("/api/patterns", post(add_pattern_handler))
        .route("/api/patterns/{index}", delete(delete_pattern_handler))
        .route("/api/allowlist", get(get_allowlist_handler))
        .route("/api/allowlist", post(add_allowlist_handler))
        .route("/api/allowlist/{value}", delete(delete_allowlist_handler))
        .route("/api/test", post(test_mask_handler))
        .route("/ws/logs", get(ws_logs_handler))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_guard,
        ))
        .with_state(state)
}

async fn index_handler() -> Html<&'static str> {
    Html(include_str!("web_ui.html"))
}

#[derive(Serialize)]
struct StatusResponse {
    status: &'static str,
    version: &'static str,
    uptime_secs: u64,
    providers_count: usize,
}

async fn status_handler(State(state): State<WebState>) -> Json<StatusResponse> {
    Json(StatusResponse {
        status: "running",
        version: env!("CARGO_PKG_VERSION"),
        uptime_secs: state.start_time.elapsed().as_secs(),
        providers_count: state.providers.len(),
    })
}

async fn stats_handler(State(state): State<WebState>) -> Json<ProxyStats> {
    let mut stats = state.stats.lock().unwrap().clone();
    stats.uptime_secs = state.start_time.elapsed().as_secs();
    Json(stats)
}

#[derive(Serialize)]
struct ProvidersResponse {
    providers: Vec<crate::config::ProviderInfo>,
    config_path: String,
}

async fn get_providers_handler(State(state): State<WebState>) -> Json<ProvidersResponse> {
    Json(ProvidersResponse {
        providers: state.providers.as_ref().clone(),
        config_path: state.providers_path.clone(),
    })
}

#[derive(Serialize)]
struct ConfigResponse {
    sensitivity: String,
    min_score: f32,
    whistledown: bool,
    dry_run: bool,
    audit_log: bool,
    filter_log: String,
    providers_count: usize,
    providers_path: String,
}

async fn get_config_handler(State(state): State<WebState>) -> Json<ConfigResponse> {
    let config = match crate::config::RuntimeConfig::from_env() {
        Ok(c) => WebConfigSnapshot {
            sensitivity: c.sensitivity,
            min_score: c.min_score,
            whistledown: c.whistledown,
            dry_run: c.dry_run,
            audit_log: c.audit_log,
            filter_log: format!("{:?}", c.filter_log),
        },
        Err(e) => {
            tracing::warn!(error = %e, "Failed to reload RuntimeConfig; using startup snapshot");
            state.config_snapshot.clone()
        }
    };
    Json(ConfigResponse {
        sensitivity: config.sensitivity,
        min_score: config.min_score,
        whistledown: config.whistledown,
        dry_run: config.dry_run,
        audit_log: config.audit_log,
        filter_log: config.filter_log,
        providers_count: state.providers.len(),
        providers_path: state.providers_path.clone(),
    })
}

#[derive(Deserialize)]
struct ConfigUpdate {
    #[serde(default)]
    sensitivity: Option<String>,
    #[serde(default)]
    min_score: Option<f32>,
    #[serde(default)]
    whistledown: Option<bool>,
    #[serde(default)]
    dry_run: Option<bool>,
    #[serde(default)]
    audit_log: Option<bool>,
    #[serde(default)]
    filter_log: Option<String>,
}

fn has_control_chars(s: &str) -> bool {
    s.chars().any(|c| c == '\n' || c == '\r' || c == '\0')
}

async fn update_config_handler(Json(update): Json<ConfigUpdate>) -> Response {
    if let Some(ref v) = update.sensitivity {
        if has_control_chars(v)
            || !matches!(
                v.to_ascii_lowercase().as_str(),
                "low" | "medium" | "high" | "paranoid" | "0" | "1" | "2" | "3"
            )
        {
            return (StatusCode::BAD_REQUEST, "Invalid sensitivity value").into_response();
        }
    }
    if let Some(ref v) = update.filter_log {
        if has_control_chars(v)
            || !matches!(
                v.to_ascii_lowercase().as_str(),
                "off" | "summary" | "detailed" | "0" | "1" | "2" | "true" | "false" | "yes" | "no"
            )
        {
            return (StatusCode::BAD_REQUEST, "Invalid filter_log value").into_response();
        }
    }
    if let Some(v) = update.min_score {
        if !v.is_finite() || !(0.0..=1.0).contains(&v) {
            return (
                StatusCode::BAD_REQUEST,
                "Invalid min_score (must be 0.0..=1.0)",
            )
                .into_response();
        }
    }

    let env_conf_path = find_env_conf();
    let mut lines: Vec<String> = if let Ok(content) = std::fs::read_to_string(&env_conf_path) {
        content.lines().map(|l| l.to_string()).collect()
    } else {
        Vec::new()
    };

    if let Some(v) = update.sensitivity {
        set_env_line(&mut lines, "MASKFORAI_SENSITIVITY", &v);
    }
    if let Some(v) = update.min_score {
        set_env_line(&mut lines, "MASKFORAI_MIN_SCORE", &v.to_string());
    }
    if let Some(v) = update.whistledown {
        set_env_line(&mut lines, "MASKFORAI_WHISTLEDOWN", &v.to_string());
    }
    if let Some(v) = update.dry_run {
        set_env_line(&mut lines, "MASKFORAI_DRY_RUN", &v.to_string());
    }
    if let Some(v) = update.audit_log {
        set_env_line(&mut lines, "MASKFORAI_AUDIT_LOG", &v.to_string());
    }
    if let Some(v) = update.filter_log {
        set_env_line(&mut lines, "MASKFORAI_LOG_FILTER", &v);
    }

    if let Some(parent) = std::path::Path::new(&env_conf_path).parent() {
        let _ = std::fs::create_dir_all(parent);
    }

    match std::fs::write(&env_conf_path, lines.join("\n") + "\n") {
        Ok(_) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "status": "saved",
                "note": "Restart proxy to apply changes"
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to write config: {}", e),
        )
            .into_response(),
    }
}

#[derive(Serialize)]
struct PatternResponse {
    patterns: Vec<PatternInfo>,
}

#[derive(Serialize, Deserialize, Clone)]
struct PatternInfo {
    pattern: String,
    replacement: String,
    mask_type: String,
    score: f32,
    action: String,
}

async fn get_patterns_handler(State(state): State<WebState>) -> Json<PatternResponse> {
    let config = load_patterns_toml(&state.config_path);
    let patterns: Vec<PatternInfo> = config
        .pattern
        .iter()
        .map(|p| PatternInfo {
            pattern: p.pattern.clone(),
            replacement: p.replacement.clone(),
            mask_type: p.mask_type.clone(),
            score: p.score,
            action: format!("{:?}", p.action),
        })
        .collect();
    Json(PatternResponse { patterns })
}

async fn add_pattern_handler(
    State(state): State<WebState>,
    Json(new_pattern): Json<PatternInfo>,
) -> Response {
    if regex::Regex::new(&new_pattern.pattern).is_err() {
        return (StatusCode::BAD_REQUEST, "Invalid regex pattern").into_response();
    }

    let mut config = load_patterns_toml(&state.config_path);
    config.pattern.push(crate::config::CustomPatternDef {
        pattern: new_pattern.pattern,
        replacement: new_pattern.replacement,
        mask_type: new_pattern.mask_type,
        score: new_pattern.score,
        action: match new_pattern.action.to_lowercase().as_str() {
            "block" => crate::config::CustomAction::Block,
            "observe" => crate::config::CustomAction::Observe,
            _ => crate::config::CustomAction::Mask,
        },
    });

    match save_patterns_toml(&state.config_path, &config) {
        Ok(_) => (
            StatusCode::CREATED,
            Json(serde_json::json!({"status": "added"})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to save: {}", e),
        )
            .into_response(),
    }
}

async fn delete_pattern_handler(
    State(state): State<WebState>,
    axum::extract::Path(index): axum::extract::Path<usize>,
) -> Response {
    let mut config = load_patterns_toml(&state.config_path);
    if index >= config.pattern.len() {
        return (StatusCode::NOT_FOUND, "Pattern index out of range").into_response();
    }
    config.pattern.remove(index);
    match save_patterns_toml(&state.config_path, &config) {
        Ok(_) => (
            StatusCode::OK,
            Json(serde_json::json!({"status": "deleted"})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to save: {}", e),
        )
            .into_response(),
    }
}

#[derive(Serialize)]
struct AllowlistResponse {
    items: Vec<String>,
}

async fn get_allowlist_handler(State(state): State<WebState>) -> Json<AllowlistResponse> {
    let config = load_patterns_toml(&state.config_path);
    Json(AllowlistResponse {
        items: config.allowlist,
    })
}

#[derive(Deserialize)]
struct AllowlistAdd {
    value: String,
}

async fn add_allowlist_handler(
    State(state): State<WebState>,
    Json(item): Json<AllowlistAdd>,
) -> Response {
    let mut config = load_patterns_toml(&state.config_path);
    if !config.allowlist.contains(&item.value) {
        config.allowlist.push(item.value);
    }
    match save_patterns_toml(&state.config_path, &config) {
        Ok(_) => (
            StatusCode::CREATED,
            Json(serde_json::json!({"status": "added"})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to save: {}", e),
        )
            .into_response(),
    }
}

async fn delete_allowlist_handler(
    State(state): State<WebState>,
    axum::extract::Path(value): axum::extract::Path<String>,
) -> Response {
    let mut config = load_patterns_toml(&state.config_path);
    config.allowlist.retain(|v| v != &value);
    match save_patterns_toml(&state.config_path, &config) {
        Ok(_) => (
            StatusCode::OK,
            Json(serde_json::json!({"status": "deleted"})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to save: {}", e),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct TestMaskRequest {
    text: String,
}

#[derive(Serialize)]
struct TestMaskResponse {
    original: String,
    masked: String,
    detections: Vec<String>,
}

async fn test_mask_handler(
    State(state): State<WebState>,
    Json(req): Json<TestMaskRequest>,
) -> Json<TestMaskResponse> {
    use crate::filter_log::FilterLogger;
    use crate::patterns::{CompiledCustomPatterns, MaskOptions, Sensitivity};

    let mut logger = FilterLogger::new(true);
    let mut log = Some(&mut logger);
    let loaded_patterns = load_patterns_toml(&state.config_path);
    let merged_defs = if loaded_patterns.pattern.is_empty() {
        &state.custom_patterns.pattern
    } else {
        &loaded_patterns.pattern
    };
    let compiled_custom = CompiledCustomPatterns::compile(merged_defs);
    let mut allowlist = state.allowlist.clone();
    allowlist.extend(loaded_patterns.allowlist);
    let opts = MaskOptions {
        min_score: state.config_snapshot.min_score,
        allowlist: &allowlist,
        sensitivity: Sensitivity::parse(&state.config_snapshot.sensitivity),
        custom_patterns: Some(&compiled_custom),
    };
    let result = crate::patterns::mask_text_with_options(&req.text, &opts, &mut log, None);
    let masked = match result {
        crate::patterns::MaskResult::Ok(s) => s,
        crate::patterns::MaskResult::Blocked { mask_type, .. } => {
            format!("[BLOCKED: {}]", mask_type)
        }
    };
    let detections = logger.events().iter().map(|e| e.to_string()).collect();
    Json(TestMaskResponse {
        original: req.text,
        masked,
        detections,
    })
}

async fn ws_logs_handler(State(state): State<WebState>, ws: WebSocketUpgrade) -> Response {
    ws.on_upgrade(move |socket| handle_ws_logs(socket, state))
}

async fn handle_ws_logs(mut socket: ws::WebSocket, state: WebState) {
    let mut rx = state.log_tx.subscribe();
    while let Ok(msg) = rx.recv().await {
        if socket.send(ws::Message::Text(msg)).await.is_err() {
            break;
        }
    }
}

fn find_env_conf() -> String {
    let candidates = [
        std::env::var("MASKFORAI_ENV_CONF").unwrap_or_default(),
        format!(
            "{}/.config/maskforai/env.conf",
            std::env::var("HOME").unwrap_or_default()
        ),
        "env.conf".to_string(),
    ];
    for c in &candidates {
        if !c.is_empty() && std::path::Path::new(c).exists() {
            return c.clone();
        }
    }
    candidates[1].clone()
}

fn set_env_line(lines: &mut Vec<String>, key: &str, value: &str) {
    let prefix = format!("{}=", key);
    if let Some(pos) = lines.iter().position(|l| l.starts_with(&prefix)) {
        lines[pos] = format!("{}={}", key, value);
    } else {
        lines.push(format!("{}={}", key, value));
    }
}

fn load_patterns_toml(config_path: &str) -> crate::config::PatternsConfig {
    let path = if config_path.is_empty() {
        crate::config::PatternsConfig::config_path_string()
    } else {
        config_path.to_string()
    };
    if let Ok(content) = std::fs::read_to_string(&path) {
        toml::from_str(&content).unwrap_or_default()
    } else {
        crate::config::PatternsConfig::default()
    }
}

fn save_patterns_toml(
    config_path: &str,
    config: &crate::config::PatternsConfig,
) -> Result<(), String> {
    let path = if config_path.is_empty() {
        crate::config::PatternsConfig::config_path_string()
    } else {
        config_path.to_string()
    };
    if let Some(parent) = std::path::Path::new(&path).parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }

    let output = toml::to_string_pretty(config).map_err(|e| e.to_string())?;
    std::fs::write(&path, output).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        CustomAction, CustomPatternDef, FilterLogLevel, PatternsConfig, RuntimeConfig,
        DEFAULT_MAX_BODY_BYTES,
    };
    use tower::ServiceExt;

    fn test_web_state(web_token: Option<&str>) -> WebState {
        let runtime = RuntimeConfig {
            providers: vec![],
            filter_log: FilterLogLevel::Off,
            min_score: 0.0,
            allowlist: vec![],
            audit_log: false,
            custom_patterns: PatternsConfig::default(),
            whistledown: true,
            sensitivity: "medium".into(),
            dry_run: false,
            web_port: 8433,
            web_token: web_token.map(str::to_string),
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            providers_path: "/tmp/nonexistent-providers.toml".into(),
        };
        WebState::new(&runtime)
    }

    #[tokio::test]
    async fn web_blocks_dns_rebinding_host() {
        let app = web_router(test_web_state(None));
        let req = Request::builder()
            .method("GET")
            .uri("/api/status")
            .header("host", "evil.example:8433")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn web_blocks_cross_origin_and_null_origin_posts() {
        for origin in ["https://evil.com", "null"] {
            let app = web_router(test_web_state(None));
            let req = Request::builder()
                .method("POST")
                .uri("/api/config")
                .header("host", "127.0.0.1:8433")
                .header("origin", origin)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"dry_run":true}"#))
                .unwrap();
            let resp = app.oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "origin={}", origin);
        }
    }

    #[tokio::test]
    async fn web_enforces_optional_bearer_token() {
        let app = web_router(test_web_state(Some("secret-web-tok")));
        let unauth = Request::builder()
            .method("GET")
            .uri("/api/status")
            .header("host", "127.0.0.1:8433")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(unauth).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );

        let auth = Request::builder()
            .method("GET")
            .uri("/api/status")
            .header("host", "127.0.0.1:8433")
            .header("authorization", "Bearer secret-web-tok")
            .body(Body::empty())
            .unwrap();
        assert_eq!(app.oneshot(auth).await.unwrap().status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn web_rejects_newline_injection_in_config_update() {
        let app = web_router(test_web_state(None));
        let req = Request::builder()
            .method("POST")
            .uri("/api/config")
            .header("host", "127.0.0.1:8433")
            .header("origin", "http://127.0.0.1:8433")
            .header("content-type", "application/json")
            .body(Body::from(
                "{\"sensitivity\":\"low\\nMASKFORAI_DRY_RUN=true\"}",
            ))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn save_patterns_toml_handles_special_chars_roundtrip() {
        let dir = std::env::temp_dir().join("maskforai-toml-roundtrip.toml");
        let _ = std::fs::remove_file(&dir);
        let cfg = PatternsConfig {
            allowlist: vec!["a\"b\\c".to_string()],
            pattern: vec![CustomPatternDef {
                pattern: r#"TOK_[A-Z0-9]{8}"#.to_string(),
                replacement: "[masked:custom]\"\\".to_string(),
                mask_type: "custom_tok".to_string(),
                score: 0.9,
                action: CustomAction::Block,
            }],
            whistledown_pattern: vec![],
        };
        save_patterns_toml(dir.to_str().unwrap(), &cfg).unwrap();
        let raw = std::fs::read_to_string(&dir).unwrap();
        let parsed: PatternsConfig = toml::from_str(&raw).unwrap();
        assert_eq!(parsed.allowlist, cfg.allowlist);
        assert_eq!(parsed.pattern[0].replacement, cfg.pattern[0].replacement);
        assert_eq!(parsed.pattern[0].action, CustomAction::Block);
        let _ = std::fs::remove_file(&dir);
    }
}
