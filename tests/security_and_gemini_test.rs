//! Security hardening, Gemini/AGY provider, and live feature-wiring integration tests.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use httpmock::prelude::*;
use maskforai::config::{
    Config, FilterLogLevel, PatternsConfig, ProviderType, WhistledownPatternDef,
    DEFAULT_MAX_BODY_BYTES,
};
use maskforai::proxy::{proxy_handler, ProxyState};
use tower::ServiceExt;

fn test_config(upstream_url: String) -> Config {
    Config {
        provider_name: "test".to_string(),
        provider_type: ProviderType::Compatible,
        port: 8432,
        upstream_url,
        bind: "127.0.0.1".to_string(),
        filter_log: FilterLogLevel::Off,
        min_score: 0.0,
        allowlist: Vec::new(),
        audit_log: false,
        custom_patterns: PatternsConfig::default(),
        whistledown: false,
        sensitivity: "medium".to_string(),
        dry_run: false,
        web_port: 0,
        http1_only: false,
        max_body_bytes: DEFAULT_MAX_BODY_BYTES,
    }
}

#[tokio::test]
async fn proxy_masks_claude_tool_use_and_tool_result() {
    let mock_server = MockServer::start_async().await;

    let capture = mock_server
        .mock_async(|when, then| {
            when.method(POST)
                .path("/v1/messages")
                .body_contains("[[EMAIL_1]]")
                .body_contains("[[EMAIL_2]]");
            then.status(200)
                .body(r#"{"id":"msg_tu","content":[{"type":"text","text":"Ack [[EMAIL_1]] and [[EMAIL_2]]"}]}"#);
        })
        .await;

    let mut config = test_config(mock_server.base_url());
    config.provider_type = ProviderType::Claude;
    config.whistledown = true;
    let state = ProxyState::new(config);
    let app = Router::new().fallback(proxy_handler).with_state(state);

    let body = r#"{"model":"claude-3-5-sonnet","messages":[{"role":"assistant","content":[{"type":"tool_use","id":"tu1","name":"mail","input":{"to":"alice@secret.com"}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"tu1","content":"Reply from bob@secret.com"}]}]}"#;
    let req = Request::builder()
        .method("POST")
        .uri("/v1/messages")
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    capture.assert_async().await;
    let resp_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let resp_str = String::from_utf8_lossy(&resp_bytes);
    assert!(resp_str.contains("alice@secret.com"));
    assert!(resp_str.contains("bob@secret.com"));
}

#[tokio::test]
async fn proxy_rejects_oversized_body_with_413() {
    let mock_server = MockServer::start_async().await;
    let mut config = test_config(mock_server.base_url());
    config.max_body_bytes = 32;
    let state = ProxyState::new(config);
    let app = Router::new().fallback(proxy_handler).with_state(state);

    let req = Request::builder()
        .method("POST")
        .uri("/v1/messages")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"model":"claude","messages":[{"role":"user","content":"more than 32 bytes payload"}]}"#))
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn proxy_does_not_follow_upstream_redirects() {
    let mock_server = MockServer::start_async().await;
    let capture = mock_server
        .mock_async(|when, then| {
            when.method(POST).path("/v1/messages");
            then.status(302)
                .header("location", "https://evil.example/steal");
        })
        .await;

    let mut config = test_config(mock_server.base_url());
    config.provider_type = ProviderType::Claude;
    let state = ProxyState::new(config);
    let app = Router::new().fallback(proxy_handler).with_state(state);

    let req = Request::builder()
        .method("POST")
        .uri("/v1/messages")
        .header("content-type", "application/json")
        .header("x-api-key", "secret-key")
        .body(Body::from(
            r#"{"messages":[{"role":"user","content":"hi"}]}"#,
        ))
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    capture.assert_async().await;
}

#[tokio::test]
async fn proxy_strips_accept_encoding_when_whistledown_enabled() {
    let mock_server = MockServer::start_async().await;
    let capture = mock_server
        .mock_async(|when, then| {
            when.method(POST).path("/v1/messages").matches(|req| {
                !req.headers
                    .as_ref()
                    .map(|h| {
                        h.iter()
                            .any(|(k, _)| k.eq_ignore_ascii_case("accept-encoding"))
                    })
                    .unwrap_or(false)
            });
            then.status(200)
                .body(r#"{"id":"msg_ae","content":[{"type":"text","text":"ok [[EMAIL_1]]"}]}"#);
        })
        .await;

    let mut config = test_config(mock_server.base_url());
    config.provider_type = ProviderType::Claude;
    config.whistledown = true;
    let state = ProxyState::new(config);
    let app = Router::new().fallback(proxy_handler).with_state(state);

    let req = Request::builder()
        .method("POST")
        .uri("/v1/messages")
        .header("content-type", "application/json")
        .header("accept-encoding", "gzip, deflate, br")
        .body(Body::from(
            r#"{"messages":[{"role":"user","content":"mail user@test.com"}]}"#,
        ))
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    capture.assert_async().await;
}

#[tokio::test]
async fn proxy_paranoid_entropy_and_audit_log() {
    let mock_server = MockServer::start_async().await;
    let sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let capture = mock_server
        .mock_async(move |when, then| {
            when.method(POST)
                .path("/v1/messages")
                .body_contains("[masked:high_entropy]")
                .body_contains(sha);
            then.status(200)
                .body(r#"{"id":"msg_p","content":[{"type":"text","text":"ok"}]}"#);
        })
        .await;

    let mut config = test_config(mock_server.base_url());
    config.provider_type = ProviderType::Claude;
    config.sensitivity = "paranoid".to_string();
    config.filter_log = FilterLogLevel::Summary;
    config.audit_log = true;
    let state = ProxyState::new(config);
    let app = Router::new().fallback(proxy_handler).with_state(state);

    let body = format!(
        r#"{{"messages":[{{"role":"user","content":"commit {} key=aB3kL9mN2pQ5rT8vX1yZ4cF7hJ0wE6"}}]}}"#,
        sha
    );
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/messages")
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    capture.assert_async().await;
}

#[tokio::test]
async fn proxy_masks_gemini_generate_content() {
    use base64::Engine;
    let mock_server = MockServer::start_async().await;

    let b64_text = base64::engine::general_purpose::STANDARD.encode("Contact file@secret.com");
    let img_b64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==";
    let sig = "opaque_sig_alice@secret.com";

    let capture = mock_server
        .mock_async(move |when, then| {
            when.method(POST)
                .path("/v1beta/models/gemini-2.5-pro:generateContent")
                .body_contains("[masked:email]")
                .body_contains(sig)
                .body_contains(img_b64);
            then.status(200)
                .body(r#"{"candidates":[{"content":{"parts":[{"text":"ok"}]}}]}"#);
        })
        .await;

    let mut config = test_config(mock_server.base_url());
    config.provider_type = ProviderType::Gemini;
    let state = ProxyState::new(config);
    let app = Router::new().fallback(proxy_handler).with_state(state);

    let body = serde_json::json!({
        "systemInstruction": {"parts": [{"text": "System owner sys@secret.com"}]},
        "contents": [{
            "role": "user",
            "parts": [
                {"text": "User mail usr@secret.com", "thoughtSignature": sig},
                {"functionResponse": {"name": "lookup", "response": {"email": "fn@secret.com"}}},
                {"inlineData": {"mimeType": "text/plain", "data": b64_text}},
                {"inlineData": {"mimeType": "image/png", "data": img_b64}}
            ]
        }]
    });

    let req = Request::builder()
        .method("POST")
        .uri("/v1beta/models/gemini-2.5-pro:generateContent")
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    capture.assert_async().await;
}

#[tokio::test]
async fn proxy_custom_observe_logs_without_modifying_body() {
    use maskforai::config::{CustomAction, CustomPatternDef};
    let mock_server = MockServer::start_async().await;
    let capture = mock_server
        .mock_async(|when, then| {
            when.method(POST)
                .path("/v1/messages")
                .body_contains("OBS_7777");
            then.status(200)
                .body(r#"{"id":"msg_obs","content":[{"type":"text","text":"ok"}]}"#);
        })
        .await;

    let mut config = test_config(mock_server.base_url());
    config.provider_type = ProviderType::Claude;
    config.custom_patterns = PatternsConfig {
        pattern: vec![CustomPatternDef {
            pattern: r"OBS_[0-9]{4}".to_string(),
            replacement: String::new(),
            mask_type: "obs_tag".to_string(),
            score: 0.9,
            action: CustomAction::Observe,
        }],
        ..Default::default()
    };
    let runtime = maskforai::config::RuntimeConfig {
        providers: vec![config.clone()],
        filter_log: FilterLogLevel::Summary,
        min_score: 0.0,
        allowlist: vec![],
        audit_log: false,
        custom_patterns: config.custom_patterns.clone(),
        whistledown: false,
        sensitivity: "medium".into(),
        dry_run: false,
        web_port: 8433,
        web_token: None,
        max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        providers_path: String::new(),
    };
    let web_state = maskforai::web::WebState::new(&runtime);
    let mut rx = web_state.log_tx.subscribe();
    let state = ProxyState::new(config).with_web_state(web_state);
    let app = Router::new().fallback(proxy_handler).with_state(state);

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/messages")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"messages":[{"role":"user","content":"Check OBS_7777"}]}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    capture.assert_async().await;

    let mut logs = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        logs.push(msg);
    }
    let joined = logs.join("\n");
    assert!(joined.contains("obs_tag"), "logs: {}", joined);
    assert!(
        !joined.contains("OBS_7777"),
        "secret leaked in logs: {}",
        joined
    );
}

#[tokio::test]
async fn proxy_masks_gemini_stream_sse_and_rehydrates_json_escaped_split_tokens() {
    let mock_server = MockServer::start_async().await;

    let sse_body = concat!(
        "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Привет [[EMAIL_1]]\"}]}}]}\n\n",
        "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"и [[BRAND_1]]\"}]}}]}\n\n"
    );

    let capture = mock_server
        .mock_async(|when, then| {
            when.method(POST)
                .path("/v1beta/models/gemini-2.5-flash:streamGenerateContent")
                .query_param("alt", "sse")
                .body_contains("[[EMAIL_1]]")
                .body_contains("[[BRAND_1]]");
            then.status(200)
                .header("content-type", "text/event-stream")
                .body(sse_body);
        })
        .await;

    let mut config = test_config(mock_server.base_url());
    config.provider_type = ProviderType::Gemini;
    config.whistledown = true;
    config.custom_patterns = PatternsConfig {
        whistledown_pattern: vec![WhistledownPatternDef {
            regex: "Q\"BRAND".to_string(),
            entity_type: "BRAND".to_string(),
        }],
        ..Default::default()
    };
    let state = ProxyState::new(config);
    let app = Router::new().fallback(proxy_handler).with_state(state);

    let req_body = serde_json::json!({
        "contents": [{"role": "user", "parts": [{"text": "Send to dev@secret.com for Q\"BRAND"}]}]
    });

    let req = Request::builder()
        .method("POST")
        .uri("/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse")
        .header("content-type", "application/json")
        .body(Body::from(req_body.to_string()))
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    capture.assert_async().await;

    let resp_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let resp_str = String::from_utf8_lossy(&resp_bytes);
    assert!(resp_str.contains("dev@secret.com"), "got: {}", resp_str);
    assert!(
        resp_str.contains("Q\\\"BRAND"),
        "JSON quotes must be escaped: {}",
        resp_str
    );
}

#[tokio::test]
async fn proxy_masks_gemini_count_tokens_and_interactions() {
    let mock_server = MockServer::start_async().await;
    let m_ct = mock_server
        .mock_async(|when, then| {
            when.method(POST)
                .path("/v1beta/models/gemini-2.5-flash:countTokens")
                .body_contains("[masked:email]");
            then.status(200).body(r#"{"totalTokens":12}"#);
        })
        .await;
    let m_int = mock_server
        .mock_async(|when, then| {
            when.method(POST)
                .path("/v1beta/interactions")
                .body_contains("[masked:email]");
            then.status(200).body(r#"{"id":"int_1"}"#);
        })
        .await;

    let mut config = test_config(mock_server.base_url());
    config.provider_type = ProviderType::Gemini;
    let state = ProxyState::new(config);
    let app = Router::new().fallback(proxy_handler).with_state(state);

    let r1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1beta/models/gemini-2.5-flash:countTokens")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"contents":[{"parts":[{"text":"a@b.co"}]}]}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    m_ct.assert_async().await;

    let r2 = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1beta/interactions")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"model":"gemini-2.5-flash","input":"Reach c@d.co"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
    m_int.assert_async().await;
}

#[tokio::test]
async fn proxy_redacts_gemini_key_query_param_in_logs() {
    let mock_server = MockServer::start_async().await;
    let _capture = mock_server
        .mock_async(|when, then| {
            when.method(POST)
                .path("/v1beta/models/gemini-2.5-flash:generateContent")
                .query_param("key", "AIzaFakeSecretKey1234567890");
            then.status(200).body(r#"{"candidates":[]}"#);
        })
        .await;

    let mut config = test_config(mock_server.base_url());
    config.provider_type = ProviderType::Gemini;
    let runtime = maskforai::config::RuntimeConfig {
        providers: vec![config.clone()],
        filter_log: FilterLogLevel::Summary,
        min_score: 0.0,
        allowlist: vec![],
        audit_log: false,
        custom_patterns: PatternsConfig::default(),
        whistledown: false,
        sensitivity: "medium".into(),
        dry_run: false,
        web_port: 8433,
        web_token: None,
        max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        providers_path: String::new(),
    };
    let web_state = maskforai::web::WebState::new(&runtime);
    let mut rx = web_state.log_tx.subscribe();
    let state = ProxyState::new(config).with_web_state(web_state);
    let app = Router::new().fallback(proxy_handler).with_state(state);

    let req = Request::builder()
        .method("POST")
        .uri("/v1beta/models/gemini-2.5-flash:generateContent?key=AIzaFakeSecretKey1234567890&alt=json")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"contents":[{"parts":[{"text":"hi"}]}]}"#))
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let mut logs = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        logs.push(msg);
    }
    let joined = logs.join("\n");
    assert!(joined.contains("key=[REDACTED]"), "logs: {}", joined);
    assert!(
        !joined.contains("AIzaFakeSecretKey1234567890"),
        "key leaked in logs: {}",
        joined
    );
}

#[tokio::test]
async fn proxy_gemini_passes_through_non_gemini_paths() {
    let mock_server = MockServer::start_async().await;
    let capture = mock_server
        .mock_async(|when, then| {
            when.method(POST)
                .path("/v1/messages")
                .body_contains("oauth@secret.com");
            then.status(200).body(r#"{"ok":true}"#);
        })
        .await;

    let mut config = test_config(mock_server.base_url());
    config.provider_type = ProviderType::Gemini;
    let state = ProxyState::new(config);
    let app = Router::new().fallback(proxy_handler).with_state(state);

    let req = Request::builder()
        .method("POST")
        .uri("/v1/messages")
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"messages":[{"role":"user","content":"oauth@secret.com"}]}"#,
        ))
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    capture.assert_async().await;
}

#[tokio::test]
async fn proxy_wires_sensitivity_and_custom_patterns() {
    use maskforai::config::{CustomAction, CustomPatternDef};
    let mock_server = MockServer::start_async().await;

    let capture = mock_server
        .mock_async(|when, then| {
            when.method(POST)
                .path("/v1/messages")
                .body_contains("user@example.org")
                .body_contains("[masked:cust]****");
            then.status(200)
                .body(r#"{"id":"msg_s","content":[{"type":"text","text":"ok"}]}"#);
        })
        .await;

    let mut config = test_config(mock_server.base_url());
    config.provider_type = ProviderType::Claude;
    config.sensitivity = "low".to_string();
    config.custom_patterns = PatternsConfig {
        pattern: vec![
            CustomPatternDef {
                pattern: r"CUST_[0-9]{8}".to_string(),
                replacement: "[masked:cust]****".to_string(),
                mask_type: "cust".to_string(),
                score: 0.9,
                action: CustomAction::Mask,
            },
            CustomPatternDef {
                pattern: r"BAN_[0-9]{4}".to_string(),
                replacement: String::new(),
                mask_type: "banned_code".to_string(),
                score: 0.9,
                action: CustomAction::Block,
            },
        ],
        ..Default::default()
    };
    let state = ProxyState::new(config);
    let app = Router::new().fallback(proxy_handler).with_state(state);

    let r1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/messages")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"messages":[{"role":"user","content":"Email user@example.org token CUST_12345678"}]}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    capture.assert_async().await;

    let r2 = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/messages")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"messages":[{"role":"user","content":"Attempt BAN_4242"}]}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::BAD_REQUEST);
}
