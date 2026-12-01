//! Masks sensitive data in Anthropic Messages API JSON payloads.

use crate::filter_log::FilterLogger;
use crate::patterns::{self, MaskOptions, MaskResult, Sensitivity};
use base64::Engine;
use serde_json::Value;

/// Mask request body. Use `mask_request_body_full` for all options.
#[allow(dead_code)]
pub fn mask_request_body(body: &mut Value) -> Option<MaskResult> {
    mask_request_body_full(body, 0.0, &[], &mut None)
}

/// Mask request body with default sensitivity and no custom patterns.
pub fn mask_request_body_full(
    body: &mut Value,
    min_score: f32,
    allowlist: &[String],
    log: &mut Option<&mut FilterLogger>,
) -> Option<MaskResult> {
    let opts = MaskOptions::new(min_score, allowlist, Sensitivity::Medium);
    mask_request_body_with_options(body, &opts, log)
}

/// Mask Messages / Chat Completions request body with full [`MaskOptions`].
pub fn mask_request_body_with_options(
    body: &mut Value,
    opts: &MaskOptions<'_>,
    log: &mut Option<&mut FilterLogger>,
) -> Option<MaskResult> {
    if let Some(obj) = body.as_object_mut() {
        if let Some(system) = obj.get_mut("system") {
            if let Some(block) = mask_value_opts(system, opts, log, Some("system")) {
                return Some(block);
            }
        }
        if let Some(messages) = obj.get_mut("messages") {
            if let Some(arr) = messages.as_array_mut() {
                for (i, msg) in arr.iter_mut().enumerate() {
                    let ctx = format!("messages.{}", i);
                    if let Some(block) = mask_message_content_opts(msg, opts, log, Some(&ctx)) {
                        return Some(block);
                    }
                }
            }
        }
    }
    None
}

/// Mask OpenAI Responses API request body with full [`MaskOptions`].
pub fn mask_responses_request_body_with_options(
    body: &mut Value,
    opts: &MaskOptions<'_>,
    log: &mut Option<&mut FilterLogger>,
) -> Option<MaskResult> {
    if let Some(obj) = body.as_object_mut() {
        if let Some(instructions) = obj.get_mut("instructions") {
            if let Some(block) = mask_value_opts(instructions, opts, log, Some("instructions")) {
                return Some(block);
            }
        }
        if let Some(input) = obj.get_mut("input") {
            if let Some(block) = mask_responses_value_opts(input, opts, log, Some("input")) {
                return Some(block);
            }
        }
    }
    None
}

/// Backward-compatible wrapper.
#[allow(dead_code)]
pub fn mask_request_body_with_log(body: &mut Value, log: &mut Option<&mut FilterLogger>) {
    mask_request_body_full(body, 0.0, &[], log);
}

fn mask_message_content_opts(
    msg: &mut Value,
    opts: &MaskOptions<'_>,
    log: &mut Option<&mut FilterLogger>,
    context: Option<&str>,
) -> Option<MaskResult> {
    if let Some(obj) = msg.as_object_mut() {
        let role = obj.get("role").and_then(|v| v.as_str()).unwrap_or("?");
        let ctx = context.map(|c| format!("{}.{}", c, role));
        if let Some(content) = obj.get_mut("content") {
            if let Some(block) = mask_content_opts(content, opts, log, ctx.as_deref()) {
                return Some(block);
            }
        }
        if let Some(tool_calls) = obj.get_mut("tool_calls").and_then(|v| v.as_array_mut()) {
            for (i, tc) in tool_calls.iter_mut().enumerate() {
                if let Some(func) = tc.as_object_mut().and_then(|m| m.get_mut("function")) {
                    if let Some(args) = func.as_object_mut().and_then(|f| f.get_mut("arguments")) {
                        let tc_ctx = ctx
                            .as_ref()
                            .map(|c| format!("{}.tool_calls.{}.arguments", c, i));
                        if let Some(block) = mask_value_opts(args, opts, log, tc_ctx.as_deref()) {
                            return Some(block);
                        }
                    }
                }
            }
        }
        if let Some(fc) = obj.get_mut("function_call") {
            if let Some(args) = fc.as_object_mut().and_then(|f| f.get_mut("arguments")) {
                let fc_ctx = ctx
                    .as_ref()
                    .map(|c| format!("{}.function_call.arguments", c));
                if let Some(block) = mask_value_opts(args, opts, log, fc_ctx.as_deref()) {
                    return Some(block);
                }
            }
        }
    }
    None
}

fn mask_content_opts(
    content: &mut Value,
    opts: &MaskOptions<'_>,
    log: &mut Option<&mut FilterLogger>,
    context: Option<&str>,
) -> Option<MaskResult> {
    match content {
        Value::String(s) => {
            let result = patterns::mask_text_with_options(s, opts, log, context);
            match result {
                MaskResult::Ok(masked) => {
                    *s = masked;
                    None
                }
                blocked @ MaskResult::Blocked { .. } => Some(blocked),
            }
        }
        Value::Array(arr) => {
            for (i, block) in arr.iter_mut().enumerate() {
                if let Some(obj) = block.as_object_mut() {
                    let btype = obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
                    let ctx = context.map(|c| format!("{}.block.{}", c, i));
                    match btype {
                        "text" => {
                            if let Some(text) = obj.get_mut("text") {
                                if let Some(s) = text.as_str() {
                                    match patterns::mask_text_with_options(
                                        s,
                                        opts,
                                        log,
                                        ctx.as_deref(),
                                    ) {
                                        MaskResult::Ok(masked) => {
                                            *text = Value::String(masked);
                                        }
                                        blocked @ MaskResult::Blocked { .. } => {
                                            return Some(blocked)
                                        }
                                    }
                                }
                            }
                        }
                        "tool_use" => {
                            if let Some(input) = obj.get_mut("input") {
                                let tu_ctx = ctx.as_ref().map(|c| format!("{}.input", c));
                                if let Some(blocked) =
                                    mask_value_opts(input, opts, log, tu_ctx.as_deref())
                                {
                                    return Some(blocked);
                                }
                            }
                        }
                        "tool_result" => {
                            if let Some(nested) = obj.get_mut("content") {
                                let tr_ctx = ctx.as_ref().map(|c| format!("{}.tool_result", c));
                                if let Some(blocked) =
                                    mask_content_opts(nested, opts, log, tr_ctx.as_deref())
                                {
                                    return Some(blocked);
                                }
                            }
                        }
                        "thinking" => {
                            if let Some(thinking) = obj.get_mut("thinking") {
                                if let Some(s) = thinking.as_str() {
                                    match patterns::mask_text_with_options(
                                        s,
                                        opts,
                                        log,
                                        ctx.as_deref(),
                                    ) {
                                        MaskResult::Ok(masked) => {
                                            *thinking = Value::String(masked);
                                        }
                                        blocked @ MaskResult::Blocked { .. } => {
                                            return Some(blocked)
                                        }
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            None
        }
        _ => None,
    }
}

fn mask_value_opts(
    v: &mut Value,
    opts: &MaskOptions<'_>,
    log: &mut Option<&mut FilterLogger>,
    context: Option<&str>,
) -> Option<MaskResult> {
    match v {
        Value::String(s) => {
            let result = patterns::mask_text_with_options(s, opts, log, context);
            match result {
                MaskResult::Ok(masked) => {
                    *s = masked;
                    None
                }
                blocked @ MaskResult::Blocked { .. } => Some(blocked),
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                if let Some(blocked) = mask_value_opts(item, opts, log, context) {
                    return Some(blocked);
                }
            }
            None
        }
        Value::Object(obj) => {
            for (key, val) in obj.iter_mut() {
                let child_context = context.map(|c| format!("{}.{}", c, key));
                if let Some(blocked) = mask_value_opts(val, opts, log, child_context.as_deref()) {
                    return Some(blocked);
                }
            }
            None
        }
        _ => None,
    }
}

fn mask_responses_value_opts(
    v: &mut Value,
    opts: &MaskOptions<'_>,
    log: &mut Option<&mut FilterLogger>,
    context: Option<&str>,
) -> Option<MaskResult> {
    match v {
        Value::String(s) => {
            let result = patterns::mask_text_with_options(s, opts, log, context);
            match result {
                MaskResult::Ok(masked) => {
                    *s = masked;
                    None
                }
                blocked @ MaskResult::Blocked { .. } => Some(blocked),
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                if let Some(blocked) = mask_responses_value_opts(item, opts, log, context) {
                    return Some(blocked);
                }
            }
            None
        }
        Value::Object(obj) => {
            for (key, val) in obj.iter_mut() {
                if is_opaque_responses_field(key) {
                    continue;
                }
                let child_context = context.map(|c| format!("{}.{}", c, key));
                if let Some(blocked) =
                    mask_responses_value_opts(val, opts, log, child_context.as_deref())
                {
                    return Some(blocked);
                }
            }
            None
        }
        _ => None,
    }
}

fn is_opaque_responses_field(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    key.contains("encrypted") || matches!(key.as_str(), "ciphertext" | "auth_tag" | "tag" | "iv")
}

/// Mask Google Gemini (`generateContent` / `streamGenerateContent` / `countTokens`) and
/// Interactions API (`input`) JSON payloads, preserving `thoughtSignature` and binary `inlineData`.
pub fn mask_gemini_request_body_with_options(
    body: &mut Value,
    opts: &MaskOptions<'_>,
    log: &mut Option<&mut FilterLogger>,
) -> Option<MaskResult> {
    if let Some(obj) = body.as_object_mut() {
        for key in [
            "systemInstruction",
            "system_instruction",
            "contents",
            "input",
        ] {
            if let Some(val) = obj.get_mut(key) {
                if let Some(block) = mask_gemini_value_opts(val, opts, log, Some(key)) {
                    return Some(block);
                }
            }
        }
    }
    None
}

fn is_opaque_gemini_field(key: &str) -> bool {
    matches!(key, "thoughtSignature" | "thought_signature")
}

fn is_gemini_inline_data_object(obj: &serde_json::Map<String, Value>) -> bool {
    obj.contains_key("data") && (obj.contains_key("mimeType") || obj.contains_key("mime_type"))
}

fn is_text_mime(mime: &str) -> bool {
    let lower = mime.trim().to_ascii_lowercase();
    let base = lower.split(';').next().unwrap_or("").trim();
    base.starts_with("text/")
        || matches!(
            base,
            "application/json" | "application/xml" | "application/x-yaml" | "application/yaml"
        )
}

fn mask_gemini_inline_data(
    obj: &mut serde_json::Map<String, Value>,
    opts: &MaskOptions<'_>,
    log: &mut Option<&mut FilterLogger>,
    context: Option<&str>,
) -> Option<MaskResult> {
    let mime = obj
        .get("mimeType")
        .or_else(|| obj.get("mime_type"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !is_text_mime(mime) {
        return None;
    }
    if let Some(Value::String(b64)) = obj.get_mut("data") {
        if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64.as_bytes()) {
            if let Ok(text) = std::str::from_utf8(&decoded) {
                match patterns::mask_text_with_options(text, opts, log, context) {
                    MaskResult::Ok(masked) => {
                        if masked != text {
                            *b64 =
                                base64::engine::general_purpose::STANDARD.encode(masked.as_bytes());
                        }
                    }
                    blocked @ MaskResult::Blocked { .. } => return Some(blocked),
                }
            }
        }
    }
    None
}

fn mask_gemini_value_opts(
    v: &mut Value,
    opts: &MaskOptions<'_>,
    log: &mut Option<&mut FilterLogger>,
    context: Option<&str>,
) -> Option<MaskResult> {
    match v {
        Value::String(s) => {
            let result = patterns::mask_text_with_options(s, opts, log, context);
            match result {
                MaskResult::Ok(masked) => {
                    *s = masked;
                    None
                }
                blocked @ MaskResult::Blocked { .. } => Some(blocked),
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                if let Some(blocked) = mask_gemini_value_opts(item, opts, log, context) {
                    return Some(blocked);
                }
            }
            None
        }
        Value::Object(obj) => {
            if is_gemini_inline_data_object(obj) {
                return mask_gemini_inline_data(obj, opts, log, context);
            }
            for (key, val) in obj.iter_mut() {
                if is_opaque_gemini_field(key) {
                    continue;
                }
                let child_context = context.map(|c| format!("{}.{}", c, key));
                if let Some(blocked) =
                    mask_gemini_value_opts(val, opts, log, child_context.as_deref())
                {
                    return Some(blocked);
                }
            }
            None
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_system_prompt() {
        let mut body = serde_json::json!({
            "model": "claude-3-5-sonnet",
            "system": "Contact admin@example.org for help",
            "messages": []
        });
        mask_request_body(&mut body);
        let system = body["system"].as_str().unwrap();
        assert!(!system.contains("admin@example.org"));
        assert!(system.contains("[masked:email]"));
    }

    #[test]
    fn masks_message_content_string() {
        let mut body = serde_json::json!({
            "messages": [
                {"role": "user", "content": "Email me at test@example.com"}
            ]
        });
        mask_request_body(&mut body);
        let content = body["messages"][0]["content"].as_str().unwrap();
        assert!(content.contains("[masked:email]"));
    }

    #[test]
    fn masks_message_content_blocks() {
        let mut body = serde_json::json!({
            "messages": [
                {"role": "user", "content": [{"type": "text", "text": "Hello from user@test.com"}]}
            ]
        });
        mask_request_body(&mut body);
        let text = body["messages"][0]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("[masked:email]"));
    }

    #[test]
    fn responses_masking_skips_encrypted_fields() {
        let ciphertext = "gAAAABkFakeCiphertextHeDH";
        let mut body = serde_json::json!({
            "input": [{
                "role": "user",
                "content": "Email me at [masked:email]****",
                "encrypted_content": ciphertext
            }]
        });
        let opts = MaskOptions::new(0.0, &[], Sensitivity::Medium);
        let result = mask_responses_request_body_with_options(&mut body, &opts, &mut None);
        assert!(result.is_none(), "Should not block");
        let content = body["input"][0]["content"].as_str().unwrap();
        assert!(content.contains("[masked:email]"));
        assert_eq!(
            body["input"][0]["encrypted_content"].as_str().unwrap(),
            ciphertext
        );
    }

    #[test]
    fn leaves_empty_messages_unchanged() {
        let mut body = serde_json::json!({
            "model": "claude-3-5-sonnet",
            "messages": []
        });
        mask_request_body(&mut body);
        assert!(body["messages"].as_array().unwrap().is_empty());
    }

    #[test]
    fn leaves_non_text_blocks_unchanged() {
        let mut body = serde_json::json!({
            "messages": [
                {"role": "user", "content": [{"type": "image", "source": {"type": "base64", "media_type": "image/png"}}]}
            ]
        });
        mask_request_body(&mut body);
        assert_eq!(body["messages"][0]["content"][0]["type"], "image");
    }

    #[test]
    fn masks_private_key_in_body() {
        let mut body = serde_json::json!({
            "messages": [
                {"role": "user", "content": "-----BEGIN RSA PRIVATE KEY-----\nMIIBogIBAAJBALR\n-----END RSA PRIVATE KEY-----"}
            ]
        });
        let result = mask_request_body(&mut body);
        // Should mask, not block
        assert!(result.is_none(), "Should not block");
        let content = body["messages"][0]["content"].as_str().unwrap();
        assert!(
            content.contains("[masked:private_key]"),
            "PEM not masked: {}",
            content
        );
    }

    #[test]
    fn respects_min_score() {
        let mut body = serde_json::json!({
            "messages": [
                {"role": "user", "content": "Number +79991234567"}
            ]
        });
        // Phone score=0.55, with min_score=0.8 should NOT mask
        let result = mask_request_body_full(&mut body, 0.8, &[], &mut None);
        assert!(result.is_none());
        let content = body["messages"][0]["content"].as_str().unwrap();
        assert!(
            content.contains("+79991234567"),
            "Phone should not be masked at 0.8 threshold"
        );
    }

    #[test]
    fn respects_allowlist() {
        let mut body = serde_json::json!({
            "messages": [
                {"role": "user", "content": "Contact admin@company.internal"}
            ]
        });
        let allowlist = vec!["admin@company.internal".to_string()];
        mask_request_body_full(&mut body, 0.0, &allowlist, &mut None);
        let content = body["messages"][0]["content"].as_str().unwrap();
        assert!(
            content.contains("admin@company.internal"),
            "Allowlisted email should not be masked"
        );
    }

    #[test]
    fn masks_claude_tool_blocks_and_openai_tool_calls() {
        let mut body = serde_json::json!({
            "messages": [
                {
                    "role": "assistant",
                    "content": [
                        {"type": "thinking", "thinking": "Notify ops@corp.com", "signature": "sig@keep.intact"},
                        {"type": "tool_use", "id": "tu_1", "name": "http", "input": {"email": "dev@corp.com"}}
                    ],
                    "tool_calls": [
                        {"id": "call_1", "type": "function", "function": {"name": "exec", "arguments": "{\"host\":\"10.1.2.3\"}"}}
                    ]
                },
                {
                    "role": "user",
                    "content": [
                        {"type": "tool_result", "tool_use_id": "tu_1", "content": "Error from db@corp.com"},
                        {"type": "tool_result", "tool_use_id": "tu_2", "content": [{"type": "text", "text": "Output for lead@corp.com"}]}
                    ]
                }
            ]
        });
        assert!(mask_request_body(&mut body).is_none());
        assert!(body["messages"][0]["content"][0]["thinking"]
            .as_str()
            .unwrap()
            .contains("[masked:email]"));
        assert_eq!(
            body["messages"][0]["content"][0]["signature"]
                .as_str()
                .unwrap(),
            "sig@keep.intact"
        );
        assert!(body["messages"][0]["content"][1]["input"]["email"]
            .as_str()
            .unwrap()
            .contains("[masked:email]"));
        assert!(
            body["messages"][0]["tool_calls"][0]["function"]["arguments"]
                .as_str()
                .unwrap()
                .contains("[masked:ip]")
        );
        assert!(body["messages"][1]["content"][0]["content"]
            .as_str()
            .unwrap()
            .contains("[masked:email]"));
        assert!(body["messages"][1]["content"][1]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("[masked:email]"));
    }
}
