# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Build & Test Commands

```bash
cargo build --release    # Production build → target/release/maskforai
cargo build              # Debug build
cargo test               # All unit + integration tests
cargo test <test_name>   # Run a single test by name
cargo fmt                # Format code (default rustfmt)
cargo clippy --all-targets -- -D warnings
```

Install script: `./install.sh [--install-dir PATH] [--no-start] [--no-systemd]` — builds release binary, copies to `~/.local/bin/maskforai`, creates and enables a systemd user service.

## Architecture

MaskForAI is a local HTTP/WebSocket reverse proxy that intercepts Anthropic Messages, OpenAI Chat/Responses (HTTP + WS), and Google Gemini (`generateContent` / `streamGenerateContent` / `countTokens` / `interactions`) payloads, masking PII and secrets before forwarding upstream.

**Request flow:**
```
Claude Code / Codex / AGY (API key mode) → MaskForAI (127.0.0.1:8432/8434/8435) → upstream
```

**Key modules:**

- **`src/main.rs`** — Binary entry point. Sets up tracing, loads config, runs Web UI + provider listeners with graceful `SIGINT`/`SIGTERM` shutdown.
- **`src/proxy.rs`** — `openai_smart_proxy` & `proxy_handler`: bounded body read (`MASKFORAI_MAX_BODY_BYTES`), WS `/responses` frame masking/restoration (`permessage-deflate` stripped), SSE streaming rehydration (`SseRehydrator` UTF-8 + prefix-hold + JSON escaping), `?key=` log redaction, `Policy::none()` redirects.
- **`src/mask.rs`** — JSON payload masking for Anthropic (`system`, `messages`, `tool_use`, `tool_result`, `thinking`), OpenAI (`tool_calls`, `responses`), and Gemini (`systemInstruction`, `contents`, `input`, `text/*` `inlineData`, skipping `thoughtSignature` and binary `inlineData`).
- **`src/patterns.rs`** — 75+ built-in regex patterns + `CompiledCustomPatterns` (`mask`/`block`/`observe`), sensitivity levels, confidence scoring, context boosting, validators (Luhn, SSN), `RegexSet` pre-filtering.
- **`src/whistledown.rs`** — Reversible masking: replaces PII with `[[TYPE_N]]` tokens and restores them (raw or JSON-escaped) in responses. Custom brand rules live in user `patterns.toml`.
- **`src/entropy.rs`** — Shannon entropy-based high-entropy secret detection (active in `paranoid` mode; skips git SHAs and UUIDs).
- **`src/vault.rs`** — Encrypted vault for whistledown mappings (AES-256-GCM + persistent-salt Argon2id).
- **`src/web.rs`** — Hardened Web UI REST API + WebSocket live logs on separate port (default 8433), with loopback `Host` validation, `Origin`/`Sec-Fetch-Site` CSRF guard, optional `MASKFORAI_WEB_TOKEN` Bearer auth.
- **`src/filter_log.rs`** — Audit logging of masking events with shared `sha256_hex`/`sha256_prefix` helpers (never logs plaintext secrets).
- **`src/config.rs`** — `RuntimeConfig::from_env()` / `GlobalConfig` / `providers.toml` / `patterns.toml`.

**Runtime config:** `env.conf` is loaded by the systemd service as `EnvironmentFile`.

## Testing

Unit tests are inline (`#[cfg(test)]` modules) across `patterns.rs`, `mask.rs`, `whistledown.rs`, `entropy.rs`, `vault.rs`, `config.rs`, `proxy.rs`, and `web.rs`.
Integration tests in `tests/integration_test.rs` use `httpmock` for a mock upstream and `tower::ServiceExt::oneshot` to exercise the full axum router in-process.

## Key Design Decisions

- Uses `reqwest` with `native-tls`, `socks` proxy support, and `redirect::Policy::none()`.
- Regex patterns use `std::sync::OnceLock` for lazy one-time compilation — no `lazy_static` or `once_cell` crate.
- `RegexSet` for O(1) pre-filtering before individual pattern matching.
- SSE streaming uses incremental raw-byte UTF-8 decoding, a 64-byte / `[[` split-token hold guard, and JSON-string escaping on `data:` lines.
- Vault uses AES-256-GCM encryption with persistent-salt Argon2id key derivation.
- Web UI is embedded as a single HTML file via `include_str!()`.
