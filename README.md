# MaskForAI

Local HTTP/WebSocket proxy that masks sensitive data (API keys, passwords, PII) in Claude Code, OpenAI/Codex, and Antigravity (`agy` / Gemini API) requests before forwarding to provider upstreams or relays.

## Install

**Supported:** Ubuntu, Debian, Fedora, Rocky Linux

```bash
# From the maskforai directory
./install.sh

# Or with options
./install.sh --install-dir /path/to/maskforai [--no-start] [--no-systemd]
```

The installer will:
1. Detect distro and install build dependencies (gcc, curl) if needed
2. Install Rust via rustup if `cargo` is not present
3. Build from source and install to `~/.local/bin/maskforai`
4. Create `~/.config/maskforai/env.conf`, `providers.toml`, and systemd user service
5. Enable and start the service

**Post-install:** Edit `~/.config/maskforai/providers.toml` and set each provider `upstream_url`.

## Architecture

```
[Claude client]       --HTTP-->    [MaskForAI :8432] --HTTPS--> [Claude relay/upstream]
[OpenAI/Codex client] --HTTP/WS--> [MaskForAI :8434] --HTTPS/WSS--> [OpenAI relay/upstream]
[AGY/Gemini client]   --HTTP-->    [MaskForAI :8435] --HTTPS--> [generativelanguage.googleapis.com]
```

One `maskforai` process can expose multiple local ports, one per provider. Each listener has its own upstream URL and provider behavior profile.

## Provider config

Provider listeners live in `~/.config/maskforai/providers.toml`:

```toml
[providers.claude]
type = "claude"
bind = "127.0.0.1"
port = 8432
upstream_url = "https://api.anthropic.com"

[providers.openai]
type = "openai"
bind = "127.0.0.1"
port = 8434
upstream_url = "https://api.openai.com"

[providers.gemini]
type = "gemini"
bind = "127.0.0.1"
port = 8435
upstream_url = "https://generativelanguage.googleapis.com"
```

Supported provider types today:
- `claude` (Messages API + `count_tokens`, including `tool_use`, `tool_result`, `thinking`)
- `openai` (Chat Completions + Responses HTTP/WebSocket, including `tool_calls`)
- `gemini` (Gemini `generateContent`, `streamGenerateContent?alt=sse`, `countTokens`, and `/interactions` — see [docs/AGY_Setup.md](docs/AGY_Setup.md))
- `compatible` (legacy fallback matching Claude, OpenAI, and Gemini paths)

If `providers.toml` is missing, MaskForAI falls back to legacy single-provider mode using `MASKFORAI_PORT`, `MASKFORAI_BIND`, and `MASKFORAI_UPSTREAM`.

## Usage with Claude Code

Point Claude Code to the proxy:

```bash
export ANTHROPIC_BASE_URL=http://127.0.0.1:8432
export ANTHROPIC_AUTH_TOKEN=<your-token>
```

## Usage with OpenAI-compatible clients

Point the client to the OpenAI listener:

```bash
export OPENAI_BASE_URL=http://127.0.0.1:8434
export OPENAI_API_KEY=<your-token>
```

Example provider config for Codex:

```toml
[model_providers.maskforai_openai]
name = "maskforai_openai"
base_url = "http://127.0.0.1:8434"
wire_api = "responses"
requires_openai_auth = true
env_key = "OPENAI_API_KEY"
```

## Usage with Antigravity (`agy` / Gemini API)

See [docs/AGY_Setup.md](docs/AGY_Setup.md) for full configuration and the OAuth vs `GEMINI_API_KEY` security boundary. Quick start in API key mode (`"modelProvider": "gemini"` in `~/.gemini/antigravity-cli/settings.json`):

```bash
export GOOGLE_GEMINI_BASE_URL=http://127.0.0.1:8435
export GEMINI_API_KEY=<your-gemini-api-key>
```

## Build

```bash
cd maskforai
cargo build --release
```

## Configure global defaults

`env.conf` now holds global masking defaults and legacy single-provider fallback:

```bash
export MASKFORAI_UPSTREAM=https://api.anthropic.com
```

## Run the proxy

```bash
./target/release/maskforai
```

Defaults:
- Claude listener on `127.0.0.1:8432`
- OpenAI listener on `127.0.0.1:8434`
- Web UI on `127.0.0.1:8433`

## Web UI

MaskForAI includes a built-in web interface for configuration management, available at `http://127.0.0.1:8433` by default.

Features:
- View real-time statistics (requests, masks, blocks)
- View configured providers and per-provider counters
- Edit configuration (sensitivity, whistledown, dry-run, etc.)
- Manage custom regex patterns
- Manage allowlist
- Test masking in real-time
- Live log streaming via WebSocket

Set `MASKFORAI_WEB_PORT=0` to disable the web UI.

## Environment variables

| Variable | Default | Description |
|---------|---------|-------------|
| `MASKFORAI_PORT` | 8432 | Legacy single-provider listen port |
| `MASKFORAI_BIND` | 127.0.0.1 | Legacy single-provider bind |
| `MASKFORAI_UPSTREAM` | (from ANTHROPIC_BASE_URL) | Legacy single-provider upstream URL |
| `MASKFORAI_LOG_FILTER` | off | Filter logging: `off`, `summary`, `detailed` |
| `MASKFORAI_SENSITIVITY` | medium | Sensitivity: `low`, `medium`, `high`, `paranoid` |
| `MASKFORAI_WHISTLEDOWN` | true | Reversible masking with numbered tokens |
| `MASKFORAI_DRY_RUN` | false | Log detections but don't modify traffic |
| `MASKFORAI_WEB_PORT` | 8433 | Web UI port (0 = disabled) |
| `MASKFORAI_MIN_SCORE` | 0.0 | Minimum confidence score (0.0–1.0) |
| `MASKFORAI_ALLOWLIST` | | Comma-separated values to never mask |
| `MASKFORAI_AUDIT_LOG` | false | Log SHA256 hashes of masked values |
| `MASKFORAI_MAX_BODY_BYTES` | 16777216 | Maximum request body / WS frame size in bytes (16 MiB) |
| `MASKFORAI_WEB_TOKEN` | | Optional Bearer token required for Web UI `/api/*` and `/ws/logs` |

### Filter logging

When `MASKFORAI_LOG_FILTER` is set, the proxy logs what was masked:

- **off** (default): no filter logging
- **summary** / **1** / **true**: one line per request, e.g. `filter applied path=/v1/messages filters=email=1, api_key=2`
- **detailed** / **2** / **debug**: one debug line per mask type and context

Use `RUST_LOG=maskforai=info` (or `debug` for detailed) to see filter logs.

## Features

- **75+ regex patterns**: API keys (Anthropic, OpenAI, GitHub, AWS, Stripe, etc.), PEM keys, DB connections, JWT/Bearer tokens, PII (email, phone, SSN, credit card, IP, MAC)
- **Sensitivity levels**: Low (secrets only), Medium (+ PII), High (+ context-dependent), Paranoid (+ entropy detection)
- **Whistledown**: Reversible masking — PII replaced with `[[TYPE_N]]` tokens, restored with JSON-safe escaping in responses
- **SSE & WebSocket streaming**: Real-time demasking for Server-Sent Events (UTF-8 boundary safe + split-token guard) and OpenAI Responses WebSocket frames (`permessage-deflate` stripped)
- **Tool-block masking**: Masks Claude `tool_use`/`tool_result`/`thinking` (preserving `signature`), OpenAI `tool_calls`, and Gemini `functionCall`/`functionResponse`/`text/*` `inlineData` (preserving `thoughtSignature`)
- **Hardened Web UI**: Loopback `Host` validation (anti-DNS-rebinding), `Origin`/`Sec-Fetch-Site` CSRF guard, optional `MASKFORAI_WEB_TOKEN` Bearer auth, HTML-escaped UI
- **Proxy safety**: Redirects disabled (`Policy::none()`), `X-Forwarded-*` stripped, `?key=`/`?token=` query params redacted in logs, `Accept-Encoding` stripped when Whistledown is active
- **Encrypted vault**: AES-256-GCM + Argon2id for secure mapping storage
- **Entropy detection**: Shannon entropy-based high-entropy secret detection (`paranoid` mode, skipping git SHAs and UUIDs)
- **Dry-run mode**: Log detections without modifying traffic
- **Web UI**: Built-in dashboard for configuration and monitoring
- **Multi-provider listeners**: One process can serve Claude, OpenAI/Codex, and Gemini/AGY traffic on different local ports
- **Custom patterns**: Add your own regex patterns via TOML config (`mask`, `block`, or `observe` actions)

Format: `[masked:type]****` so the AI knows data was redacted.

## TLS / HTTPS

The proxy runs over HTTP by default. For HTTPS:

- Run the proxy behind nginx or Caddy with TLS termination
- Or use a tunnel (e.g. cloudflared) to expose it over HTTPS

## Testing

```bash
cargo test
```

## License

MIT
