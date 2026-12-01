# MaskForAI: Antigravity (`agy`) & Gemini API Setup

MaskForAI supports Google Gemini-compatible endpoints (`type = "gemini"`), allowing **Antigravity CLI (`agy`)** and Gemini SDK clients to route requests through the local masking proxy before reaching `generativelanguage.googleapis.com` or a custom Gemini relay.

## Important Security Boundary: API Key Mode vs Google OAuth Mode

| Antigravity (`agy`) Auth Mode | Traffic Path | Masked by MaskForAI? | Required Companion Controls |
| :--- | :--- | :--- | :--- |
| **`modelProvider = "gemini"` + `GEMINI_API_KEY`** | `agy` -> `GOOGLE_GEMINI_BASE_URL` (`http://127.0.0.1:8435`) -> Upstream | **Yes** (`generateContent`, `streamGenerateContent?alt=sse`, `countTokens`, `interactions`) | `secrun` broker for `GEMINI_API_KEY` + `PreToolUse` hooks |
| **Google OAuth / Google Cloud ADC (default interactive login)** | `agy` -> Google Cloud Code internal endpoints directly | **No** (`GOOGLE_GEMINI_BASE_URL` is not used in OAuth mode) | `PreToolUse`/`PostToolUse` hooks + global agent rules + `secrun` broker + `sandboxProxy` |

> **Honest threat model:** Do not assume MaskForAI inspects OAuth-mode `agy` traffic. When running `agy` in Google OAuth mode, secret protection relies on keeping credentials out of files/env read by the agent (`secrun` broker + hooks + rules) and enforcing egress rules via `sandboxProxy`.

## 1. Configure `[providers.gemini]` in `providers.toml`

Add the Gemini listener to `~/.config/maskforai/providers.toml`:

```toml
[providers.gemini]
type = "gemini"
bind = "127.0.0.1"
port = 8435
upstream_url = "https://generativelanguage.googleapis.com"
```

Restart the service and verify the listener:

```bash
systemctl --user restart maskforai.service
ss -tlnp | grep 8435
```

## 2. Configure Antigravity CLI (`agy`) for Gemini API Key Mode

1. Set `"modelProvider": "gemini"` in `~/.gemini/antigravity-cli/settings.json`:

```json
{
  "modelProvider": "gemini"
}
```

2. Point `GOOGLE_GEMINI_BASE_URL` at MaskForAI and supply `GEMINI_API_KEY` via your secret broker (never commit keys to shell profiles in plaintext if using `secrun`):

```bash
export GOOGLE_GEMINI_BASE_URL="http://127.0.0.1:8435"
# Recommended: inject GEMINI_API_KEY in memory via secrun
secrun --scope agy/gemini -- agy
```

## 3. What MaskForAI Masks on Gemini Endpoints

- **Paths intercepted:** `*:generateContent`, `*:streamGenerateContent`, `*:countTokens`, `*/interactions`.
- **Fields masked & Whistledown-restored:** `systemInstruction` / `system_instruction`, `contents[].parts[].text`, `functionCall` / `functionResponse`, `executableCode` / `codeExecutionResult`, `input` (Interactions API), and base64-encoded `inlineData` with `text/*`, `application/json`, `application/xml`, or YAML MIME types.
- **Fields preserved untouched:** `thoughtSignature` / `thought_signature` and binary `inlineData` (`image/*`, `audio/*`, `video/*`, `application/pdf`, `application/octet-stream`).
- **Query-parameter redaction:** `?key=...`, `?api_key=...`, and `?token=...` are automatically replaced with `[REDACTED]` in all MaskForAI logs and Web UI WebSocket feeds.
- **JSON-safe SSE rehydration:** Whistledown restores `[[TYPE_N]]` tokens inside `streamGenerateContent?alt=sse` responses using incremental UTF-8 boundary decoding and JSON string escaping.

## 4. Optional `sandboxProxy` for Sandboxed Terminal Commands

If `agy` runs terminal commands inside its [Terminal Sandbox](https://antigravity.google/docs/sandbox), note that `sandboxProxy` in `~/.gemini/antigravity-cli/settings.json` routes sandboxed command HTTP traffic through an explicit HTTP CONNECT/CA proxy (a different layer from LLM API masking). Keep `NO_PROXY=localhost,127.0.0.1,::1` so loopback listeners (`8432`, `8433`, `8434`, `8435`) remain directly reachable.

## 5. Quick Health Check

```bash
curl -sS -o /dev/null -w '%{http_code}\n' \
  'http://127.0.0.1:8435/v1beta/models/gemini-2.5-flash:countTokens' \
  -H 'Content-Type: application/json' \
  -H 'x-goog-api-key: test' \
  -d '{"contents":[{"parts":[{"text":"hello"}]}]}'
```

Verify in `journalctl --user -u maskforai.service -n 20 --no-pager` that if `?key=...` is passed in the URL, logs show `key=[REDACTED]`.
