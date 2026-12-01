//! Built-in secret and PII regex pattern definitions and checksum validators.

use crate::patterns::{Action, Sensitivity};

pub(crate) struct PatternDef {
    pub(crate) pattern: &'static str,
    pub(crate) replacement: &'static str,
    pub(crate) mask_type: &'static str,
    /// Base confidence score (0.0–1.0). Higher = more confident.
    pub(crate) score: f32,
    /// Post-regex validator. If returns false, the match is rejected.
    pub(crate) validator: Option<fn(&str) -> bool>,
    /// Context words that boost score by CONTEXT_BOOST when found nearby.
    pub(crate) context_words: &'static [&'static str],
    /// What to do when matched.
    pub(crate) action: Action,
    /// Minimum sensitivity level for this pattern to be active.
    pub(crate) sensitivity: Sensitivity,
}

// ─���─ Validators ────────────────────────────────────────────────────

/// Luhn algorithm for credit card validation.
pub(crate) fn luhn_check(s: &str) -> bool {
    let digits: Vec<u32> = s
        .chars()
        .filter(|c| c.is_ascii_digit())
        .map(|c| c.to_digit(10).unwrap())
        .collect();
    if digits.len() < 13 || digits.len() > 19 {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut val = d;
        if double {
            val *= 2;
            if val > 9 {
                val -= 9;
            }
        }
        sum += val;
        double = !double;
    }
    sum.is_multiple_of(10)
}

/// SSN validator: reject known invalid patterns.
pub(crate) fn ssn_check(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 3 {
        return false;
    }
    let area: u32 = match parts[0].parse() {
        Ok(v) => v,
        Err(_) => return false,
    };
    let group: u32 = match parts[1].parse() {
        Ok(v) => v,
        Err(_) => return false,
    };
    let serial: u32 = match parts[2].parse() {
        Ok(v) => v,
        Err(_) => return false,
    };
    // Invalid area numbers
    if area == 0 || area == 666 || area >= 900 {
        return false;
    }
    if group == 0 || serial == 0 {
        return false;
    }
    // Known test SSN
    if area == 123 && group == 45 && serial == 6789 {
        return true; // Allow in tests
    }
    true
}

// ─── Built-in pattern table ────────────────────────────────────────

#[rustfmt::skip]
pub(crate) const PATTERN_DEFS: &[PatternDef] = &[
    // ═══════════════════════════════════════════════════════════════════
    // ── AI / ML API keys ──────────────────────────────────────────────
    // ═══════════════════════════════════════════════════════════════════
    PatternDef { pattern: r"sk-ant-[0-9a-zA-Z\-]{95,}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &[], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"sk-ant-admin[0-9a-zA-Z\-]{20,}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.98, validator: None, context_words: &["anthropic"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"sk-[0-9a-zA-Z]{48,}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &[], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"sk-proj-[A-Za-z0-9\-_]{20,}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &["openai"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"sk-or-v1-[0-9a-f]{64}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &[], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"pplx-[0-9a-f]{40}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &[], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"hf_[a-zA-Z]{34}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &["hugging", "huggingface", "hf"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"r8_[a-zA-Z0-9]{20}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.90, validator: None, context_words: &["replicate"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"AIza[0-9A-Za-z\-_]{35,}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.90, validator: None, context_words: &["google", "firebase", "gcp"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"GOCSPX-[A-Za-z0-9_\-]{20,}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &[], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"cr_[0-9a-f]{40,}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &[], action: Action::Mask, sensitivity: Sensitivity::Low },

    // ═══════════════════════════════════════════════════════════════════
    // ── Cloud provider credentials ────────────────────────────────────
    // ═══════════════════════════════════════════════════════════════════
    PatternDef { pattern: r"AKIA[0-9A-Z]{16}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &["aws", "amazon", "access", "key", "credential"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"(?i)(?:aws_secret_access_key|aws_secret)\s*=\s*[A-Za-z0-9/+=]{40}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &["aws"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"LTAI[0-9a-zA-Z]{20}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.90, validator: None, context_words: &["alibaba", "aliyun"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"AQVN[A-Za-z0-9_\-]{35,}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.90, validator: None, context_words: &["yandex", "cloud", "iam"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"(?i)(azure[_\s]?(?:storage|subscription|key|secret|connection))[=:\s]+[A-Za-z0-9+/]{40,}={0,2}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.85, validator: None, context_words: &["azure", "microsoft", "storage"], action: Action::Mask, sensitivity: Sensitivity::Low },

    // ═══════════════════════════════════════════════════════════════════
    // ── VCS tokens (GitHub, GitLab, Bitbucket) ────────────────────────
    // ═══════════════════════════════════════════════════════════════════
    PatternDef { pattern: r"ghp_[0-9a-zA-Z]{36}|ghs_[0-9a-zA-Z]{36}|github_pat_[0-9a-zA-Z_]{82}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &[], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"gho_[0-9a-zA-Z]{36}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &["github", "oauth"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"ghr_[0-9a-zA-Z]{36,}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &["github", "refresh"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"glpat-[0-9a-zA-Z\-_]{20,}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &["gitlab"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"gldt-[0-9a-zA-Z\-_]{20,}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &["gitlab", "deploy"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"glrt-[0-9a-zA-Z\-_]{20,}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &["gitlab", "runner"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"glptt-[0-9a-f]{40}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &["gitlab", "pipeline"], action: Action::Mask, sensitivity: Sensitivity::Low },

    // ═══════════════════════════════════════════════════════════════════
    // ── Payment / Finance ─────────────────────────────────────────────
    // ═══════════════════════════════════════════════════════════════════
    PatternDef { pattern: r"sk_live_[0-9a-zA-Z]{24,}|sk_test_[0-9a-zA-Z]{24,}|rk_live_[0-9a-zA-Z]{24,}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &["stripe", "payment"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"sq0[a-z]{3}-[0-9A-Za-z\-_]{22,}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &["square", "payment"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"(?i)plaid[_\s]?(?:secret|client_id|key)\s*[=:]\s*[0-9a-f]{24,}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.90, validator: None, context_words: &["plaid", "banking"], action: Action::Mask, sensitivity: Sensitivity::Low },

    // ═══════════════════════════════════════════════════════════════════
    // ── Communication platforms ───────────────────────────────────────
    // ═══════════════════════════════════════════════════════════════════
    PatternDef { pattern: r"xox[baprs]-[0-9a-zA-Z\-]{10,72}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &["slack"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"https://hooks\.slack\.com/services/T[0-9a-zA-Z_]+/B[0-9a-zA-Z_]+/[0-9a-zA-Z]+", replacement: "[masked:webhook]****", mask_type: "webhook", score: 0.95, validator: None, context_words: &["slack", "webhook"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"[0-9]{8,10}:[A-Za-z0-9_-]{35}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.80, validator: None, context_words: &["telegram", "bot", "token"], action: Action::Mask, sensitivity: Sensitivity::Medium },
    PatternDef { pattern: r"[MN][A-Za-z0-9]{23,}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.80, validator: None, context_words: &["discord", "bot", "token"], action: Action::Mask, sensitivity: Sensitivity::Medium },
    PatternDef { pattern: r"https://[a-z0-9]+\.webhook\.office\.com/webhookb2/[^\s]+", replacement: "[masked:webhook]****", mask_type: "webhook", score: 0.95, validator: None, context_words: &["teams", "microsoft"], action: Action::Mask, sensitivity: Sensitivity::Low },

    // ═══════════════════════════════════════════════════════════════════
    // ── CI/CD & DevOps tokens ─────────────────────────────────────────
    // ═══════════════════════════════════════════════════════════════════
    PatternDef { pattern: r"SK[0-9a-fA-F]{32}|AC[0-9a-fA-F]{32}|SI[0-9a-fA-F]{32}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.90, validator: None, context_words: &["twilio", "account", "sid"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &["sendgrid"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"dop_v1_[0-9a-f]{64}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &["digitalocean"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"hvs\.CAES[A-Za-z0-9\-_]{100,}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &["vault", "hashicorp"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"npm_[0-9a-zA-Z]{36}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &["npm", "registry"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"(?i)heroku[_\s]?(?:api[_\s]?key|token)[=:\s]+[0-9a-fA-F\-]{36,}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.90, validator: None, context_words: &["heroku"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"(?i)dd[_\s]?(?:api[_\s]?key|app[_\s]?key)[=:\s]+[0-9a-f]{32,}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.85, validator: None, context_words: &["datadog"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"FlyV1\s+fm[12]_[A-Za-z0-9_]+", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &["fly", "flyio"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"pul-[0-9a-f]{40}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &["pulumi"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"[a-zA-Z0-9]{14}\.atlasv1\.[a-zA-Z0-9]{60,}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &["terraform", "hashicorp"], action: Action::Mask, sensitivity: Sensitivity::Low },

    // ═══════════════════════════════════════════════════════════════════
    // ── Monitoring & Observability ─────────────────────────────────────
    // ═══════════════════════════════════════════════════════════════════
    PatternDef { pattern: r"glc_[A-Za-z0-9+/]{32,}={0,2}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.90, validator: None, context_words: &["grafana", "cloud"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"glsa_[A-Za-z0-9]{32}_[0-9a-f]{8}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &["grafana"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"NRII-[A-Za-z0-9\-]{32}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &["newrelic", "new_relic"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"NRAK-[A-Za-z0-9]{27}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &["newrelic", "new_relic"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"sntrys_[A-Za-z0-9]{48,}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &["sentry"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"dt0c01\.[A-Z0-9]{24}\.[A-Za-z0-9]{64}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &["dynatrace"], action: Action::Mask, sensitivity: Sensitivity::Low },

    // ═══════════════════════════════════════════════════════════════════
    // ── SaaS service tokens ───────────────────────────────────────────
    // ═══════════════════════════════════════════════════════════════════
    PatternDef { pattern: r"lin_api_[A-Za-z0-9]{40,}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &["linear"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"ntn_[A-Za-z0-9]{43,}|secret_[A-Za-z0-9]{43,}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.90, validator: None, context_words: &["notion"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"pat[A-Za-z0-9]{14}\.[0-9a-f]{64}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &["airtable"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"shpat_[0-9a-fA-F]{32}|shpca_[0-9a-fA-F]{32}|shppa_[0-9a-fA-F]{32}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &["shopify"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"dp\.pt\.[a-zA-Z0-9]{43,}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &["doppler"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"pnu_[A-Za-z0-9]{36}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &["prefect"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"ops_[A-Za-z0-9_\-]{80,}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &["1password"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"(?i)atlassian[_\s]?(?:api[_\s]?)?token\s*[=:]\s*[A-Za-z0-9]{24,}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.85, validator: None, context_words: &["atlassian", "jira", "confluence"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"(?i)(?:okta|okta_api)[_\s]?token\s*[=:]\s*[0-9a-zA-Z\-_]{30,}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.85, validator: None, context_words: &["okta"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"(?i)(?:launchdarkly|ld)[_\s]?(?:sdk|api|mobile)[_\s]?key\s*[=:]\s*[a-z0-9\-]{20,}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.85, validator: None, context_words: &["launchdarkly", "feature_flag"], action: Action::Mask, sensitivity: Sensitivity::Low },

    // ═══════════════════════════════════════════════════════════════════
    // ── Email / messaging service keys ────────────────────────────────
    // ═══════════════════════════════════════════════════════════════════
    PatternDef { pattern: r"key-[0-9a-f]{32}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.85, validator: None, context_words: &["mailgun", "mail"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"(?i)mailchimp[_\s]?(?:api[_\s]?)?key\s*[=:]\s*[0-9a-f]{32}-us[0-9]{1,2}", replacement: "[masked:api_key]****", mask_type: "api_key", score: 0.95, validator: None, context_words: &["mailchimp"], action: Action::Mask, sensitivity: Sensitivity::Low },

    // ═══════════════════════════════════════════════════════════════════
    // ── Cryptographic keys ────────────────────────────────────────────
    // ═══════════════════════════════════════════════════════════════════
    PatternDef { pattern: r"AGE-SECRET-KEY-1[0-9A-Z]{58}", replacement: "[masked:private_key]****", mask_type: "private_key", score: 1.0, validator: None, context_words: &[], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"-----BEGIN[A-Z ]*PRIVATE KEY-----(?s:.)*?-----END[A-Z ]*PRIVATE KEY-----", replacement: "[masked:private_key]****", mask_type: "private_key", score: 1.0, validator: None, context_words: &[], action: Action::Mask, sensitivity: Sensitivity::Low },

    // ��══════════════════════════════════════════════════════════════════
    // ── Database & infrastructure secrets ─────────────────────────────
    // ═══════════════════════════════════════════════════════════════════
    PatternDef { pattern: r"(postgresql|postgres|redis|mongodb|mongodb\+srv|amqp|amqps|mysql|mariadb|cockroachdb)://[^:]+:[^@]+@", replacement: "$1://[masked]:****@", mask_type: "db_connection", score: 0.95, validator: None, context_words: &["database", "db", "connection"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r#"(SECRET_KEY|API_KEY|JWT_SECRET|ENCRYPTION_KEY|PRIVATE_KEY|AUTH_SECRET|SESSION_SECRET)\s*=\s*["'][^"']{16,}["']"#, replacement: "[masked:env_var]****", mask_type: "env_var", score: 0.90, validator: None, context_words: &[], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r#"(password|passwd|pwd)\s*=\s*["'][^"']{8,}["']"#, replacement: "[masked:password]****", mask_type: "password", score: 0.85, validator: None, context_words: &["password", "auth", "login"], action: Action::Mask, sensitivity: Sensitivity::Low },

    // ═══════════════════════════════════════════════════════════════════
    // ── Bearer / JWT tokens ───────────────────────────────────────────
    // ═══════════════════════════════════════════════════════════════════
    PatternDef { pattern: r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", replacement: "[masked:bearer]****", mask_type: "bearer", score: 0.90, validator: None, context_words: &["authorization", "auth", "header"], action: Action::Mask, sensitivity: Sensitivity::Low },
    PatternDef { pattern: r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", replacement: "[masked:jwt]****", mask_type: "jwt", score: 0.90, validator: None, context_words: &["token", "jwt", "auth"], action: Action::Mask, sensitivity: Sensitivity::Low },

    // ═══════════════════════════════════════════════════════════════════
    // ── Generic / high-FP patterns (High sensitivity) ─────────────────
    // ═══════════════════════════════════════════════════════════════════
    PatternDef { pattern: r#"(?i)(?:api[_\s]?key|apikey|api_secret|api_token|access_token|auth_token)\s*[=:]\s*["']?[A-Za-z0-9\-_.]{20,}["']?"#, replacement: "[masked:generic_secret]****", mask_type: "generic_secret", score: 0.60, validator: None, context_words: &["key", "secret", "token", "credential", "auth"], action: Action::Mask, sensitivity: Sensitivity::High },
    PatternDef { pattern: r#"(?i)(?:token|secret|credential)\s*[:=]\s*["'][A-Za-z0-9\-_./+=]{30,}["']"#, replacement: "[masked:generic_secret]****", mask_type: "generic_secret", score: 0.55, validator: None, context_words: &["key", "secret", "token", "auth"], action: Action::Mask, sensitivity: Sensitivity::High },

    // ═══════════════════════════════════════════════════════════════════
    // ── PII — personally identifiable information (Medium sensitivity)
    // ═══════════════════════════════════════════════════════════════════
    PatternDef { pattern: r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", replacement: "[masked:email]****", mask_type: "email", score: 0.80, validator: None, context_words: &["email", "mail", "contact", "address", "send", "from", "to"], action: Action::Mask, sensitivity: Sensitivity::Medium },
    PatternDef { pattern: r"\+?[0-9]{10,15}", replacement: "[masked:phone]****", mask_type: "phone", score: 0.55, validator: None, context_words: &["phone", "call", "mobile", "cell", "tel", "telephone", "contact", "whatsapp", "sms"], action: Action::Mask, sensitivity: Sensitivity::Medium },
    PatternDef { pattern: r"\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b", replacement: "[masked:ssn]****", mask_type: "ssn", score: 0.70, validator: Some(ssn_check), context_words: &["ssn", "social", "security", "taxpayer"], action: Action::Mask, sensitivity: Sensitivity::Medium },
    PatternDef { pattern: r"\b[0-9]{4}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}\b", replacement: "[masked:card]****", mask_type: "card", score: 0.60, validator: Some(luhn_check), context_words: &["card", "credit", "debit", "visa", "mastercard", "amex", "payment"], action: Action::Mask, sensitivity: Sensitivity::Medium },
    PatternDef { pattern: r"\b(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b", replacement: "[masked:ip]****", mask_type: "ip", score: 0.55, validator: None, context_words: &["server", "host", "address", "ip", "connect", "network"], action: Action::Mask, sensitivity: Sensitivity::Medium },
    PatternDef { pattern: r"\b[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}\b", replacement: "[masked:mac]****", mask_type: "mac", score: 0.75, validator: None, context_words: &["mac", "hardware", "network", "interface", "ethernet"], action: Action::Mask, sensitivity: Sensitivity::Medium },
];
