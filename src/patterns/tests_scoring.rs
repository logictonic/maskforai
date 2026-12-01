use super::defs::{luhn_check, ssn_check};
use super::*;

fn mask_text_no_block(text: &str) -> String {
    mask_text_with_log(text, &mut None, None)
}

#[test]
fn sensitivity_high_masks_generic_secret() {
    let s = r#"api_key = "abcdef1234567890abcdef1234""#;
    let result = mask_text_full_with_sensitivity(s, 0.0, &[], &mut None, None, Sensitivity::High);
    match result {
        MaskResult::Ok(masked) => assert!(
            masked.contains("[masked:generic_secret]"),
            "Generic secret should be masked at High: {}",
            masked
        ),
        _ => panic!("unexpected block"),
    }
}

// ===== ALLOW-LIST TESTS =====

#[test]
fn allowlist_skips_localhost_ip() {
    let s = "Server at 127.0.0.1";
    let result = mask_text_full(s, 0.0, &[], &mut None, None);
    match result {
        MaskResult::Ok(masked) => assert_eq!(masked, s, "127.0.0.1 should be allowed"),
        _ => panic!("unexpected block"),
    }
}

#[test]
fn allowlist_skips_custom_entries() {
    let s = "Contact test@internal.corp";
    let allowlist = vec!["test@internal.corp".to_string()];
    let result = mask_text_full(s, 0.0, &allowlist, &mut None, None);
    match result {
        MaskResult::Ok(masked) => {
            assert_eq!(masked, s, "Custom allowlist entry should be skipped")
        }
        _ => panic!("unexpected block"),
    }
}

#[test]
fn allowlist_does_not_skip_non_listed() {
    let s = "Contact secret@external.com";
    let result = mask_text_full(s, 0.0, &[], &mut None, None);
    match result {
        MaskResult::Ok(masked) => assert!(
            masked.contains("[masked:email]"),
            "Non-listed email should be masked: {}",
            masked
        ),
        _ => panic!("unexpected block"),
    }
}

// ===== PRIVATE KEY / DB CONNECTION — MASK (not block) =====

#[test]
fn masks_private_key() {
    let s = [
        "-----BEGIN ",
        "RSA PRIVATE KEY-----\nMIIBogIBAAJBALR\n-----END RSA PRIVATE KEY-----",
    ]
    .concat();
    let result = mask_text_full(&s, 0.0, &[], &mut None, None);
    match result {
        MaskResult::Ok(masked) => {
            assert!(
                masked.contains("[masked:private_key]"),
                "PEM not masked: {}",
                masked
            );
            assert!(
                !masked.contains("MIIBogIBAAJBALR"),
                "key leaked: {}",
                masked
            );
        }
        MaskResult::Blocked { .. } => panic!("Should mask, not block"),
    }
}

#[test]
fn masks_db_connection() {
    let s = "postgresql://user:secretpass@localhost:5432/db";
    let result = mask_text_full(s, 0.0, &[], &mut None, None);
    match result {
        MaskResult::Ok(masked) => {
            assert!(masked.contains("[masked]"), "DB URL not masked: {}", masked);
            assert!(
                !masked.contains("secretpass"),
                "password leaked: {}",
                masked
            );
        }
        MaskResult::Blocked { .. } => panic!("Should mask, not block"),
    }
}

// ===== CONFIDENCE SCORING TESTS =====

#[test]
fn low_score_pattern_skipped_with_high_threshold() {
    // Phone has score=0.55, with threshold 0.8 it should be skipped
    let s = "Number: +79991234567";
    let result = mask_text_full(s, 0.8, &[], &mut None, None);
    match result {
        MaskResult::Ok(masked) => assert_eq!(
            masked, s,
            "Low-score phone should be skipped with high threshold"
        ),
        _ => panic!("unexpected block"),
    }
}

#[test]
fn high_score_pattern_passes_threshold() {
    // API key has score=0.95, should pass threshold 0.8
    let s = format!("Key: {}{}", "AKIA", "IOSFODNN7EXAMPLE");
    let result = mask_text_full(&s, 0.8, &[], &mut None, None);
    match result {
        MaskResult::Ok(masked) => assert!(
            masked.contains("[masked:api_key]"),
            "High-score key should pass threshold: {}",
            masked
        ),
        _ => panic!("unexpected block"),
    }
}

// ===== CONTEXT-AWARE BOOSTING TESTS =====

#[test]
fn context_boosts_phone_score() {
    // Phone (score=0.55) + context word "call" → score=0.80
    // With threshold 0.75, should be masked because of context boost
    let s = "Call me at +79991234567";
    let result = mask_text_full(s, 0.75, &[], &mut None, None);
    match result {
        MaskResult::Ok(masked) => assert!(
            masked.contains("[masked:phone]"),
            "Phone with context 'call' should be boosted: {}",
            masked
        ),
        _ => panic!("unexpected block"),
    }
}

#[test]
fn no_context_phone_skipped_at_threshold() {
    // Phone (score=0.55) without context → stays 0.55
    // With threshold 0.75, should NOT be masked
    let s = "Number is +79991234567 ok";
    let result = mask_text_full(s, 0.75, &[], &mut None, None);
    match result {
        MaskResult::Ok(masked) => assert!(
            !masked.contains("[masked:phone]"),
            "Phone without context should not be masked at 0.75: {}",
            masked
        ),
        _ => panic!("unexpected block"),
    }
}

#[test]
fn context_boosts_ip_score() {
    // IP (score=0.55) + context word "server" → 0.80
    let s = "Server address is 192.168.1.100";
    let result = mask_text_full(s, 0.75, &[], &mut None, None);
    match result {
        MaskResult::Ok(masked) => assert!(
            masked.contains("[masked:ip]"),
            "IP with context 'server' should be boosted: {}",
            masked
        ),
        _ => panic!("unexpected block"),
    }
}

// ===== LUHN VALIDATION TESTS =====

#[test]
fn luhn_valid_visa() {
    assert!(luhn_check("4111111111111111"));
}

#[test]
fn luhn_valid_mastercard() {
    assert!(luhn_check("5500000000000004"));
}

#[test]
fn luhn_invalid() {
    assert!(!luhn_check("1234567890123456"));
}

#[test]
fn luhn_valid_with_spaces() {
    assert!(luhn_check("4111 1111 1111 1111"));
}

// ===== SSN VALIDATION TESTS =====

#[test]
fn ssn_valid() {
    assert!(ssn_check("123-45-6789"));
}

#[test]
fn ssn_invalid_area_000() {
    assert!(!ssn_check("000-45-6789"));
}

#[test]
fn ssn_invalid_area_666() {
    assert!(!ssn_check("666-45-6789"));
}

#[test]
fn ssn_invalid_area_900_plus() {
    assert!(!ssn_check("900-45-6789"));
}

#[test]
fn ssn_invalid_group_00() {
    assert!(!ssn_check("123-00-6789"));
}

#[test]
fn ssn_invalid_serial_0000() {
    assert!(!ssn_check("123-45-0000"));
}

// ===== FALSE POSITIVE TESTS =====

#[test]
fn no_false_positive_short_sk_prefix() {
    let s = "Use sk-short as variable name";
    assert_eq!(mask_text(s), s);
}

#[test]
fn no_false_positive_akia_short() {
    let s = "AKIA is an abbreviation";
    assert_eq!(mask_text(s), s);
}

#[test]
fn no_false_positive_normal_url() {
    let s = "Visit https://example.com/path?q=1 for more info";
    assert_eq!(mask_text(s), s);
}

#[test]
fn no_false_positive_postgres_no_password() {
    let s = "postgresql://localhost:5432/db";
    assert_eq!(mask_text(s), s);
}

#[test]
fn no_false_positive_short_number() {
    let s = "Order #123456789 confirmed";
    assert_eq!(mask_text(s), s);
}

#[test]
fn no_false_positive_not_an_email() {
    let s = "variable user@localhost is used";
    assert_eq!(mask_text(s), s);
}

#[test]
fn no_false_positive_version_number_not_ip() {
    let s = "Version 1.2.3 released";
    assert_eq!(mask_text(s), s);
}

#[test]
fn no_false_positive_hex_not_mac() {
    let s = "Time is 12:34:56";
    assert_eq!(mask_text(s), s);
}

#[test]
fn no_false_positive_ssn_not_enough_digits() {
    let s = "Code 12-34-567 is invalid";
    assert_eq!(mask_text(s), s);
}

#[test]
fn no_false_positive_short_password_env() {
    let s = r#"password='short'"#;
    assert_eq!(mask_text(s), s);
}

#[test]
fn no_false_positive_plain_code() {
    let s = "fn main() { let x = vec![1, 2, 3]; println!(\"{:?}\", x); }";
    assert_eq!(mask_text(s), s);
}

#[test]
fn no_false_positive_json_structure() {
    let s = r#"{"model":"claude-3-5-sonnet","max_tokens":1024,"messages":[]}"#;
    assert_eq!(mask_text(s), s);
}

#[test]
fn no_false_positive_luhn_invalid_card() {
    // Random 16-digit number that fails Luhn should NOT be masked
    let s = "ID: 1234567812345678";
    let masked = mask_text(s);
    assert!(
        !masked.contains("[masked:card]"),
        "Luhn-invalid number masked: {}",
        masked
    );
}

#[test]
fn no_false_positive_ssn_invalid_area() {
    // SSN with area 000 should NOT be masked
    let s = "Code: 000-12-3456";
    let masked = mask_text(s);
    assert!(
        !masked.contains("[masked:ssn]"),
        "Invalid SSN masked: {}",
        masked
    );
}

// ===== MISSED DETECTION TESTS =====

#[test]
fn catches_mongodb_srv_url() {
    let s = "mongodb+srv://admin:p4ssw0rd@cluster.mongodb.net/mydb";
    let result = mask_text_full(s, 0.0, &[], &mut None, None);
    match result {
        MaskResult::Ok(masked) => {
            assert!(!masked.contains("p4ssw0rd"), "password leaked: {}", masked);
        }
        MaskResult::Blocked { .. } => panic!("Should mask, not block"),
    }
}

#[test]
fn catches_amqp_url() {
    let s = "amqp://guest:guest@rabbitmq:5672/vhost";
    let result = mask_text_full(s, 0.0, &[], &mut None, None);
    match result {
        MaskResult::Ok(masked) => {
            assert!(!masked.contains("guest:guest"), "leaked: {}", masked)
        }
        MaskResult::Blocked { .. } => panic!("Should mask, not block"),
    }
}

#[test]
fn catches_mysql_url() {
    let s = "mysql://root:secret@db.example.com:3306/mydb";
    let result = mask_text_full(s, 0.0, &[], &mut None, None);
    match result {
        MaskResult::Ok(masked) => assert!(!masked.contains("secret"), "leaked: {}", masked),
        MaskResult::Blocked { .. } => panic!("Should mask, not block"),
    }
}

#[test]
fn catches_jwt_standalone() {
    let s = "token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.rq8a1K9gZk4xQl5Nx5v2Bg";
    let masked = mask_text_no_block(s);
    assert!(
        masked.contains("[masked:jwt]"),
        "JWT not masked: {}",
        masked
    );
}

#[test]
fn catches_private_key_pem() {
    let s = [
        "-----BEGIN ",
        "RSA PRIVATE KEY-----\nMIIBogIBAAJBALR\n-----END RSA PRIVATE KEY-----",
    ]
    .concat();
    let result = mask_text_full(&s, 0.0, &[], &mut None, None);
    match result {
        MaskResult::Ok(masked) => assert!(
            masked.contains("[masked:private_key]"),
            "PEM not masked: {}",
            masked
        ),
        MaskResult::Blocked { .. } => panic!("Should mask, not block"),
    }
}

#[test]
fn catches_generic_secret_env() {
    let s = r#"SECRET_KEY = "abcdef1234567890abcdef""#;
    let masked = mask_text_no_block(s);
    assert!(
        masked.contains("[masked:env_var]"),
        "SECRET_KEY not masked: {}",
        masked
    );
}

#[test]
fn catches_password_env_double_quotes() {
    let s = r#"password="mysuperpassword123""#;
    let masked = mask_text_no_block(s);
    assert!(
        masked.contains("[masked:password]"),
        "password not masked: {}",
        masked
    );
}

#[test]
fn catches_openrouter_key() {
    let key = format!("sk-or-v1-{}", "a".repeat(64));
    let s = format!("Key: {}", key);
    let masked = mask_text_no_block(&s);
    assert!(
        masked.contains("[masked:api_key]"),
        "OpenRouter key not masked: {}",
        masked
    );
}

#[test]
fn catches_stripe_live_key() {
    let s = format!("{}{}", "sk_live_", "abcdefghijklmnopqrstuvwx");
    let masked = mask_text_no_block(&s);
    assert!(
        masked.contains("[masked:api_key]"),
        "Stripe key not masked: {}",
        masked
    );
}

#[test]
fn catches_perplexity_key() {
    let key = format!("pplx-{}", "a".repeat(40));
    let masked = mask_text_no_block(&key);
    assert!(
        masked.contains("[masked:api_key]"),
        "Perplexity key not masked: {}",
        masked
    );
}

#[test]
fn catches_google_firebase_key() {
    let key = format!("AIza{}", "A".repeat(35));
    let masked = mask_text_no_block(&key);
    assert!(
        masked.contains("[masked:api_key]"),
        "Firebase key not masked: {}",
        masked
    );
}

// ===== MULTI-PATTERN TESTS =====

#[test]
fn masks_multiple_types_in_one_text() {
    let s = "Email admin@corp.com, call +11234567890, server at 10.0.0.1";
    let masked = mask_text_no_block(s);
    assert!(
        masked.contains("[masked:email]"),
        "email missed: {}",
        masked
    );
    assert!(
        masked.contains("[masked:phone]"),
        "phone missed: {}",
        masked
    );
    assert!(masked.contains("[masked:ip]"), "ip missed: {}", masked);
}

#[test]
fn masks_key_and_email_together() {
    let s = format!("Key {}{} sent to user@test.com", "AKIA", "IOSFODNN7EXAMPLE");
    let masked = mask_text_no_block(&s);
    assert!(
        masked.contains("[masked:api_key]"),
        "key missed: {}",
        masked
    );
    assert!(
        masked.contains("[masked:email]"),
        "email missed: {}",
        masked
    );
}

// ===== REGEXSET CONSISTENCY TEST =====

#[test]
fn regexset_matches_agree_with_individual() {
    let aws_sample = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
    let test_cases = vec![
        "Hello world, no sensitive data",
        "Email: test@example.com",
        aws_sample.as_str(),
        "192.168.1.1",
        "aa:bb:cc:dd:ee:ff",
        "SSN: 123-45-6789",
        r#"SECRET_KEY = "abcdefghij1234567890""#,
    ];

    let set = rule_set();
    let rules = compiled_rules();

    for text in &test_cases {
        let set_matches = set.matches(text);
        for (i, rule) in rules.iter().enumerate() {
            let individual = rule.regex.is_match(text);
            let from_set = set_matches.matched(i);
            assert_eq!(
                individual, from_set,
                "Pattern {} ('{}') disagrees: regex={}, set={} on text: {}",
                i, rule.mask_type, individual, from_set, text
            );
        }
    }
}

// ===== EMPTY / EDGE CASES =====

#[test]
fn handles_empty_string() {
    assert_eq!(mask_text(""), "");
}

#[test]
fn handles_whitespace_only() {
    let s = "   \n\t  ";
    assert_eq!(mask_text(s), s);
}

#[test]
fn handles_unicode_text() {
    let s = "Привет мир! Это обычный текст на русском.";
    assert_eq!(mask_text(s), s);
}

#[test]
fn masked_output_never_contains_original_sensitive_data() {
    let sk_key = format!("{}{}", "sk-ant-api03-", "abc123def456ghi789jkl012mno345pqr678stu901vwx234yz567abc890def123ghi456jkl789mno012pqr345stu678");
    let secrets = vec![
        sk_key.as_str(),
        "user@example.com",
        "+79991234567",
        "123-45-6789",
        "192.168.1.100",
        "aa:bb:cc:dd:ee:ff",
    ];
    let text = secrets.join(" | ");
    let masked = mask_text_no_block(&text);
    for secret in &secrets {
        assert!(
            !masked.contains(secret),
            "Secret '{}' leaked! Result: {}",
            secret,
            masked
        );
    }
}

#[test]
fn custom_patterns_and_audit_entries_work_together() {
    let defs = vec![
        CustomPatternDef {
            pattern: r"CUST_[A-Z0-9]{8}".to_string(),
            replacement: "[masked:cust]****".to_string(),
            mask_type: "cust_tok".to_string(),
            score: 0.9,
            action: CustomAction::Mask,
        },
        CustomPatternDef {
            pattern: r"FORBID_[0-9]{4}".to_string(),
            replacement: String::new(),
            mask_type: "forbidden".to_string(),
            score: 0.9,
            action: CustomAction::Block,
        },
    ];
    let compiled = CompiledCustomPatterns::compile(&defs);
    let mut logger = FilterLogger::with_audit(false);
    let mut log = Some(&mut logger);
    let opts = MaskOptions {
        min_score: 0.0,
        allowlist: &[],
        sensitivity: Sensitivity::Medium,
        custom_patterns: Some(&compiled),
    };
    let res = mask_text_with_options("token CUST_ABCD1234", &opts, &mut log, None);
    match res {
        MaskResult::Ok(s) => assert_eq!(s, "token [masked:cust]****"),
        MaskResult::Blocked { .. } => panic!("should mask, not block"),
    }
    assert_eq!(logger.audit_entries().len(), 1);
    assert_eq!(logger.audit_entries()[0].0, "cust_tok");
    assert_eq!(logger.audit_entries()[0].1.len(), 64);

    let blocked = mask_text_with_options("bad FORBID_9999", &opts, &mut None, None);
    match blocked {
        MaskResult::Blocked {
            mask_type,
            matched_sha256_prefix,
        } => {
            assert_eq!(mask_type, "forbidden");
            assert_eq!(matched_sha256_prefix.len(), 12);
            assert!(!matched_sha256_prefix.contains("FORBID"));
        }
        MaskResult::Ok(_) => panic!("expected block"),
    }
}
