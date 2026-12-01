use super::*;

// Helper: mask without block (all actions treated as Mask for legacy tests)
fn mask_text_no_block(text: &str) -> String {
    // For tests that expect masking behavior, use min_score=0 and empty allowlist
    mask_text_with_log(text, &mut None, None)
}

// ===== BASIC MASKING TESTS =====

#[test]
fn masks_anthropic_key() {
    let s = format!("My key is {}{}", "sk-ant-api03-", "abc123def456ghi789jkl012mno345pqr678stu901vwx234yz567abc890def123ghi456jkl789mno012pqr345stu678");
    let masked = mask_text_no_block(&s);
    assert!(masked.contains("[masked:api_key]"), "got: {}", masked);
    assert!(!masked.contains("sk-ant-"), "got: {}", masked);
}

#[test]
fn masks_postgres_url() {
    let s = "postgresql://user:secretpass@localhost:5432/db";
    let masked = mask_text_no_block(s);
    assert!(
        masked.contains("[BLOCKED:db_connection]") || masked.contains("[masked]"),
        "got: {}",
        masked
    );
    assert!(!masked.contains("secretpass"), "got: {}", masked);
}

#[test]
fn masks_email() {
    let s = "Contact me at user@example.com";
    let masked = mask_text_no_block(s);
    assert!(masked.contains("[masked:email]"), "got: {}", masked);
    assert!(!masked.contains("user@example.com"), "got: {}", masked);
}

#[test]
fn leaves_normal_text() {
    let s = "Hello world, this is normal code: const x = 42;";
    assert_eq!(mask_text(s), s);
}

#[test]
fn masks_phone() {
    let s = "Call +79991234567 for support";
    let masked = mask_text_no_block(s);
    assert!(masked.contains("[masked:phone]"), "got: {}", masked);
    assert!(!masked.contains("79991234567"), "got: {}", masked);
}

#[test]
fn masks_bearer_token() {
    let s = "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
    let masked = mask_text_no_block(s);
    assert!(masked.contains("[masked:bearer]"), "got: {}", masked);
}

#[test]
fn masks_redis_url() {
    let s = "redis://default:mysecret@localhost:6379";
    let masked = mask_text_no_block(s);
    assert!(!masked.contains("mysecret"), "got: {}", masked);
}

#[test]
fn masks_aws_key() {
    let aws_key = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
    let s = format!("Access key: {}", aws_key);
    let masked = mask_text_no_block(&s);
    assert!(masked.contains("[masked:api_key]"), "got: {}", masked);
    assert!(!masked.contains(&aws_key), "got: {}", masked);
}

#[test]
fn masks_slack_token() {
    let s = format!(
        "SLACK_TOKEN={}b-{}-{}-abcdefghijklmnop",
        "xox", "000000000000", "000000000000"
    );
    let masked = mask_text_no_block(&s);
    assert!(masked.contains("[masked:api_key]"), "got: {}", masked);
    assert!(!masked.contains("xoxb-"), "got: {}", masked);
}

#[test]
fn masks_twilio_key() {
    let s = "Account SID: AC1234567890abcdef1234567890abcdef12";
    let masked = mask_text_no_block(s);
    assert!(masked.contains("[masked:api_key]"), "got: {}", masked);
}

#[test]
fn masks_sendgrid_key() {
    let s = format!(
        "{}.{}.{}",
        "SG", "abcdefghij1234567890AB", "abcdefghijklmnopqrstuvwxyz1234567890123abcdef"
    );
    let masked = mask_text_no_block(&s);
    assert!(masked.contains("[masked:api_key]"), "got: {}", masked);
}

#[test]
fn masks_npm_token() {
    let s = "//registry.npmjs.org/:_authToken=npm_abcdef123456789012345678901234567890";
    let masked = mask_text_no_block(s);
    assert!(masked.contains("[masked:api_key]"), "got: {}", masked);
}

#[test]
fn masks_ssn() {
    let s = "SSN: 123-45-6789";
    let masked = mask_text_no_block(s);
    assert!(masked.contains("[masked:ssn]"), "got: {}", masked);
    assert!(!masked.contains("123-45-6789"), "got: {}", masked);
}

#[test]
fn masks_credit_card_luhn_valid() {
    // 4111111111111111 passes Luhn
    let s = "Card: 4111 1111 1111 1111";
    let masked = mask_text_no_block(s);
    assert!(
        masked.contains("[masked:card]"),
        "Luhn-valid card not masked: {}",
        masked
    );
}

#[test]
fn rejects_credit_card_luhn_invalid() {
    // 1234567890123456 fails Luhn — should NOT be masked
    let s = "Number: 1234 5678 9012 3456";
    let masked = mask_text_no_block(s);
    assert!(
        !masked.contains("[masked:card]"),
        "Luhn-invalid number was masked: {}",
        masked
    );
}

#[test]
fn masks_ipv4() {
    let s = "Server at 192.168.1.100";
    let masked = mask_text_no_block(s);
    assert!(masked.contains("[masked:ip]"), "got: {}", masked);
    assert!(!masked.contains("192.168.1.100"), "got: {}", masked);
}

#[test]
fn masks_mac_address() {
    let s = "MAC: aa:bb:cc:dd:ee:ff";
    let masked = mask_text_no_block(s);
    assert!(masked.contains("[masked:mac]"), "got: {}", masked);
}

#[test]
fn masks_digitalocean_token() {
    let s = format!(
        "{}{}",
        "dop_v1_", "aabbccddeeffaabbccddeeffaabbccddeeffaabbccddeeffaabbccddeeffaabb"
    );
    let masked = mask_text_no_block(&s);
    assert!(masked.contains("[masked:api_key]"), "got: {}", masked);
}

#[test]
fn masks_hashicorp_vault_token() {
    let s = format!("{}{}", "hvs.CAES", "abcdefghijklmnopqrstuvwxyz1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890abcdefghijklmnopqrstuvwxyz1234567890");
    let masked = mask_text_no_block(&s);
    assert!(masked.contains("[masked:api_key]"), "got: {}", masked);
}

// ===== NEW PATTERN TESTS =====

#[test]
fn masks_gitlab_token() {
    let s = format!("GITLAB_TOKEN={}{}", "glpat-", "abcdefghij1234567890");
    let masked = mask_text_no_block(&s);
    assert!(
        masked.contains("[masked:api_key]"),
        "GitLab token not masked: {}",
        masked
    );
    assert!(!masked.contains("glpat-"), "got: {}", masked);
}

#[test]
fn masks_mailgun_key() {
    let s = format!("{}{}", "key-", "1234567890abcdef1234567890abcdef");
    let masked = mask_text_no_block(&s);
    assert!(
        masked.contains("[masked:api_key]"),
        "Mailgun key not masked: {}",
        masked
    );
}

#[test]
fn masks_openai_project_key() {
    let s = format!("{}{}", "sk-proj-", "AbCdEfGhIjKlMnOpQrSt12345678");
    let masked = mask_text_no_block(&s);
    assert!(
        masked.contains("[masked:api_key]"),
        "OpenAI project key not masked: {}",
        masked
    );
}

#[test]
fn masks_huggingface_token() {
    let s = format!("{}ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefgh", "hf_");
    let masked = mask_text_no_block(&s);
    assert!(
        masked.contains("[masked:api_key]"),
        "HuggingFace token not masked: {}",
        masked
    );
}

#[test]
fn masks_github_oauth_token() {
    let s = format!("{}{}", "gho_", "abcdefghijklmnopqrstuvwxyz1234567890");
    let masked = mask_text_no_block(&s);
    assert!(
        masked.contains("[masked:api_key]"),
        "GitHub OAuth not masked: {}",
        masked
    );
}

#[test]
fn masks_google_oauth_client_secret() {
    let s = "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";
    let masked = mask_text_no_block(s);
    assert!(
        masked.contains("[masked:api_key]"),
        "Google OAuth secret not masked: {}",
        masked
    );
}

#[test]
fn masks_openai_proxy_key() {
    let s = "cr_8ce490ef0ff3fb37cbc288500bb3303eb5a93cb491ae7e9c30eaf40b38613289";
    let masked = mask_text_no_block(s);
    assert!(
        masked.contains("[masked:api_key]"),
        "OpenAI proxy key not masked: {}",
        masked
    );
}

#[test]
fn masks_gitlab_deploy_token() {
    let s = format!("{}{}", "gldt-", "abcdef1234567890abcdef");
    let masked = mask_text_no_block(&s);
    assert!(
        masked.contains("[masked:api_key]"),
        "GitLab deploy token not masked: {}",
        masked
    );
}

#[test]
fn masks_slack_webhook() {
    let s = format!(
        "https://hooks.slack.com/services/{}/{}/abcdefghijklmnopqrstuvwx",
        "T00000000", "B00000000"
    );
    let masked = mask_text_no_block(&s);
    assert!(
        masked.contains("[masked:webhook]"),
        "Slack webhook not masked: {}",
        masked
    );
}

#[test]
fn masks_sentry_token() {
    let token = format!("sntrys_{}", "a".repeat(48));
    let masked = mask_text_no_block(&token);
    assert!(
        masked.contains("[masked:api_key]"),
        "Sentry token not masked: {}",
        masked
    );
}

#[test]
fn masks_grafana_sa_token() {
    let s = format!(
        "{}{}{}",
        "glsa_", "abcdefghijklmnopqrstuvwxyz123456", "_12345678"
    );
    let masked = mask_text_no_block(&s);
    assert!(
        masked.contains("[masked:api_key]"),
        "Grafana SA not masked: {}",
        masked
    );
}

#[test]
fn masks_new_relic_insert_key() {
    let s = format!("{}{}", "NRII-", "abcdefghijklmnopqrstuvwxyz123456");
    let masked = mask_text_no_block(&s);
    assert!(
        masked.contains("[masked:api_key]"),
        "New Relic key not masked: {}",
        masked
    );
}

#[test]
fn masks_flyio_token() {
    let s = format!("{} {}", "FlyV1", "fm1_AbCdEfGhIjKlMnOpQrSt");
    let masked = mask_text_no_block(&s);
    assert!(
        masked.contains("[masked:api_key]"),
        "Fly.io token not masked: {}",
        masked
    );
}

#[test]
fn masks_shopify_token() {
    let s = format!("{}{}", "shpat_", "aabbccddeeffaabbccddeeffaabbccdd");
    let masked = mask_text_no_block(&s);
    assert!(
        masked.contains("[masked:api_key]"),
        "Shopify token not masked: {}",
        masked
    );
}

#[test]
fn masks_doppler_token() {
    let token = format!("dp.pt.{}", "a".repeat(43));
    let masked = mask_text_no_block(&token);
    assert!(
        masked.contains("[masked:api_key]"),
        "Doppler token not masked: {}",
        masked
    );
}

#[test]
fn masks_age_secret_key() {
    let key = format!("AGE-SECRET-KEY-1{}", "A".repeat(58));
    let masked = mask_text_no_block(&key);
    assert!(
        masked.contains("[masked:private_key]"),
        "age key not masked: {}",
        masked
    );
}

#[test]
fn masks_square_token() {
    let s = format!("{}{}", "sq0atp-", "abcdefghijklmnopqrstuv12");
    let masked = mask_text_no_block(&s);
    assert!(
        masked.contains("[masked:api_key]"),
        "Square token not masked: {}",
        masked
    );
}

#[test]
fn masks_linear_api_key() {
    let key = format!("lin_api_{}", "A".repeat(40));
    let masked = mask_text_no_block(&key);
    assert!(
        masked.contains("[masked:api_key]"),
        "Linear key not masked: {}",
        masked
    );
}

#[test]
fn masks_ms_teams_webhook() {
    let s =
        "https://contoso.webhook.office.com/webhookb2/abc123@def456/IncomingWebhook/ghi789/jkl012";
    let masked = mask_text_no_block(s);
    assert!(
        masked.contains("[masked:webhook]"),
        "Teams webhook not masked: {}",
        masked
    );
}

#[test]
fn masks_alibaba_access_key() {
    let s = format!("{}{}", "LTAI", "1234567890abcdefghij");
    let masked = mask_text_no_block(&s);
    assert!(
        masked.contains("[masked:api_key]"),
        "Alibaba key not masked: {}",
        masked
    );
}

// ===== SENSITIVITY TESTS =====

#[test]
fn sensitivity_low_masks_api_keys() {
    let s = format!("Key: {}{}", "AKIA", "IOSFODNN7EXAMPLE");
    let result = mask_text_full_with_sensitivity(&s, 0.0, &[], &mut None, None, Sensitivity::Low);
    match result {
        MaskResult::Ok(masked) => assert!(
            masked.contains("[masked:api_key]"),
            "API key should be masked at Low: {}",
            masked
        ),
        _ => panic!("unexpected block"),
    }
}

#[test]
fn sensitivity_low_skips_pii() {
    let s = "Email: user@example.com";
    let result = mask_text_full_with_sensitivity(s, 0.0, &[], &mut None, None, Sensitivity::Low);
    match result {
        MaskResult::Ok(masked) => {
            assert_eq!(masked, s, "Email should NOT be masked at Low sensitivity")
        }
        _ => panic!("unexpected block"),
    }
}

#[test]
fn sensitivity_medium_masks_pii() {
    let s = "Email: user@example.com";
    let result = mask_text_full_with_sensitivity(s, 0.0, &[], &mut None, None, Sensitivity::Medium);
    match result {
        MaskResult::Ok(masked) => assert!(
            masked.contains("[masked:email]"),
            "Email should be masked at Medium: {}",
            masked
        ),
        _ => panic!("unexpected block"),
    }
}

#[test]
fn sensitivity_medium_skips_generic_secret() {
    let s = r#"api_key = "abcdef1234567890abcdef1234""#;
    let result = mask_text_full_with_sensitivity(s, 0.0, &[], &mut None, None, Sensitivity::Medium);
    match result {
        MaskResult::Ok(masked) => assert!(
            !masked.contains("[masked:generic_secret]"),
            "Generic secret should NOT be masked at Medium: {}",
            masked
        ),
        _ => panic!("unexpected block"),
    }
}
