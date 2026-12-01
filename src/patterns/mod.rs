//! Regex patterns for PII/sensitive data masking.
//!
//! Table-driven approach with RegexSet for fast pre-filtering,
//! checksum validation, confidence scoring, context-aware boosting,
//! allow-lists, block actions, and custom pattern loading.

use crate::config::{CustomAction, CustomPatternDef};
use crate::filter_log::FilterLogger;
use regex::{Regex, RegexSet};
use std::sync::OnceLock;

// ─── Actions ───────────────────────────────────────────────────────

/// What to do when a pattern matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Replace matched text with the replacement string.
    Mask,
    /// Reject the entire text (return Err from mask_text).
    Block,
    /// Log the match but do not modify the text.
    Observe,
}

/// Sensitivity level — controls which patterns are active.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Sensitivity {
    /// Secrets only (API keys, private keys, DB connections, passwords).
    Low = 0,
    /// Secrets + PII (email, phone, SSN, card, IP, MAC). Default.
    Medium = 1,
    /// Everything including context-dependent and high-FP patterns.
    High = 2,
    /// All patterns + entropy detection.
    Paranoid = 3,
}

impl Sensitivity {
    pub fn parse(s: &str) -> Self {
        s.parse().unwrap_or(Self::Medium)
    }
}

impl std::str::FromStr for Sensitivity {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "low" | "0" => Ok(Self::Low),
            "medium" | "1" => Ok(Self::Medium),
            "high" | "2" => Ok(Self::High),
            "paranoid" | "3" => Ok(Self::Paranoid),
            _ => Ok(Self::Medium),
        }
    }
}

// ─── Pattern definition ────────────────────────────────────────────

mod defs;
use defs::PATTERN_DEFS;

/// Score boost when context words are found near a match.
const CONTEXT_BOOST: f32 = 0.25;
/// Window (in chars) around a match to search for context words.
const CONTEXT_WINDOW: usize = 60;

// ─── Compiled rules ────────────────────────────────────────────────

struct CompiledRule {
    regex: Regex,
    replacement: &'static str,
    mask_type: &'static str,
    score: f32,
    validator: Option<fn(&str) -> bool>,
    context_words: &'static [&'static str],
    action: Action,
    sensitivity: Sensitivity,
}

/// All patterns compiled into individual Regex objects (lazy, once).
fn compiled_rules() -> &'static [CompiledRule] {
    static RULES: OnceLock<Vec<CompiledRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        PATTERN_DEFS
            .iter()
            .map(|def| CompiledRule {
                regex: Regex::new(def.pattern).unwrap(),
                replacement: def.replacement,
                mask_type: def.mask_type,
                score: def.score,
                validator: def.validator,
                context_words: def.context_words,
                action: def.action,
                sensitivity: def.sensitivity,
            })
            .collect()
    })
}

/// RegexSet for fast pre-filtering.
fn rule_set() -> &'static RegexSet {
    static SET: OnceLock<RegexSet> = OnceLock::new();
    SET.get_or_init(|| {
        let patterns: Vec<&str> = PATTERN_DEFS.iter().map(|d| d.pattern).collect();
        RegexSet::new(&patterns).unwrap()
    })
}

// ─── Context scoring ───────────────────────────────────────────────

fn floor_char_boundary(text: &str, index: usize) -> usize {
    let bounded = index.min(text.len());
    if text.is_char_boundary(bounded) {
        return bounded;
    }

    let mut candidate = bounded;
    while candidate > 0 && !text.is_char_boundary(candidate) {
        candidate -= 1;
    }
    candidate
}

fn ceil_char_boundary(text: &str, index: usize) -> usize {
    let mut candidate = index.min(text.len());
    while candidate < text.len() && !text.is_char_boundary(candidate) {
        candidate += 1;
    }
    candidate
}

/// Check if any context word appears near a match position.
fn has_context(text: &str, match_start: usize, match_end: usize, context_words: &[&str]) -> bool {
    if context_words.is_empty() {
        return false;
    }
    let window_start = match_start.saturating_sub(CONTEXT_WINDOW);
    let window_end = (match_end + CONTEXT_WINDOW).min(text.len());
    // Ensure we don't slice mid-char
    let window_start = floor_char_boundary(text, window_start);
    let window_end = ceil_char_boundary(text, window_end);
    let window = &text[window_start..window_end].to_lowercase();
    context_words.iter().any(|w| window.contains(w))
}

/// Compute effective score for a match, boosting if context words found.
fn effective_score(rule: &CompiledRule, text: &str, match_start: usize, match_end: usize) -> f32 {
    let mut s = rule.score;
    if has_context(text, match_start, match_end, rule.context_words) {
        s = (s + CONTEXT_BOOST).min(1.0);
    }
    s
}

// ─── Allow-list ────────────────────────────────────────────────────

/// Default allow-list entries that are never masked.
const DEFAULT_ALLOWLIST: &[&str] = &[
    "127.0.0.1",
    "0.0.0.0",
    "255.255.255.255",
    "255.255.255.0",
    "0.0.0.1",
    "localhost",
    "192.168.1.1",
];

/// Check if a matched value is in the allow-list.
fn is_allowed(matched: &str, extra_allowlist: &[String]) -> bool {
    if DEFAULT_ALLOWLIST.contains(&matched) {
        return true;
    }
    extra_allowlist.iter().any(|a| a == matched)
}

// ─── Core masking logic ────────────────────────────────────────────

/// Compiled custom patterns from `patterns.toml`.
#[derive(Debug, Clone, Default)]
pub struct CompiledCustomPatterns {
    set: Option<RegexSet>,
    rules: Vec<CompiledCustomRule>,
}

#[derive(Debug, Clone)]
struct CompiledCustomRule {
    regex: Regex,
    replacement: String,
    mask_type: String,
    score: f32,
    action: CustomAction,
}

impl CompiledCustomPatterns {
    pub fn compile(defs: &[CustomPatternDef]) -> Self {
        let mut pat_strs = Vec::new();
        let mut rules = Vec::new();
        for def in defs {
            match Regex::new(&def.pattern) {
                Ok(regex) => {
                    pat_strs.push(def.pattern.as_str());
                    rules.push(CompiledCustomRule {
                        regex,
                        replacement: def.replacement.clone(),
                        mask_type: def.mask_type.clone(),
                        score: def.score,
                        action: def.action,
                    });
                }
                Err(e) => tracing::warn!(
                    pattern = %def.pattern,
                    mask_type = %def.mask_type,
                    error = %e,
                    "Skipping invalid custom pattern regex"
                ),
            }
        }
        let set = if pat_strs.is_empty() {
            None
        } else {
            RegexSet::new(&pat_strs).ok()
        };
        Self { set, rules }
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

/// Masking options wired from runtime configuration.
#[derive(Debug, Clone, Copy)]
pub struct MaskOptions<'a> {
    pub min_score: f32,
    pub allowlist: &'a [String],
    pub sensitivity: Sensitivity,
    pub custom_patterns: Option<&'a CompiledCustomPatterns>,
}

impl<'a> MaskOptions<'a> {
    pub fn new(min_score: f32, allowlist: &'a [String], sensitivity: Sensitivity) -> Self {
        Self {
            min_score,
            allowlist,
            sensitivity,
            custom_patterns: None,
        }
    }
}

/// Result of masking — either the masked text or a block error.
#[derive(Debug)]
pub enum MaskResult {
    Ok(String),
    Blocked {
        mask_type: String,
        matched_sha256_prefix: String,
    },
}

/// Apply a single pattern replacement with validation, scoring, allow-list.
fn apply(
    text: String,
    re: &Regex,
    rule: &CompiledRule,
    min_score: f32,
    allowlist: &[String],
    log: &mut Option<&mut FilterLogger>,
    context: Option<&str>,
) -> Result<String, (String, String)> {
    // Collect matches that pass validation and scoring
    let mut valid_matches: Vec<(usize, usize, String)> = Vec::new();

    for m in re.find_iter(&text) {
        let matched = m.as_str();

        // Allow-list check
        if is_allowed(matched, allowlist) {
            continue;
        }

        // Validator check
        if let Some(validator) = rule.validator {
            if !validator(matched) {
                continue;
            }
        }

        // Score check
        let score = effective_score(rule, &text, m.start(), m.end());
        if score < min_score {
            continue;
        }

        // Block action: never leak plaintext secret characters in logs or error payloads
        if rule.action == Action::Block {
            let hash_prefix = crate::filter_log::sha256_prefix(matched);
            return Err((rule.mask_type.to_string(), hash_prefix));
        }

        // Observe action — log but don't mask
        if rule.action == Action::Observe {
            if let Some(l) = log.as_mut() {
                l.record(rule.mask_type, 1, context);
                l.record_audit(rule.mask_type, matched);
            }
            continue;
        }

        valid_matches.push((m.start(), m.end(), matched.to_string()));
    }

    if valid_matches.is_empty() {
        return Ok(text);
    }

    if let Some(l) = log.as_mut() {
        l.record(rule.mask_type, valid_matches.len() as u32, context);
        for (_, _, matched) in &valid_matches {
            l.record_audit(rule.mask_type, matched);
        }
    }

    // For simple case where all matches pass, use replace_all
    // For filtered matches, we need manual replacement
    let all_match = re.find_iter(&text).count() == valid_matches.len();
    if all_match {
        return Ok(re.replace_all(&text, rule.replacement).into_owned());
    }

    // Manual replacement for filtered matches (reverse order to preserve positions)
    let mut result = text;
    for (start, end, _) in valid_matches.into_iter().rev() {
        let slice = result[start..end].to_string();
        let replaced = re.replace(&slice, rule.replacement);
        result.replace_range(start..end, &replaced);
    }
    Ok(result)
}

fn apply_custom_patterns(
    mut text: String,
    custom: &CompiledCustomPatterns,
    min_score: f32,
    allowlist: &[String],
    log: &mut Option<&mut FilterLogger>,
    context: Option<&str>,
) -> Result<String, (String, String)> {
    let Some(set) = &custom.set else {
        return Ok(text);
    };
    let matching = set.matches(&text);
    if !matching.matched_any() {
        return Ok(text);
    }
    for idx in matching.iter() {
        let rule = &custom.rules[idx];
        if rule.score < min_score {
            continue;
        }
        let mut valid_matches: Vec<(usize, usize, String)> = Vec::new();
        for m in rule.regex.find_iter(&text) {
            let matched = m.as_str();
            if is_allowed(matched, allowlist) {
                continue;
            }
            match rule.action {
                CustomAction::Block => {
                    return Err((
                        rule.mask_type.clone(),
                        crate::filter_log::sha256_prefix(matched),
                    ));
                }
                CustomAction::Observe => {
                    if let Some(l) = log.as_mut() {
                        l.record(&rule.mask_type, 1, context);
                        l.record_audit(&rule.mask_type, matched);
                    }
                }
                CustomAction::Mask => {
                    valid_matches.push((m.start(), m.end(), matched.to_string()));
                }
            }
        }
        if valid_matches.is_empty() {
            continue;
        }
        if let Some(l) = log.as_mut() {
            l.record(&rule.mask_type, valid_matches.len() as u32, context);
            for (_, _, matched) in &valid_matches {
                l.record_audit(&rule.mask_type, matched);
            }
        }
        let mut next = text;
        for (start, end, _) in valid_matches.into_iter().rev() {
            let slice = next[start..end].to_string();
            let replaced = rule.regex.replace(&slice, rule.replacement.as_str());
            next.replace_range(start..end, &replaced);
        }
        text = next;
    }
    Ok(text)
}

/// Mask sensitive data in text. Use `mask_text_with_log` when filter logging is enabled.
pub fn mask_text(text: &str) -> String {
    match mask_text_full(text, 0.0, &[], &mut None, None) {
        MaskResult::Ok(s) => s,
        MaskResult::Blocked { .. } => "[BLOCKED: sensitive content detected]".to_string(),
    }
}

/// Mask sensitive data with all options.
pub fn mask_text_full(
    text: &str,
    min_score: f32,
    allowlist: &[String],
    log: &mut Option<&mut FilterLogger>,
    context: Option<&str>,
) -> MaskResult {
    mask_text_full_with_sensitivity(
        text,
        min_score,
        allowlist,
        log,
        context,
        Sensitivity::Medium,
    )
}

/// Mask sensitive data with all options including sensitivity level.
pub fn mask_text_full_with_sensitivity(
    text: &str,
    min_score: f32,
    allowlist: &[String],
    log: &mut Option<&mut FilterLogger>,
    context: Option<&str>,
    sensitivity: Sensitivity,
) -> MaskResult {
    let opts = MaskOptions::new(min_score, allowlist, sensitivity);
    mask_text_with_options(text, &opts, log, context)
}

/// Mask sensitive data using compiled custom patterns, sensitivity level, and paranoid entropy.
pub fn mask_text_with_options(
    text: &str,
    opts: &MaskOptions<'_>,
    log: &mut Option<&mut FilterLogger>,
    context: Option<&str>,
) -> MaskResult {
    let mut result = text.to_string();

    if let Some(custom) = opts.custom_patterns {
        match apply_custom_patterns(result, custom, opts.min_score, opts.allowlist, log, context) {
            Ok(new_text) => result = new_text,
            Err((mask_type, hash_prefix)) => {
                return MaskResult::Blocked {
                    mask_type,
                    matched_sha256_prefix: hash_prefix,
                };
            }
        }
    }

    let matching = rule_set().matches(&result);
    if matching.matched_any() {
        let rules = compiled_rules();
        for idx in matching.iter() {
            let rule = &rules[idx];
            if rule.sensitivity > opts.sensitivity {
                continue;
            }
            match apply(
                result,
                &rule.regex,
                rule,
                opts.min_score,
                opts.allowlist,
                log,
                context,
            ) {
                Ok(new_text) => result = new_text,
                Err((mask_type, hash_prefix)) => {
                    return MaskResult::Blocked {
                        mask_type,
                        matched_sha256_prefix: hash_prefix,
                    };
                }
            }
        }
    }

    if opts.sensitivity == Sensitivity::Paranoid {
        let (entropy_masked, entropy_count) = crate::entropy::mask_high_entropy_with_allowlist(
            &result,
            crate::entropy::DEFAULT_ENTROPY_THRESHOLD,
            opts.allowlist,
        );
        if entropy_count > 0 {
            if let Some(l) = log.as_mut() {
                l.record("high_entropy", entropy_count, context);
            }
            result = entropy_masked;
        }
    }

    MaskResult::Ok(result)
}

/// Backward-compatible mask_text_with_log (treats blocks as mask).
pub fn mask_text_with_log(
    text: &str,
    log: &mut Option<&mut FilterLogger>,
    context: Option<&str>,
) -> String {
    match mask_text_full(text, 0.0, &[], log, context) {
        MaskResult::Ok(s) => s,
        MaskResult::Blocked { mask_type, .. } => {
            format!("[BLOCKED:{}]", mask_type)
        }
    }
}

#[cfg(test)]
mod tests_core;

#[cfg(test)]
mod tests_scoring;
