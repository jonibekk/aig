//! Detection engine: one-way masking of secrets and Uzbek PII, shared by
//! every front end (reverse proxy, local MITM, ICAP).
//!
//!   secrets      -> [REDACTED:LABEL]
//!   cards        -> [CARD:8600 12** **** 4417]   (PCI-style first 6 / last 4)
//!   phone, PINFL, passport, email -> [PHONE_a3f9]  (keyed HMAC: same value, same tag)
//!   national IDs (SSN, My Number, IIN, IBAN...) -> [SSN_a3f9], see ids.rs
//!
//! Speed: one RegexSet pass finds which detectors can match a string at all;
//! only those run. Most strings in a request match none and cost one scan.

use hmac::{Hmac, Mac};
use crate::ids::{Check, IDS};
use regex::{Captures, Regex, RegexSet};
use serde_json::Value;
use sha2::Sha256;
use std::collections::BTreeMap;

pub type Stats = BTreeMap<&'static str, usize>;

/// Hosts whose traffic is decrypted (MITM) or scanned (ICAP). Everything else
/// is tunneled untouched. Subdomains match too. Extend with GUARD_EXTRA_HOSTS.
pub const AI_HOSTS: &[&str] = &[
    "api.anthropic.com", "claude.ai",
    "api.openai.com", "chatgpt.com", "chat.openai.com",
    "generativelanguage.googleapis.com", "gemini.google.com",
    "api.x.ai", "grok.com",
    "api.githubcopilot.com", "copilot.microsoft.com",
    "api.deepseek.com", "chat.deepseek.com",
    "api.mistral.ai", "api.perplexity.ai",
];

/// The built-in AI hosts plus GUARD_EXTRA_HOSTS.
pub fn ai_host_list() -> Vec<String> {
    let extra = std::env::var("GUARD_EXTRA_HOSTS").unwrap_or_default();
    AI_HOSTS
        .iter()
        .map(|s| s.to_string())
        .chain(extra.split(',').map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()))
        .collect()
}

pub fn is_ai_host(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    ai_host_list().iter().any(|h| host == *h || host.ends_with(&format!(".{h}")))
}

#[derive(Clone, Copy)]
enum Kind {
    /// The whole match becomes [REDACTED:LABEL], if the optional check passes.
    Secret(Option<Check>),
    Tag,
    /// Group `v` (or the whole match) becomes a tag, if the optional check passes.
    Id(Option<Check>),
    Card,
    Assign,
}

struct Rule {
    label: &'static str,
    kind: Kind,
    re: Regex,
}

/// An extra detector that runs after the built-in rules, on text they have
/// already masked: a local model, a customer's own patterns. Implementations
/// live outside this crate.
pub trait Detector: Send + Sync {
    /// Mask what this detector finds in `text`, adding counts per type to
    /// `stats`. None = nothing found.
    fn redact(&self, text: &str, stats: &mut Stats) -> Option<String>;
}

pub struct Guard {
    detectors: Vec<Rule>,
    extra: Vec<Box<dyn Detector>>,
    set: RegexSet,
    key: Vec<u8>,
    pub leak_re: Regex,
    member_expr: Regex,
}

const SKIP_KEYS: &[&str] = &[
    "signature", "id", "tool_use_id", "model", "type", "role",
    "media_type", "cache_control", "tools", "stop_sequences",
];

impl Guard {
    pub fn new(key: Vec<u8>) -> Self {
        // ASCII word boundaries: Unicode `\b` forces the slow regex engine on
        // any non-ASCII text, and an ASCII boundary also separates digits from
        // CJK or Cyrillic text ("は1234", "ИНН1234") the way we want.
        let d = |label, kind, pat: &str| Rule { label, kind, re: Regex::new(&pat.replace(r"\b", r"(?-u:\b)")).unwrap() };
        let mut detectors = vec![
            d("PRIVATE_KEY", Kind::Secret(None), r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
            d("ANTHROPIC_KEY", Kind::Secret(None), r"\bsk-ant-[A-Za-z0-9_\-]{20,}"),
            d("OPENAI_KEY", Kind::Secret(None), r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}"),
            d("AWS_KEY", Kind::Secret(None), r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
            d("GITHUB_TOKEN", Kind::Secret(None), r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
            d("GITLAB_TOKEN", Kind::Secret(None), r"\bglpat-[A-Za-z0-9_\-]{20,}"),
            d("STRIPE_KEY", Kind::Secret(None), r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{20,}"),
            d("SLACK_TOKEN", Kind::Secret(None), r"\bxox[abposr]-[A-Za-z0-9\-]{10,}"),
            d("GOOGLE_KEY", Kind::Secret(None), r"\bAIza[0-9A-Za-z_\-]{35}\b"),
            d("SENDGRID_KEY", Kind::Secret(None), r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b"),
            d("NPM_TOKEN", Kind::Secret(None), r"\bnpm_[A-Za-z0-9]{36}\b"),
            d("RESEND_KEY", Kind::Secret(Some(looks_random)), r"\bre_[A-Za-z0-9_]{20,}"),
            d("JWT", Kind::Secret(None), r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
            d("CONN_PASSWORD", Kind::Assign, r"\b([a-z][a-z0-9+.\-]*://[^\s:/@]+)(:)([^\s@/]{3,})@"),
            d("SECRET", Kind::Assign, r#"(?i)\b([A-Za-z0-9_]*?(?:password|passwd|passphrase|pwd|secret[A-Za-z0-9_]*|token|credentials?|[_-]?key|[_-]pass|(?-i:[a-z]Pass)))(["']?\s*[:=]\s*["']?)([^\s"'`,;]{6,})"#),
            d("EMAIL", Kind::Tag, r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
            d("CARD", Kind::Card, r"\b\d{4}[ \-]?\d{4}[ \-]?\d{4}[ \-]?\d{4}\b"),
            d("PHONE", Kind::Tag, r"(?:\+998|\b998)[ \-]?\(?\d{2}\)?[ \-]?\d{3}[ \-]?\d{2}[ \-]?\d{2}\b"),
            d("PINFL", Kind::Tag, r"\b[1-6]\d{13}\b"),
            d("PASSPORT", Kind::Tag, r"\b[A-Z]{2}\d{7}\b"),
            // Street addresses with a house number: Russian (ул. Навои, д. 7, кв. 12),
            // Uzbek (Registon ko'chasi 5, 12-kvartal, 45-uy) and English (221B Baker Street).
            d("ADDRESS", Kind::Tag, r"(?i)(?:ул\.|улица|пр-т|просп\.|проспект|пер\.|переулок|б-р|бульвар|шоссе|мкр\.?)\s*[А-ЯЁA-Z0-9][^,\n]{0,40},\s*(?:д\.|дом)\s*\d+[а-яa-z]?(?:\s*,\s*(?:кв\.|квартира|оф\.|офис)\s*\d+)?"),
            d("ADDRESS", Kind::Tag, r"(?i)\b[\p{L}'ʻ‘’]+\s+(?:ko['ʻ‘’]?chasi|кўчаси|shoh ko['ʻ‘’]?chasi|mavzesi|massivi)\s*,?\s*\d+[a-z]?(?:\s*-?\s*uy\b)?"),
            d("ADDRESS", Kind::Tag, r"(?i)\b\d+\s*-\s*(?:kvartal|мавзе|квартал)\s*,\s*\d+\s*-?\s*(?:uy|үй|уй|дом)\b"),
            d("ADDRESS", Kind::Tag, r"\b\d+[A-Z]?\s+(?:[A-Z][a-z]+\s+){1,3}(?i:street|st\.|avenue|ave\.|road|rd\.|boulevard|blvd\.?|lane|drive|parkway)\b"),
        ];
        detectors.extend(IDS.iter().map(|&(label, pat, check)| d(label, Kind::Id(check), pat)));
        // Last: a long random-looking token no other rule recognised.
        detectors.push(d("TOKEN", Kind::Secret(Some(looks_like_token)), r"\b[A-Za-z0-9]{16,}\b"));
        // Unicode-heavy patterns (addresses: any-script letters, case-insensitive
        // Cyrillic) blow up the combined automaton; they're cheap on their own,
        // so they skip the prefilter and always run.
        // The broad patterns together overflow the regex engine's default lazy-DFA
        // cache (10 MB) and it drops to its slow engine: give it room.
        let set = regex::RegexSetBuilder::new(detectors.iter().map(|d| if d.label == "ADDRESS" { r"[^\s\S]" } else { d.re.as_str() }))
            .dfa_size_limit(64 << 20)
            .build()
            .unwrap();
        Guard {
            detectors,
            extra: Vec::new(),
            set,
            key,
            leak_re: Regex::new(r"\[REDACTED:[A-Z_]+\]|\[[A-Z_]+_[0-9a-f]{4}\]|\[CARD:").unwrap(),
            member_expr: Regex::new(r"^[A-Za-z_$][\w$]*(?:\.[\w$]+)+$").unwrap(),
        }
    }

    fn tag(&self, label: &str, value: &str) -> String {
        let norm: String = match label {
            "PHONE" | "PINFL" => value.chars().filter(|c| c.is_ascii_digit()).collect(),
            "EMAIL" => value.to_lowercase(),
            _ => value.to_string(),
        };
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key).expect("hmac key");
        mac.update(label.as_bytes());
        mac.update(b":");
        mac.update(norm.as_bytes());
        format!("[{label}_{}]", hex::encode(&mac.finalize().into_bytes()[..2]))
    }

    fn looks_like_code(&self, v: &str) -> bool {
        const TYPES: &[&str] = &["string", "number", "boolean", "any", "null", "undefined", "true", "false", "none"];
        v.starts_with(['[', '$', '{', '<', '*'])
            || v.contains(['(', ')', '{', '}'])
            || TYPES.contains(&v.to_ascii_lowercase().as_str())
            || self.member_expr.is_match(v)
            || v.chars().all(|c| c.is_ascii_alphabetic() || c == '_')
    }

    fn apply(&self, det: &Rule, c: &Captures) -> Option<String> {
        match det.kind {
            Kind::Secret(check) => check.map_or(true, |f| f(&c[0])).then(|| format!("[REDACTED:{}]", det.label)),
            Kind::Tag => Some(self.tag(det.label, &c[0])),
            Kind::Id(check) => {
                let whole = c.get(0).unwrap();
                let v = c.name("v").unwrap_or(whole);
                if !check.map_or(true, |f| f(v.as_str())) {
                    return None;
                }
                // Same ID, any formatting -> same tag.
                let norm: String = v.as_str().chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_uppercase();
                let (a, b) = (v.start() - whole.start(), v.end() - whole.start());
                Some(format!("{}{}{}", &c[0][..a], self.tag(det.label, &norm), &c[0][b..]))
            }
            Kind::Card => {
                let d: String = c[0].chars().filter(|c| c.is_ascii_digit()).collect();
                let uz = d.starts_with("8600") || d.starts_with("9860");
                (luhn(&d) || uz).then(|| format!("[CARD:{} {}** **** {}]", &d[0..4], &d[4..6], &d[12..16]))
            }
            Kind::Assign => {
                if self.looks_like_code(&c[3]) {
                    return None;
                }
                let whole = c.get(0).unwrap();
                let rest_from = c.get(3).unwrap().end() - whole.start();
                Some(format!("{}{}[REDACTED:{}]{}", &c[1], &c[2], det.label, &c[0][rest_from..]))
            }
        }
    }

    /// Add a detector that runs after the rules.
    pub fn with(mut self, d: Box<dyn Detector>) -> Self {
        self.extra.push(d);
        self
    }

    /// Mask one string: the rules, then any extra detectors.
    pub fn redact_str(&self, s: &str, stats: &mut Stats) -> Option<String> {
        let mut cur = self.redact_rules(s, stats);
        for d in &self.extra {
            if let Some(n) = d.redact(cur.as_deref().unwrap_or(s), stats) {
                cur = Some(n);
            }
        }
        cur
    }

    fn redact_rules(&self, s: &str, stats: &mut Stats) -> Option<String> {
        let candidates = self.set.matches(s);
        let mut cur: Option<String> = None;
        for (i, det) in self.detectors.iter().enumerate() {
            if !candidates.matched(i) && det.label != "ADDRESS" {
                continue;
            }
            let text = cur.as_deref().unwrap_or(s);
            let mut hits = 0usize;
            let out = det
                .re
                .replace_all(text, |c: &Captures| match self.apply(det, c) {
                    Some(r) => {
                        hits += 1;
                        r
                    }
                    None => c[0].to_string(),
                })
                .into_owned();
            if hits > 0 {
                *stats.entry(det.label).or_default() += hits;
                cur = Some(out);
            }
        }
        cur
    }

    pub fn walk(&self, v: &mut Value, stats: &mut Stats, scanned: &mut usize) {
        match v {
            Value::String(s) => {
                *scanned += 1;
                // JSON packed inside a string (Gemini's f.req, tool results):
                // mask its own strings first, one level deeper...
                let t = s.trim_start();
                if t.starts_with('{') || t.starts_with('[') {
                    if let Ok(mut inner) = serde_json::from_str::<Value>(s) {
                        let before: usize = stats.values().sum();
                        self.walk(&mut inner, stats, scanned);
                        if stats.values().sum::<usize>() > before {
                            *s = inner.to_string();
                        }
                    }
                }
                // ...then the string as text, where `"password": "..."` keeps its key.
                if let Some(n) = self.redact_str(s, stats) {
                    *s = n;
                }
            }
            Value::Array(a) => a.iter_mut().for_each(|x| self.walk(x, stats, scanned)),
            Value::Object(o) => {
                let (skip_block, is_b64) = {
                    let t = o.get("type").and_then(Value::as_str).unwrap_or("");
                    // Thinking blocks are signed by the API; editing them gives a 400.
                    (t == "thinking" || t == "redacted_thinking", t == "base64")
                };
                if skip_block {
                    return;
                }
                for (k, x) in o.iter_mut() {
                    if SKIP_KEYS.contains(&k.as_str()) || (is_b64 && k == "data") {
                        continue;
                    }
                    self.walk(x, stats, scanned);
                }
            }
            _ => {}
        }
    }
}

pub fn luhn(d: &str) -> bool {
    let mut sum = 0u32;
    for (i, ch) in d.chars().rev().enumerate() {
        let mut n = ch.to_digit(10).unwrap_or(0);
        if i % 2 == 1 {
            n *= 2;
            if n > 9 {
                n -= 9;
            }
        }
        sum += n;
    }
    !d.is_empty() && sum % 10 == 0
}

/// A key-shaped string with both letters and digits (not a long identifier like re_compile_pattern).
/// A bare token: letters of both cases and digits, high character variety.
/// Hex (hashes, ids) and long words or identifiers don't qualify.
fn looks_like_token(s: &str) -> bool {
    let (upper, lower, digits) = s.bytes().fold((0, 0, 0), |(u, l, d), b| {
        (u + b.is_ascii_uppercase() as usize, l + b.is_ascii_lowercase() as usize, d + b.is_ascii_digit() as usize)
    });
    if upper < 2 || lower < 2 || digits < 2 || s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let mut counts = [0u32; 128];
    s.bytes().for_each(|b| counts[b as usize] += 1);
    let n = s.len() as f64;
    let entropy: f64 = counts.iter().filter(|&&c| c > 0).map(|&c| { let p = c as f64 / n; -p * p.log2() }).sum();
    (s.len() >= 20 && entropy >= 4.0) || (s.len() >= 16 && entropy >= 3.9 && digits >= 3)
}

fn looks_random(s: &str) -> bool {
    s.bytes().any(|b| b.is_ascii_digit()) && s.bytes().filter(|b| b.is_ascii_uppercase()).count() >= 2
}

pub fn fmt_stats(s: &Stats) -> String {
    s.iter().map(|(k, v)| format!("{k}:{v}")).collect::<Vec<_>>().join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g() -> Guard {
        Guard::new(b"test".to_vec())
    }
    fn r(s: &str) -> String {
        let mut st = Stats::new();
        g().redact_str(s, &mut st).unwrap_or_else(|| s.to_string())
    }

    #[test]
    fn masks_secrets() {
        assert_eq!(r("DB_PASSWORD=hunter2!x"), "DB_PASSWORD=[REDACTED:SECRET]");
        assert!(r("key sk-ant-api03-abcdefghijklmnopqrstuvwxyz").contains("[REDACTED:ANTHROPIC_KEY]"));
        assert_eq!(r("postgres://app:s3cretPw@db:5432/x"), "postgres://app:[REDACTED:CONN_PASSWORD]@db:5432/x");
    }

    #[test]
    fn leaves_code_alone() {
        for s in [
            "constructor(private token: TokenService) {}",
            "const password = req.body.password;",
            "password: string;",
            "password: z.string().min(8)",
            "token = ${TOKEN}",
        ] {
            assert_eq!(r(s), s, "should not mask: {s}");
        }
    }

    #[test]
    fn uzbek_pii() {
        let a = r("tel +998 90 123 45 67");
        let b = r("tel 998901234567");
        assert!(a.starts_with("tel [PHONE_"));
        assert_eq!(a, b, "same number, different formatting -> same tag");
        assert!(r("PINFL 31203951234567").contains("[PINFL_"));
        assert!(r("passport AB1234567").contains("[PASSPORT_"));
        assert_eq!(r("card 8600 1234 5678 4417"), "card [CARD:8600 12** **** 4417]");
    }

    #[test]
    fn json_walk_skips_signed_blocks() {
        let mut v = serde_json::json!({"messages": [{"role": "assistant", "content": [
            {"type": "thinking", "thinking": "pw=hunter2!x", "signature": "abc"},
            {"type": "text", "text": "pw=hunter2!x password=hunter2!x"}
        ]}]});
        let mut st = Stats::new();
        let mut n = 0;
        g().walk(&mut v, &mut st, &mut n);
        assert_eq!(v["messages"][0]["content"][0]["thinking"], "pw=hunter2!x");
        assert_eq!(v["messages"][0]["content"][1]["text"], "pw=hunter2!x password=[REDACTED:SECRET]");
    }

    #[test]
    fn extra_detectors_run_after_rules() {
        struct Upper;
        impl Detector for Upper {
            fn redact(&self, t: &str, st: &mut Stats) -> Option<String> {
                t.contains("Alice").then(|| {
                    *st.entry("PERSON").or_default() += 1;
                    t.replace("Alice", "[PERSON]")
                })
            }
        }
        let g = Guard::new(b"test".to_vec()).with(Box::new(Upper));
        let mut st = Stats::new();
        let input = format!("Alice, DB_PASSWORD={}", ["hunter2", "fake", "secret"].join("-"));
        let out = g.redact_str(&input, &mut st).unwrap();
        assert_eq!(out, "[PERSON], DB_PASSWORD=[REDACTED:SECRET]");
        assert_eq!((st["PERSON"], st["SECRET"]), (1, 1));
    }

    #[test]
    fn ai_hosts() {
        assert!(is_ai_host("api.anthropic.com"));
        assert!(is_ai_host("API.OpenAI.com."));
        assert!(is_ai_host("eu.api.openai.com"));
        assert!(!is_ai_host("notopenai.com"));
        assert!(!is_ai_host("github.com"));
    }
}
