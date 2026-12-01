use hmac::{Hmac, Mac};
use crate::ids::{Check, IDS};
use regex::{Captures, Regex, RegexSet};
use serde_json::Value;
use sha2::Sha256;
use std::collections::BTreeMap;

pub type Stats = BTreeMap<&'static str, usize>;

pub const AI_HOSTS: &[&str] = &[
    "api.anthropic.com", "claude.ai",
    "api.openai.com", "chatgpt.com", "chat.openai.com",
    "generativelanguage.googleapis.com", "gemini.google.com",
    "geminiweb-pa.clients6.google.com",
    "api.x.ai", "grok.com",
    "api.githubcopilot.com", "copilot.microsoft.com",
    "api.deepseek.com", "chat.deepseek.com",
    "api.mistral.ai", "api.perplexity.ai",
];

// Built-in AI hosts plus those in GUARD_EXTRA_HOSTS
pub fn ai_host_list() -> Vec<String> {
    let extra = std::env::var("GUARD_EXTRA_HOSTS").unwrap_or_default();
    AI_HOSTS
        .iter()
        .map(|s| s.to_string())
        .chain(extra.split(',').map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()))
        .collect()
}

// Whether a host belongs to an AI domain
pub fn is_ai_host(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    ai_host_list().iter().any(|h| host == *h || host.ends_with(&format!(".{h}")))
}

#[derive(Clone, Copy)]
enum Kind {
    Secret(Option<Check>),
    Tag,
    Id(Option<Check>),
    Card,
    Assign,
}

struct Rule {
    label: &'static str,
    kind: Kind,
    re: Regex,
}

pub trait Detector: Send + Sync {
    // Mask what this detector finds, counting each type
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

const B64_RUN: &str = r"[A-Za-z0-9+/]{16,}={0,2}";

const VENDOR_KEYS: &[&str] = &[
    "PRIVATE_KEY", "ANTHROPIC_KEY", "OPENAI_KEY", "AWS_KEY", "GITHUB_TOKEN", "GITLAB_TOKEN",
    "STRIPE_KEY", "SLACK_TOKEN", "SENDGRID_KEY", "NPM_TOKEN", "RESEND_KEY",
];

#[derive(PartialEq)]
enum Field {
    Auth,
    Secret,
    Other,
}

// Classify a field name: credential, secret or other
fn field_kind(key: &str) -> Field {
    let n: String = key.chars().filter(char::is_ascii_alphanumeric).collect::<String>().to_ascii_lowercase();
    let auth = n.contains("token") || n.contains("session") || n.contains("sentinel") || n.starts_with("csrf")
        || n.starts_with("xsrf") || n.starts_with("authoriz") || n == "auth" || n == "nonce";
    let secret = n.contains("password") || n.contains("passwd") || n.contains("passphrase") || n.ends_with("pwd")
        || n.contains("secret") || n.contains("credential") || n.ends_with("apikey") || n.ends_with("privatekey")
        || n == "key" || (n.ends_with("pass") && n.len() > 4);
    if auth {
        Field::Auth
    } else if secret {
        Field::Secret
    } else {
        Field::Other
    }
}

const SKIP_KEYS: &[&str] = &[
    "signature", "id", "tool_use_id", "model", "type", "role",
    "media_type", "cache_control", "tools", "stop_sequences",
];

impl Guard {
    // Compile all rules and the shared prefilter set
    pub fn new(key: Vec<u8>) -> Self {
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
            d("SECRET", Kind::Assign, r#"(?i)\b([A-Za-z0-9_]*?(?:password|passwd|passphrase|pwd|secret[A-Za-z0-9_]*|token|credentials?|[_-]?key|[_-]pass|(?-i:[a-z]Pass)))(["']?\s*[:=]\s*["']?)([^\s"'`,;&]+(?:&[^\s"'`,;&=]+)*)(?:[\s"'`,;&]|$)"#),
            d("EMAIL", Kind::Tag, r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
            d("CARD", Kind::Card, r"\b\d{4}[ \-]?\d{4}[ \-]?\d{4}[ \-]?\d{4}\b"),
            d("PHONE", Kind::Tag, r"(?:\+998|\b998)[ \-]?\(?\d{2}\)?[ \-]?\d{3}[ \-]?\d{2}[ \-]?\d{2}\b"),
            d("PINFL", Kind::Tag, r"\b[1-6]\d{13}\b"),
            d("PASSPORT", Kind::Tag, r"\b[A-Z]{2}\d{7}\b"),
            d("ADDRESS", Kind::Tag, r"(?i)(?:ул\.|улица|пр-т|просп\.|проспект|пер\.|переулок|б-р|бульвар|шоссе|мкр\.?)\s*[А-ЯЁA-Z0-9][^,\n]{0,40},\s*(?:д\.|дом)\s*\d+[а-яa-z]?(?:\s*,\s*(?:кв\.|квартира|оф\.|офис)\s*\d+)?"),
            d("ADDRESS", Kind::Tag, r"(?i)\b[\p{L}'ʻ‘’]+\s+(?:ko['ʻ‘’]?chasi|кўчаси|shoh ko['ʻ‘’]?chasi|mavzesi|massivi)\s*,?\s*\d+[a-z]?(?:\s*-?\s*uy\b)?"),
            d("ADDRESS", Kind::Tag, r"(?i)\b\d+\s*-\s*(?:kvartal|мавзе|квартал)\s*,\s*\d+\s*-?\s*(?:uy|үй|уй|дом)\b"),
            d("ADDRESS", Kind::Tag, r"\b\d+[A-Z]?\s+(?:[A-Z][a-z]+\s+){1,3}(?i:street|st\.|avenue|ave\.|road|rd\.|boulevard|blvd\.?|lane|drive|parkway)\b"),
        ];
        detectors.extend(IDS.iter().map(|&(label, pat, check)| d(label, Kind::Id(check), pat)));
        let set = regex::RegexSetBuilder::new(
            detectors.iter().map(|d| if d.label == "ADDRESS" { r"[^\s\S]" } else { d.re.as_str() }).chain([B64_RUN]),
        )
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

    // Stable keyed tag for a value, like [EMAIL_a1b2]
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

    // Whether a value is code, not a secret
    fn looks_like_code(&self, v: &str) -> bool {
        const TYPES: &[&str] = &["string", "number", "boolean", "any", "null", "undefined", "true", "false", "none"];
        v.starts_with(['[', '$', '{', '<', '*'])
            || v.contains(['(', ')', '{', '}'])
            || TYPES.contains(&v.to_ascii_lowercase().as_str())
            || self.member_expr.is_match(v)
            || v.chars().all(|c| c.is_ascii_alphabetic() || c == '_')
    }

    // What to replace in one match, and how
    fn apply(&self, det: &Rule, c: &Captures) -> Option<(usize, usize, String)> {
        let whole = c.get(0).unwrap();
        let all = |r: String| (whole.start(), whole.end(), r);
        match det.kind {
            Kind::Secret(check) => check.map_or(true, |f| f(&c[0])).then(|| all(format!("[REDACTED:{}]", det.label))),
            Kind::Tag => Some(all(self.tag(det.label, &c[0]))),
            Kind::Id(check) => {
                let v = c.name("v").unwrap_or(whole);
                if !check.map_or(true, |f| f(v.as_str())) {
                    return None;
                }
                let norm: String = v.as_str().chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_uppercase();
                Some((v.start(), v.end(), self.tag(det.label, &norm)))
            }
            Kind::Card => {
                let d: String = c[0].chars().filter(|c| c.is_ascii_digit()).collect();
                let uz = d.starts_with("8600") || d.starts_with("9860");
                (luhn(&d) || uz).then(|| all(format!("[CARD:{} {}** **** {}]", &d[0..4], &d[4..6], &d[12..16])))
            }
            Kind::Assign => {
                if c[3].len() < 6 || self.looks_like_code(&c[3]) {
                    return None;
                }
                let v = c.get(3).unwrap();
                Some((v.start(), v.end(), format!("[REDACTED:{}]", det.label)))
            }
        }
    }

    // Add a detector that runs after the rules
    pub fn with(mut self, d: Box<dyn Detector>) -> Self {
        self.extra.push(d);
        self
    }

    // Mask one string: rules, decoded copies, extra detectors
    pub fn redact_str(&self, s: &str, stats: &mut Stats) -> Option<String> {
        let candidates = self.set.matches(s);
        let mut cur = self.redact_rules_with(s, &candidates, stats);
        if crate::decode::may_decode(s.as_bytes()) {
            if let Some(n) = self.redact_encoded(cur.as_deref().unwrap_or(s), stats) {
                cur = Some(n);
            }
        }
        if candidates.matched(self.detectors.len()) {
            if let Some(n) = self.redact_base64(cur.as_deref().unwrap_or(s), stats) {
                cur = Some(n);
            }
        }
        for d in &self.extra {
            if let Some(n) = d.redact(cur.as_deref().unwrap_or(s), stats) {
                cur = Some(n);
            }
        }
        cur
    }

    // Run the rules on one string, prefiltered
    fn redact_rules(&self, s: &str, stats: &mut Stats) -> Option<String> {
        self.redact_rules_with(s, &self.set.matches(s), stats)
    }

    // Run the rules the prefilter says can match
    fn redact_rules_with(&self, s: &str, candidates: &regex::SetMatches, stats: &mut Stats) -> Option<String> {
        self.run_rules(s, |i, det| candidates.matched(i) || det.label == "ADDRESS", stats)
    }

    // Mask only vendor key formats, for credential fields
    fn redact_vendor(&self, s: &str, stats: &mut Stats) -> Option<String> {
        self.run_rules(s, |_, det| VENDOR_KEYS.contains(&det.label), stats)
    }

    // Apply the picked rules to text, in order
    fn run_rules(&self, s: &str, pick: impl Fn(usize, &Rule) -> bool, stats: &mut Stats) -> Option<String> {
        let mut cur: Option<String> = None;
        for (i, det) in self.detectors.iter().enumerate() {
            if !pick(i, det) {
                continue;
            }
            let text = cur.as_deref().unwrap_or(s);
            let mut hits = 0usize;
            let out = det
                .re
                .replace_all(text, |c: &Captures| match self.apply(det, c) {
                    Some((a, b, r)) => {
                        hits += 1;
                        let start = c.get(0).unwrap().start();
                        format!("{}{}{}", &c[0][..a - start], r, &c[0][b - start..])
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

    // Every match in text, without overlaps
    fn spans(&self, text: &str) -> Vec<(usize, usize, String, &'static str)> {
        let candidates = self.set.matches(text);
        let mut out: Vec<(usize, usize, String, &'static str)> = Vec::new();
        let mut taken: Vec<(usize, usize)> = Vec::new();
        for (i, det) in self.detectors.iter().enumerate() {
            if !candidates.matched(i) && det.label != "ADDRESS" {
                continue;
            }
            for c in det.re.captures_iter(text) {
                let m = c.get(0).unwrap();
                if taken.iter().any(|&(a, b)| m.start() < b && a < m.end()) {
                    continue;
                }
                if let Some((a, b, r)) = self.apply(det, &c) {
                    taken.push((m.start(), m.end()));
                    out.push((a, b, r, det.label));
                }
            }
        }
        out
    }

    // Find values in decoded lines, replace encoded originals
    fn redact_encoded(&self, s: &str, stats: &mut Stats) -> Option<String> {
        let b = s.as_bytes();
        let mut triggers = crate::decode::Triggers::new(b);
        let mut out: Option<String> = None;
        let mut at = 0;
        let mut pos = 0;
        while let Some(t) = triggers.next_from(pos) {
            if !crate::decode::starts_encoded(s, t) {
                pos = t + 1;
                continue;
            }
            let start = memchr::memrchr(b'\n', &b[..t]).map_or(0, |p| p + 1);
            let end = memchr::memchr(b'\n', &b[t..]).map_or(b.len(), |p| t + p + 1);
            pos = end;
            let Some(v) = crate::decode::view(&s[start..end]) else { continue };
            let mut hits = self.spans(&v.text);
            hits.sort_by_key(|h| h.0);
            for (a, b, r, label) in hits {
                let (x, y) = v.original(a, b);
                let (x, y) = (start + x, start + y);
                if x < at {
                    continue;
                }
                let o = out.get_or_insert_with(|| String::with_capacity(s.len()));
                o.push_str(&s[at..x]);
                o.push_str(&r);
                at = y;
                *stats.entry(label).or_default() += 1;
            }
        }
        let mut o = out?;
        o.push_str(&s[at..]);
        Some(o)
    }

    // Mask readable base64 text and encode it back
    fn redact_base64(&self, s: &str, stats: &mut Stats) -> Option<String> {
        use base64::{alphabet, engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig}, Engine};
        const LENIENT: GeneralPurpose = GeneralPurpose::new(
            &alphabet::STANDARD,
            GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
        );
        let readable = |b: &[u8]| std::str::from_utf8(b).is_ok_and(|t| !t.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')));
        let mut out: Option<String> = None;
        let mut at = 0;
        for (start, end) in b64_runs(s.as_bytes()) {
            let body = s[start..end].trim_end_matches('=');
            if body.len() % 4 == 1 {
                continue;
            }
            let head = &body[..body.len().min(24) / 4 * 4];
            if !LENIENT.decode(head).is_ok_and(|b| readable(&b)) {
                continue;
            }
            let Ok(raw) = LENIENT.decode(body) else { continue };
            let Ok(text) = String::from_utf8(raw) else { continue };
            if !readable(text.as_bytes()) {
                continue;
            }
            let mut found = Stats::new();
            let masked = self.redact_rules(&text, &mut found).or_else(|| self.redact_encoded(&text, &mut found));
            let Some(masked) = masked else { continue };
            for (k, n) in found {
                *stats.entry(k).or_default() += n;
            }
            let o = out.get_or_insert_with(|| String::with_capacity(s.len()));
            o.push_str(&s[at..start]);
            o.push_str(&base64::engine::general_purpose::STANDARD.encode(masked));
            at = end;
        }
        let mut o = out?;
        o.push_str(&s[at..]);
        Some(o)
    }

    // Mask every string in a JSON value
    pub fn walk(&self, v: &mut Value, stats: &mut Stats, scanned: &mut usize) {
        self.walk_in(v, stats, scanned, false);
    }

    // Mask one named field, leaving app credentials alone
    pub fn walk_field(&self, key: &str, v: &mut Value, stats: &mut Stats, scanned: &mut usize) {
        self.field_in(key, v, stats, scanned, false);
    }

    // Apply the field name's rule, then walk
    fn field_in(&self, key: &str, v: &mut Value, stats: &mut Stats, scanned: &mut usize, pasted: bool) {
        if let Value::String(s) = v {
            match field_kind(key) {
                Field::Auth => {
                    *scanned += 1;
                    if let Some(n) = self.redact_vendor(s, stats) {
                        *s = n;
                    }
                    return;
                }
                Field::Secret if pasted && self.is_secret_value(s) => {
                    *scanned += 1;
                    *s = "[REDACTED:SECRET]".into();
                    *stats.entry("SECRET").or_default() += 1;
                    return;
                }
                _ => {}
            }
        }
        self.walk_in(v, stats, scanned, pasted);
    }

    // Whether a value looks like a secret
    fn is_secret_value(&self, s: &str) -> bool {
        s.len() >= 6 && !s.contains(char::is_whitespace) && !self.looks_like_code(s) && !self.leak_re.is_match(s)
    }

    // Walk JSON values, noting JSON pasted inside strings
    fn walk_in(&self, v: &mut Value, stats: &mut Stats, scanned: &mut usize, pasted: bool) {
        match v {
            Value::String(s) => {
                *scanned += 1;
                let t = s.trim_start();
                if t.starts_with('{') || t.starts_with('[') {
                    if let Ok(mut inner) = serde_json::from_str::<Value>(s) {
                        let before: usize = stats.values().sum();
                        self.walk_in(&mut inner, stats, scanned, true);
                        if stats.values().sum::<usize>() > before {
                            *s = inner.to_string();
                        }
                        return;
                    }
                }
                if let Some(n) = self.redact_str(s, stats) {
                    *s = n;
                }
            }
            Value::Array(a) => a.iter_mut().for_each(|x| self.walk_in(x, stats, scanned, pasted)),
            Value::Object(o) => {
                let (skip_block, is_b64) = {
                    let t = o.get("type").and_then(Value::as_str).unwrap_or("");
                    (t == "thinking" || t == "redacted_thinking", t == "base64")
                };
                if skip_block {
                    return;
                }
                for (k, x) in o.iter_mut() {
                    if SKIP_KEYS.contains(&k.as_str()) || (is_b64 && k == "data") {
                        continue;
                    }
                    self.field_in(k, x, stats, scanned, pasted);
                }
            }
            _ => {}
        }
    }
}

// Find base64 runs of 16+ characters, skipping identifiers
fn b64_runs(b: &[u8]) -> impl Iterator<Item = (usize, usize)> + '_ {
    const MIN: usize = 16;
    const T: [bool; 256] = {
        let mut t = [false; 256];
        let mut c = 0;
        while c < 256 {
            t[c] = (c as u8).is_ascii_alphanumeric() || c == b'+' as usize || c == b'/' as usize;
            c += 1;
        }
        t
    };
    let mut i = 0;
    std::iter::from_fn(move || {
        while i + MIN <= b.len() {
            let probe = i + MIN - 1;
            if !T[b[probe] as usize] {
                i = probe + 1;
                continue;
            }
            let mut start = probe;
            while start > i && T[b[start - 1] as usize] {
                start -= 1;
            }
            let mut end = probe + 1;
            while end < b.len() && T[b[end] as usize] {
                end += 1;
            }
            let mut pad = end;
            while pad < b.len() && b[pad] == b'=' && pad - end < 2 {
                pad += 1;
            }
            i = end + 1;
            if end - start >= MIN && (pad > end || b[start..end].iter().any(|c| !c.is_ascii_alphabetic())) {
                return Some((start, pad));
            }
        }
        None
    })
}

// Luhn checksum, used to validate card numbers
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

// Whether a key-shaped string mixes letters and digits
fn looks_random(s: &str) -> bool {
    s.bytes().any(|b| b.is_ascii_digit()) && s.bytes().filter(|b| b.is_ascii_uppercase()).count() >= 2
}

// Format counts per type as TYPE:n, comma separated
pub fn fmt_stats(s: &Stats) -> String {
    s.iter().map(|(k, v)| format!("{k}:{v}")).collect::<Vec<_>>().join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    // Guard with a fixed test key for tests
    fn g() -> Guard {
        Guard::new(b"test".to_vec())
    }
    // Redact a string for tests, or return it
    fn r(s: &str) -> String {
        let mut st = Stats::new();
        g().redact_str(s, &mut st).unwrap_or_else(|| s.to_string())
    }

    // Test: known keys and named secrets are masked
    #[test]
    fn masks_secrets() {
        assert_eq!(r("DB_PASSWORD=hunter2!x"), "DB_PASSWORD=[REDACTED:SECRET]");
        assert!(r("key sk-ant-api03-abcdefghijklmnopqrstuvwxyz").contains("[REDACTED:ANTHROPIC_KEY]"));
        assert_eq!(r("postgres://app:s3cretPw@db:5432/x"), "postgres://app:[REDACTED:CONN_PASSWORD]@db:5432/x");
    }

    // Test: a secret stops before the next parameter
    #[test]
    fn secret_value_stops_at_the_next_parameter() {
        assert_eq!(
            r("cb?code=1&refresh_token=XYZ12345abc&client_id=app&state=9"),
            "cb?code=1&refresh_token=[REDACTED:SECRET]&client_id=app&state=9"
        );
        assert_eq!(
            r("access_token=AAA111bbb222&client_secret=CCC333ddd444&x=1"),
            "access_token=[REDACTED:SECRET]&client_secret=[REDACTED:SECRET]&x=1"
        );
        assert_eq!(r("DB_PASSWORD=ab&cd!xyz99 done"), "DB_PASSWORD=[REDACTED:SECRET] done");
        assert_eq!(r("smtp_pass: Gx7#kq2!Lm?end"), "smtp_pass: [REDACTED:SECRET]");
        assert_eq!(r("token=abc&password=hunter2xyz"), "token=abc&password=[REDACTED:SECRET]");
        assert_eq!(r(r#"{"password": "hunter2x", "user": "a"}"#), r#"{"password": "[REDACTED:SECRET]", "user": "a"}"#);
    }

    // Test: code that mentions passwords stays unchanged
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

    // Test: Uzbek phones, PINFL, passports and cards masked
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

    // Test: signed thinking blocks are never edited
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

    // Test: extra detectors run after the built-in rules
    #[test]
    fn extra_detectors_run_after_rules() {
        struct Upper;
        impl Detector for Upper {
            // Test detector replacing Alice with a person tag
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

    // Test: base64 runs found, identifiers and short skipped
    #[test]
    fn base64_runs() {
        let runs = |t: &str| b64_runs(t.as_bytes()).map(|(a, b)| t[a..b].to_string()).collect::<Vec<_>>();
        assert_eq!(runs("x am9obkBleGFtcGxlLmNvbQ== y"), ["am9obkBleGFtcGxlLmNvbQ=="]);
        assert_eq!(runs("am9obkBleGFtcGxlLmNvbQ"), ["am9obkBleGFtcGxlLmNvbQ"]);
        assert_eq!(runs("a.b UserProfileSettingsController c"), Vec::<String>::new(), "letters only");
        assert_eq!(runs("abc1234567890123"), ["abc1234567890123"], "exactly 16");
        assert_eq!(runs("abc123456789012"), Vec::<String>::new(), "15 is too short");
        assert_eq!(runs("aaaa bbbb1234567890123456 cc dddd5678901234567890"), ["bbbb1234567890123456", "dddd5678901234567890"]);
    }

    // Test: AI hosts and subdomains match, others don't
    #[test]
    fn ai_hosts() {
        assert!(is_ai_host("api.anthropic.com"));
        assert!(is_ai_host("API.OpenAI.com."));
        assert!(is_ai_host("eu.api.openai.com"));
        assert!(!is_ai_host("notopenai.com"));
        assert!(!is_ai_host("github.com"));
        assert!(is_ai_host("geminiweb-pa.clients6.google.com"));
        assert!(!is_ai_host("signaler-pa.clients6.google.com"));
    }
}
