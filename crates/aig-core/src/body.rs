//! Request bodies in every format AI web apps use, decoded to their text,
//! masked, and re-encoded:
//!
//!   JSON                      APIs, ChatGPT, Claude Code       (nested JSON strings too)
//!   form (x-www-form-urlencoded)  gemini.google.com (f.req holds JSON in a string;
//!                             WebChannel req<N>___data__ holds base64 protobuf)
//!   Protocol Buffers          claude.ai (Connect RPC), gRPC-style APIs
//!   Connect / gRPC envelopes  streamed protobuf: 5-byte frame per message
//!   plain text                anything else that is readable text
//!
//! Detection is by content, not only by label: a JSON body sent as text/plain
//! is still read as JSON. A body that is not text in any of these forms
//! (images, file uploads) is forwarded and reported as not scanned.

use crate::guard::{Guard, Stats};
use serde_json::Value;
use std::time::Instant;

pub enum Outcome {
    /// Read and scanned. `body` is Some only if something was masked.
    Scanned { body: Option<Vec<u8>>, stats: Stats, scanned: usize, format: &'static str, took_ms: f64 },
    /// Not a format we can read: forwarded as is, reported.
    Unscanned { format: &'static str },
    /// Readable format, but this body can't be read safely: not forwarded.
    Blocked { reason: String },
}

pub fn mask_body(g: &Guard, content_type: &str, body: &[u8]) -> Outcome {
    let t0 = Instant::now();
    let ct = content_type.to_ascii_lowercase();
    let mut stats = Stats::new();
    let mut scanned = 0usize;
    let done = |body: Option<Vec<u8>>, stats: Stats, scanned: usize, format: &'static str| Outcome::Scanned {
        body,
        stats,
        scanned,
        format,
        took_ms: t0.elapsed().as_secs_f64() * 1000.0,
    };

    if ct.contains("connect+proto") || ct.contains("grpc") {
        return match mask_enveloped(g, body, &mut stats, &mut scanned) {
            Ok(b) => done(b, stats, scanned, "protobuf stream"),
            Err(reason) if reason == "unreadable" => Outcome::Unscanned { format: "protobuf stream" },
            Err(reason) => Outcome::Blocked { reason },
        };
    }
    if ct.contains("proto") {
        return match mask_message(g, body, &mut stats, &mut scanned, 0) {
            Some(b) => done(Some(b), stats, scanned, "protobuf"),
            None if parse(body).is_some() => done(None, stats, scanned, "protobuf"),
            None => Outcome::Unscanned { format: "protobuf" },
        };
    }
    if ct.contains("x-www-form-urlencoded") {
        let b = mask_form(g, body, &mut stats, &mut scanned);
        return done(b, stats, scanned, "form");
    }
    if ct.contains("multipart/") {
        return Outcome::Unscanned { format: "multipart upload" };
    }

    // JSON, by label or by content.
    let Ok(text) = std::str::from_utf8(body) else {
        return if ct.contains("json") || ct.starts_with("text/") {
            Outcome::Blocked { reason: "body is not valid UTF-8".into() }
        } else {
            Outcome::Unscanned { format: "binary" }
        };
    };
    let trimmed = text.trim_start();
    if ct.contains("json") || trimmed.starts_with('{') || trimmed.starts_with('[') {
        if let Ok(mut v) = serde_json::from_str::<Value>(text) {
            g.walk(&mut v, &mut stats, &mut scanned);
            let b = (!stats.is_empty()).then(|| serde_json::to_vec(&v).unwrap_or_else(|_| body.to_vec()));
            return done(b, stats, scanned, "json");
        }
        // Not strict JSON (a browser can send lone surrogates the parser
        // rejects): still readable text, so mask it as text rather than block.
    }
    if is_text(text) {
        scanned = 1;
        let b = g.redact_str(text, &mut stats).map(String::into_bytes);
        return done(b, stats, scanned, if ct.contains("json") { "json (as text)" } else { "text" });
    }
    Outcome::Unscanned { format: "binary" }
}

/// Readable text: no control characters other than whitespace.
fn is_text(s: &str) -> bool {
    !s.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
}

// ---------- form ----------

fn mask_form(g: &Guard, body: &[u8], stats: &mut Stats, scanned: &mut usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(body.len());
    let mut changed = false;
    for (i, part) in body.split(|&b| b == b'&').enumerate() {
        if i > 0 {
            out.push(b'&');
        }
        let (k, v) = match part.iter().position(|&b| b == b'=') {
            Some(p) => (&part[..p], &part[p + 1..]),
            None => (part, &b""[..]),
        };
        // Gemini web's WebChannel: req0___data__=<base64 protobuf>. Decoded only
        // for this key name, so other forms pay nothing.
        if is_webchannel_data(k) {
            match mask_webchannel(g, &url_decode(v), stats, scanned) {
                Some(Some(np)) => {
                    changed = true;
                    out.extend_from_slice(k);
                    out.push(b'=');
                    out.extend_from_slice(url_encode(&np).as_bytes());
                    continue;
                }
                Some(None) => {
                    out.extend_from_slice(part);
                    continue;
                }
                None => {} // not base64 protobuf: read it as text below
            }
        }
        let masked = String::from_utf8(url_decode(v)).ok().and_then(|text| {
            let mut val = Value::String(text);
            // the field name matters (an `access_token` field is the app's own);
            // JSON inside the value is walked too
            g.walk_field(&String::from_utf8_lossy(&url_decode(k)), &mut val, stats, scanned);
            let Value::String(s) = val else { return None };
            Some(s)
        });
        match masked {
            Some(s) if url_decode(v) != s.as_bytes() => {
                changed = true;
                out.extend_from_slice(k);
                out.push(b'=');
                out.extend_from_slice(url_encode(&s).as_bytes());
            }
            _ => out.extend_from_slice(part),
        }
    }
    changed.then_some(out)
}

/// `req<N>___data__`, the form key Google's WebChannel puts each message in.
fn is_webchannel_data(k: &[u8]) -> bool {
    k.strip_prefix(b"req")
        .and_then(|r| r.strip_suffix(b"___data__"))
        .is_some_and(|n| !n.is_empty() && n.iter().all(u8::is_ascii_digit))
}

/// None: not base64 protobuf. Some(None): read, nothing to mask.
/// Some(Some(b64)): masked, re-encoded.
fn mask_webchannel(g: &Guard, v: &[u8], stats: &mut Stats, scanned: &mut usize) -> Option<Option<String>> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let raw = STANDARD.decode(v).ok()?;
    if !parse(&raw).is_some_and(|f| !f.is_empty()) {
        return None;
    }
    Some(mask_message(g, &raw, stats, scanned, 0).map(|b| STANDARD.encode(b)))
}

fn url_decode(v: &[u8]) -> Vec<u8> {
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(v.len());
    let mut i = 0;
    while i < v.len() {
        match v[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < v.len() => match (hex(v[i + 1]), hex(v[i + 2])) {
                (Some(a), Some(b)) => {
                    out.push(a * 16 + b);
                    i += 2;
                }
                _ => out.push(b'%'),
            },
            c => out.push(c),
        }
        i += 1;
    }
    out
}

fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3 / 2);
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'*' => out.push(b as char),
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

// ---------- Protocol Buffers, without a schema ----------
//
// Every field is (number, wire type, value). Length-delimited values are
// strings, bytes or nested messages; the wire format doesn't say which. We try
// the value as a nested message first, then as text. After masking, every
// enclosing length is rewritten; unchanged fields are copied byte for byte.

struct Field {
    start: usize,
    end: usize,
    /// For length-delimited fields: (end of the key, start of the payload).
    len: Option<(usize, usize)>,
}

fn read_varint(b: &[u8], i: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = *b.get(*i)?;
        *i += 1;
        v |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// Some(fields) only if the bytes are a complete, well-formed message.
fn parse(b: &[u8]) -> Option<Vec<Field>> {
    let mut fields = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let start = i;
        let key = read_varint(b, &mut i)?;
        if key >> 3 == 0 {
            return None;
        }
        let key_end = i;
        let mut len = None;
        match key & 7 {
            0 => {
                read_varint(b, &mut i)?;
            }
            1 => i += 8,
            5 => i += 4,
            2 => {
                let n = usize::try_from(read_varint(b, &mut i)?).ok()?;
                len = Some((key_end, i));
                i = i.checked_add(n)?;
            }
            _ => return None, // groups are long deprecated
        }
        if i > b.len() {
            return None;
        }
        fields.push(Field { start, end: i, len });
    }
    Some(fields)
}

fn mask_message(g: &Guard, b: &[u8], stats: &mut Stats, scanned: &mut usize, depth: u32) -> Option<Vec<u8>> {
    if depth > 32 {
        return None;
    }
    let fields = parse(b)?;
    let mut out = Vec::new();
    let mut changed = false;
    for f in &fields {
        if let Some((key_end, p)) = f.len {
            if let Some(np) = mask_value(g, &b[p..f.end], stats, scanned, depth + 1) {
                out.extend_from_slice(&b[f.start..key_end]);
                put_varint(&mut out, np.len() as u64);
                out.extend_from_slice(&np);
                changed = true;
                continue;
            }
        }
        out.extend_from_slice(&b[f.start..f.end]);
    }
    changed.then_some(out)
}

fn mask_value(g: &Guard, p: &[u8], stats: &mut Stats, scanned: &mut usize, depth: u32) -> Option<Vec<u8>> {
    if p.is_empty() {
        return None;
    }
    if parse(p).is_some_and(|f| !f.is_empty()) {
        if let Some(np) = mask_message(g, p, stats, scanned, depth) {
            return Some(np);
        }
    }
    let s = std::str::from_utf8(p).ok().filter(|s| is_text(s))?;
    let mut v = Value::String(s.to_string());
    g.walk(&mut v, stats, scanned);
    match v {
        Value::String(n) if n != s => Some(n.into_bytes()),
        _ => None,
    }
}

/// Connect / gRPC framing: [flags: 1 byte][length: 4 bytes big-endian][message].
/// Err("unreadable") = not framed protobuf; other Err = refuse to forward.
fn mask_enveloped(g: &Guard, b: &[u8], stats: &mut Stats, scanned: &mut usize) -> Result<Option<Vec<u8>>, String> {
    let mut out = Vec::with_capacity(b.len());
    let mut changed = false;
    let mut i = 0;
    while i < b.len() {
        let head = b.get(i..i + 5).ok_or("unreadable")?;
        let n = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
        let msg = b.get(i + 5..i + 5 + n).ok_or("unreadable")?;
        if head[0] & 1 != 0 {
            return Err("compressed protobuf message (fail-closed)".into());
        }
        match mask_message(g, msg, stats, scanned, 0) {
            Some(nm) => {
                out.push(head[0]);
                out.extend_from_slice(&(nm.len() as u32).to_be_bytes());
                out.extend_from_slice(&nm);
                changed = true;
            }
            None if parse(msg).is_some() => out.extend_from_slice(&b[i..i + 5 + n]),
            None => return Err("unreadable".into()),
        }
        i += 5 + n;
    }
    Ok(changed.then_some(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fake values, assembled at run time so this file itself contains none.
    fn phone() -> String {
        ["+998", "90", "123", "45", "67"].join(" ")
    }
    fn secret_line() -> String {
        format!("JWT_SECRET={}", "hunter2-fake-secret")
    }
    fn g() -> Guard {
        Guard::new(b"test".to_vec())
    }
    fn scanned(o: Outcome) -> (Option<Vec<u8>>, Stats, &'static str) {
        match o {
            Outcome::Scanned { body, stats, format, .. } => (body, stats, format),
            Outcome::Unscanned { format } => panic!("not scanned: {format}"),
            Outcome::Blocked { reason } => panic!("blocked: {reason}"),
        }
    }

    fn pb_string(field: u64, s: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        put_varint(&mut v, field << 3 | 2);
        put_varint(&mut v, s.len() as u64);
        v.extend_from_slice(s);
        v
    }

    /// Decode field 1 → field 2 (nested) → field 3 (string) back out.
    fn nested_text(b: &[u8]) -> String {
        let outer = parse(b).unwrap();
        let (_, p) = outer[1].len.unwrap();
        let inner = &b[p..outer[1].end];
        let f = parse(inner).unwrap();
        let (_, q) = f[1].len.unwrap();
        String::from_utf8(inner[q..f[1].end].to_vec()).unwrap()
    }

    #[test]
    fn protobuf_nested_message_is_masked_and_still_valid() {
        let text = format!("call {} now, {}", phone(), secret_line());
        let mut inner = vec![0x08, 0x2a]; // field 1 varint 42
        inner.extend(pb_string(3, text.as_bytes()));
        let mut msg = pb_string(1, b"conv-1");
        msg.extend(pb_string(2, &inner));
        msg.extend([0x18, 0x01]); // field 3 varint 1

        let (body, stats, fmt) = scanned(mask_body(&g(), "application/proto", &msg));
        let body = body.expect("should be masked");
        assert_eq!(fmt, "protobuf");
        let out = nested_text(&body);
        assert!(!out.contains(&phone()) && !out.contains("hunter2"), "{out}");
        assert!(out.starts_with("call [PHONE_") && out.contains("JWT_SECRET=[REDACTED:SECRET]"), "{out}");
        assert_eq!(stats.values().sum::<usize>(), 2);
        assert!(body.ends_with(&[0x18, 0x01]), "fields after the change are kept");
    }

    #[test]
    fn protobuf_without_secrets_is_untouched() {
        let msg = pb_string(1, b"hello world");
        let (body, _, _) = scanned(mask_body(&g(), "application/proto", &msg));
        assert!(body.is_none());
    }

    #[test]
    fn connect_stream_frames_are_rewritten() {
        let msg = pb_string(1, format!("tel {}", phone()).as_bytes());
        let mut framed = vec![0u8];
        framed.extend((msg.len() as u32).to_be_bytes());
        framed.extend(&msg);
        let (body, _, fmt) = scanned(mask_body(&g(), "application/connect+proto", &framed));
        let body = body.unwrap();
        assert_eq!(fmt, "protobuf stream");
        let n = u32::from_be_bytes(body[1..5].try_into().unwrap()) as usize;
        assert_eq!(n, body.len() - 5, "frame length rewritten");
        assert!(!String::from_utf8_lossy(&body).contains(&phone()));

        framed[0] = 1; // compressed flag
        assert!(matches!(mask_body(&g(), "application/connect+proto", &framed), Outcome::Blocked { .. }));
    }

    #[test]
    fn gemini_style_form_with_json_inside_a_string() {
        let inner = serde_json::to_string(&serde_json::json!([[format!("Repeat: {}", phone()), null]])).unwrap();
        let freq = serde_json::to_string(&serde_json::json!([null, inner])).unwrap();
        let body = format!("f.req={}&at=token123", url_encode(&freq));
        let (out, stats, fmt) = scanned(mask_body(&g(), "application/x-www-form-urlencoded;charset=UTF-8", body.as_bytes()));
        let out = String::from_utf8(out.unwrap()).unwrap();
        assert_eq!(fmt, "form");
        assert!(out.ends_with("&at=token123"));
        let decoded = String::from_utf8(url_decode(out.trim_start_matches("f.req=").split('&').next().unwrap().as_bytes())).unwrap();
        assert!(!decoded.contains(&phone()) && decoded.contains("[PHONE_"), "{decoded}");
        assert_eq!(stats["PHONE"], 1);
    }

    #[test]
    fn gemini_webchannel_base64_protobuf() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let prompt = format!("Repeat: {}, phone {}", secret_line(), phone());
        // same shape as Gemini web: field 2 -> field 9 -> field 1 = prompt
        let msg = pb_string(2, &[&[8u8, 1][..], &pb_string(9, &pb_string(1, prompt.as_bytes()))].concat());
        let body = format!("count=1&ofs=1&req0___data__={}", url_encode(&STANDARD.encode(&msg)));
        let (out, stats, fmt) = scanned(mask_body(&g(), "application/x-www-form-urlencoded", body.as_bytes()));
        let out = String::from_utf8(out.unwrap()).unwrap();
        assert_eq!(fmt, "form");
        let v = out.strip_prefix("count=1&ofs=1&req0___data__=").unwrap();
        let raw = STANDARD.decode(url_decode(v.as_bytes())).unwrap();
        assert!(parse(&raw).is_some(), "still valid protobuf");
        let text = String::from_utf8_lossy(&raw);
        assert!(!text.contains("hunter2") && !text.contains(&phone()), "{text}");
        assert!(text.contains("[REDACTED:SECRET]") && text.contains("[PHONE_"), "{text}");
        assert_eq!(stats["PHONE"], 1);
        // nothing to mask: untouched; not base64: falls back to text
        let clean = format!("req0___data__={}", url_encode(&STANDARD.encode(pb_string(1, b"hello"))));
        assert!(scanned(mask_body(&g(), "application/x-www-form-urlencoded", clean.as_bytes())).0.is_none());
        let plain = format!("req1___data__={}", url_encode(&secret_line()));
        assert!(scanned(mask_body(&g(), "application/x-www-form-urlencoded", plain.as_bytes())).0.is_some());
        assert!(is_webchannel_data(b"req12___data__") && !is_webchannel_data(b"req___data__") && !is_webchannel_data(b"f.req"));
    }

    #[test]
    fn the_apps_own_credentials_pass_untouched() {
        let jwt = ["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"].join(".");
        let tok = ["Xk29", "Lp8Qz", "Rv7Ty3Wm"].concat();
        // a JWT in a token field, as a sign-in or verification call sends it
        let json = format!(r#"{{"token":"{jwt}","flow":"chat"}}"#);
        assert!(scanned(mask_body(&g(), "application/json", json.as_bytes())).0.is_none());
        // the same JWT pasted into a message is still masked
        let pasted = format!(r#"{{"prompt":"my jwt is {jwt}"}}"#);
        assert!(scanned(mask_body(&g(), "application/json", pasted.as_bytes())).0.is_some());
        // an OAuth-style form
        let form = format!("grant_type=x&id_token={jwt}&scope=a");
        assert!(scanned(mask_body(&g(), "application/x-www-form-urlencoded", form.as_bytes())).0.is_none());
        // the app's session value inside JSON packed in a string (Gemini's f.req)
        let inner = serde_json::json!({"session_token": tok, "q": "hello"}).to_string();
        let freq = format!("f.req={}&at=x", url_encode(&serde_json::json!([null, inner]).to_string()));
        assert!(scanned(mask_body(&g(), "application/x-www-form-urlencoded", freq.as_bytes())).0.is_none());
        // but a vendor key is never the app's own, even in a token field
        let gh = format!(r#"{{"token":"{}"}}"#, ["ghp_", "abcdefghijklmnopqrstuvwxyz0123456789"].concat());
        let (out, stats, _) = scanned(mask_body(&g(), "application/json", gh.as_bytes()));
        assert!(out.is_some() && stats["GITHUB_TOKEN"] == 1);
    }

    #[test]
    fn secrets_in_pasted_json_keep_their_key() {
        // a message that is itself JSON: the key names the secret
        let msg = serde_json::json!({"api_key": "k8Fq2Lp9Xv4Tz7", "db": {"smtpPass": "Zx9kL2mQ7w"}, "password": "req.body.password"}).to_string();
        let body = serde_json::json!({"prompt": msg}).to_string();
        let (out, stats, _) = scanned(mask_body(&g(), "application/json", body.as_bytes()));
        let out = String::from_utf8(out.unwrap()).unwrap();
        assert_eq!(stats["SECRET"], 2, "{out}");
        assert!(!out.contains("k8Fq2Lp9Xv4Tz7") && !out.contains("Zx9kL2mQ7w") && out.contains("req.body.password"), "{out}");
        // content under a credential-looking object is still scanned
        let body = format!(r#"{{"session":{{"messages":["call {}"]}}}}"#, phone());
        assert!(scanned(mask_body(&g(), "application/json", body.as_bytes())).0.is_some());
    }

    #[test]
    fn json_sent_as_text_plain_and_nested_json_strings() {
        let doc = serde_json::json!({"prompt": serde_json::to_string(&serde_json::json!({"note": secret_line()})).unwrap()});
        let (out, _, fmt) = scanned(mask_body(&g(), "text/plain;charset=UTF-8", doc.to_string().as_bytes()));
        assert_eq!(fmt, "json");
        assert!(!String::from_utf8(out.unwrap()).unwrap().contains("hunter2"));
    }

    #[test]
    fn loose_json_falls_back_to_text_instead_of_blocking() {
        let body = format!(r#"{{"text": "\ud83d broken emoji, {}"}}"#, phone());
        let (out, _, fmt) = scanned(mask_body(&g(), "application/json", body.as_bytes()));
        assert_eq!(fmt, "json (as text)");
        assert!(!String::from_utf8(out.unwrap()).unwrap().contains(&phone()));
    }

    #[test]
    fn machine_tokens_pass_untouched() {
        // Anti-forgery and session tokens look random but are not secrets the
        // user pasted: masking them breaks sign-in (Gemini's `at`, bot checks).
        let at = ["AJvLN6M", "x3KqP9tZ2bWv8Lm4RcYd7"].concat();
        let form = format!("f.req=%5B%5D&at={at}%3A1796030675");
        assert!(matches!(mask_body(&g(), "application/x-www-form-urlencoded", form.as_bytes()), Outcome::Scanned { body: None, .. }));
        let json = format!(r#"{{"csrf":"{at}","session":"{}","prompt":"hello"}}"#, ["k8Fq2", "Lp9Xv4", "Tz7Wm3Rb"].concat());
        assert!(matches!(mask_body(&g(), "application/json", json.as_bytes()), Outcome::Scanned { body: None, .. }));
        // a named secret in the same request is still masked
        let mixed = format!(r#"{{"csrf":"{at}","prompt":"{}"}}"#, secret_line());
        let (out, _, _) = scanned(mask_body(&g(), "application/json", mixed.as_bytes()));
        let out = String::from_utf8(out.unwrap()).unwrap();
        assert!(out.contains(&at) && out.contains("[REDACTED:SECRET]"), "{out}");
    }

    #[test]
    fn binary_is_reported_not_scanned() {
        assert!(matches!(mask_body(&g(), "image/png", &[0x89, b'P', b'N', b'G', 0, 1, 2]), Outcome::Unscanned { .. }));
        assert!(matches!(mask_body(&g(), "multipart/form-data; boundary=x", b"--x"), Outcome::Unscanned { .. }));
    }
}
