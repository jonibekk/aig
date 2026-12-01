use crate::body::Outcome;
use crate::guard::{fmt_stats, Guard};
use axum::{
    body::{to_bytes, Body},
    extract::{Request, State},
    http::{header, StatusCode},
    response::Response,
};
use bytes::Bytes;
use futures_util::StreamExt;
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Instant,
};

#[derive(PartialEq, Clone, Copy)]
pub enum Mode {
    Redact,
    Audit,
}

pub struct Shared {
    pub client: reqwest::Client,
    pub guard: Guard,
    pub mode: Mode,
    pub dump: Option<PathBuf>,
    pub seq: AtomicU64,
    pub stats: crate::stats::Recorder,
}

impl Shared {
    // Next request number, used in log lines
    pub fn next_id(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::Relaxed) + 1
    }
}

#[derive(Clone)]
pub struct Ctx {
    pub shared: Arc<Shared>,
    pub upstream: String,
}

// Build a JSON error response in API style
pub fn api_error(status: StatusCode, msg: &str) -> Response {
    let body = serde_json::json!({"type": "error", "error": {"type": "aiguard_error", "message": msg}});
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

// Answer a dropped telemetry call with 204
fn dropped(st: &Shared, id: u64, at: &str, why: &str) -> Response {
    eprintln!("[aiguard #{id}] {at} TELEMETRY dropped ({why})");
    st.stats.record_telemetry_dropped();
    Response::builder().status(StatusCode::NO_CONTENT).body(Body::empty()).unwrap()
}

// Mask one request body, forward it, stream back
pub async fn proxy(State(ctx): State<Ctx>, req: Request) -> Response {
    let st = &ctx.shared;
    let id = st.next_id();
    if crate::ws::is_upgrade(req.headers()) {
        return crate::ws::tunnel(st, id, &ctx.upstream, req).await;
    }
    let started = Instant::now();
    let (parts, body) = req.into_parts();
    let path_q = parts.uri.path_and_query().map(|p| p.as_str()).unwrap_or("/").to_string();
    let url = format!("{}{}", ctx.upstream, path_q);

    let bytes = match to_bytes(body, 64 * 1024 * 1024).await {
        Ok(b) => b,
        Err(e) => return api_error(StatusCode::PAYLOAD_TOO_LARGE, &e.to_string()),
    };
    let ctype = parts.headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();

    let host = ctx.upstream.trim_start_matches("https://").split(':').next().unwrap_or("").to_string();
    let at = format!("{} {}{} {:.1}KB", parts.method, host, parts.uri.path(), bytes.len() as f64 / 1024.0);
    let telemetry = crate::telemetry::is_telemetry(&host, parts.uri.path());
    let bot_check = parts.uri.path().starts_with("/cdn-cgi/");
    if telemetry && crate::telemetry::blocking() {
        return dropped(st, id, &at, "telemetry blocked");
    }
    if !bytes.is_empty() && !bot_check && parts.headers.contains_key(header::CONTENT_ENCODING) {
        if telemetry {
            return dropped(st, id, &at, "compressed, unreadable");
        }
        st.stats.record_block(&host, "compressed body");
        return api_error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "aiguard: compressed request bodies are not supported (fail-closed)");
    }

    let mut out_body: Bytes = bytes.clone();
    if bytes.is_empty() {
        eprintln!("[aiguard #{id}] {at} (no body)");
    } else if bot_check {
        eprintln!("[aiguard #{id}] {at} pass (bot check, not scanned)");
    }
    if !bytes.is_empty() && !bot_check {
        match crate::body::mask_body(&st.guard, &ctype, &bytes) {
            Outcome::Blocked { .. } | Outcome::Unscanned { .. } if telemetry => {
                return dropped(st, id, &at, "unreadable");
            }
            Outcome::Blocked { reason } => {
                eprintln!("[aiguard #{id}] {at} {ctype} BLOCKED: {reason}");
                st.stats.record_block(&host, &reason);
                return api_error(StatusCode::BAD_REQUEST, &format!("aiguard: {reason}; not forwarded"));
            }
            Outcome::Unscanned { format } => {
                eprintln!("[aiguard #{id}] {at} {ctype} NOT SCANNED ({format})");
                st.stats.record_unscanned(&host, format);
            }
            Outcome::Scanned { body, stats, scanned, format, took_ms } => {
                st.stats.record(&host, &stats);
                let total: usize = stats.values().sum();
                eprintln!(
                    "[aiguard #{id}] {at} {format}, {scanned} strings, {} {total}{} in {took_ms:.2}ms",
                    if st.mode == Mode::Redact { "masked" } else { "AUDIT would mask" },
                    if total > 0 { format!(" ({})", fmt_stats(&stats)) } else { String::new() },
                );
                if let (Some(dir), Some(b)) = (&st.dump, &body) {
                    let _ = std::fs::write(dir.join(format!("{id:05}.body")), b);
                }
                if let (Mode::Redact, Some(b)) = (st.mode, body) {
                    out_body = Bytes::from(b);
                }
            }
        }
    }

    let mut rb = st.client.request(parts.method.clone(), &url);
    for (k, val) in parts.headers.iter() {
        if matches!(k.as_str(), "host" | "content-length" | "connection" | "transfer-encoding" | "accept-encoding" | "proxy-connection") {
            continue;
        }
        rb = rb.header(k, val);
    }
    if !out_body.is_empty() {
        rb = rb.body(out_body);
    }
    let resp = match rb.send().await {
        Ok(r) => r,
        Err(e) => {
            let mut chain = e.to_string();
            let mut src = std::error::Error::source(&e);
            while let Some(s) = src {
                chain.push_str(&format!(" <- {s}"));
                src = s.source();
            }
            eprintln!("[aiguard #{id}] {} {host}{} UPSTREAM ERR: {chain}", parts.method, parts.uri.path());
            return api_error(StatusCode::BAD_GATEWAY, &format!("aiguard: upstream error: {e}"));
        }
    };
    let status = resp.status();
    eprintln!("[aiguard #{id}] <- {} after {}ms", status.as_u16(), started.elapsed().as_millis());

    let mut builder = Response::builder().status(status);
    for (k, val) in resp.headers().iter() {
        if matches!(k.as_str(), "content-length" | "transfer-encoding" | "connection") {
            continue;
        }
        builder = builder.header(k, val);
    }

    let leak = st.guard.leak_re.clone();
    let stream = resp.bytes_stream().map(move |chunk| {
        if let Ok(b) = &chunk {
            let s = String::from_utf8_lossy(b);
            if leak.is_match(&s) && (s.contains("input_json_delta") || s.contains("tool_use")) {
                eprintln!("[aiguard #{id}] WARNING: model is sending a mask token inside a tool call. Check any Write/Edit before accepting.");
            }
        }
        chunk
    });
    builder.body(Body::from_stream(stream)).unwrap()
}
