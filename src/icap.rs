//! ICAP server (RFC 3507, REQMOD) so an existing TLS-inspecting firewall or
//! proxy (FortiGate, Squid, Symantec...) sends decrypted AI requests to us.
//! The firewall keeps doing TLS; we only see plaintext HTTP requests.
//!
//!   AI host, JSON body, something to mask -> 200 + rewritten request
//!   nothing to mask / not an AI host      -> 204 (unchanged), or echo if 204 not allowed
//!   body we cannot read (compressed, bad JSON) -> 200 + HTTP 403 response (fail closed)

use crate::body::Outcome;
use crate::guard::{fmt_stats, is_ai_host};
use crate::proxy::{Mode, Shared};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpListener, TcpStream};

type BoxErr = Box<dyn std::error::Error + Send + Sync>;
type Reader = BufReader<tokio::net::tcp::OwnedReadHalf>;

const ISTAG: &str = "\"aiguard-0.2\"";

fn header<'a>(h: &'a [(String, String)], name: &str) -> Option<&'a str> {
    h.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

fn parse_headers<'a>(lines: impl Iterator<Item = &'a str>) -> Vec<(String, String)> {
    lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect()
}

/// Read lines up to the blank line. None on clean EOF.
async fn read_head(r: &mut Reader) -> Result<Option<String>, BoxErr> {
    let mut head = String::new();
    loop {
        let mut line = String::new();
        if r.read_line(&mut line).await? == 0 {
            return if head.is_empty() { Ok(None) } else { Err("EOF inside ICAP head".into()) };
        }
        if line == "\r\n" || line == "\n" {
            if head.is_empty() {
                continue; // stray blank line between messages
            }
            return Ok(Some(head));
        }
        head.push_str(&line);
        if head.len() > 64 * 1024 {
            return Err("ICAP head too large".into());
        }
    }
}

/// Read chunked data into `out` until the 0-size chunk. Returns true if it was "0; ieof".
async fn read_chunks(r: &mut Reader, out: &mut Vec<u8>) -> Result<bool, BoxErr> {
    loop {
        let mut line = String::new();
        if r.read_line(&mut line).await? == 0 {
            return Err("EOF inside chunked body".into());
        }
        let (size, ext) = line.trim().split_once(';').unwrap_or((line.trim(), ""));
        let n = usize::from_str_radix(size.trim(), 16).map_err(|_| format!("bad chunk size {line:?}"))?;
        if n == 0 {
            let mut crlf = String::new();
            r.read_line(&mut crlf).await?;
            return Ok(ext.contains("ieof"));
        }
        if out.len() + n > 64 * 1024 * 1024 {
            return Err("body too large".into());
        }
        let start = out.len();
        out.resize(start + n, 0);
        r.read_exact(&mut out[start..]).await?;
        let mut crlf = [0u8; 2];
        r.read_exact(&mut crlf).await?;
    }
}

async fn send_options(w: &mut OwnedWriteHalf) -> std::io::Result<()> {
    let resp = format!(
        "ICAP/1.0 200 OK\r\nMethods: REQMOD\r\nService: aiguard AI DLP scanner\r\nISTag: {ISTAG}\r\n\
         Allow: 204\r\nPreview: 0\r\nTransfer-Preview: *\r\nOptions-TTL: 3600\r\nMax-Connections: 200\r\nEncapsulated: null-body=0\r\n\r\n"
    );
    w.write_all(resp.as_bytes()).await
}

async fn send_204(w: &mut OwnedWriteHalf) -> std::io::Result<()> {
    w.write_all(format!("ICAP/1.0 204 No Content\r\nISTag: {ISTAG}\r\nEncapsulated: null-body=0\r\n\r\n").as_bytes()).await
}

/// Send an HTTP request (possibly rewritten) back to the firewall.
async fn send_request(w: &mut OwnedWriteHalf, http_head: &str, body: &[u8]) -> std::io::Result<()> {
    let mut out = if body.is_empty() {
        format!("ICAP/1.0 200 OK\r\nISTag: {ISTAG}\r\nEncapsulated: req-hdr=0, null-body={}\r\n\r\n{http_head}", http_head.len()).into_bytes()
    } else {
        format!("ICAP/1.0 200 OK\r\nISTag: {ISTAG}\r\nEncapsulated: req-hdr=0, req-body={}\r\n\r\n{http_head}{:x}\r\n", http_head.len(), body.len()).into_bytes()
    };
    if !body.is_empty() {
        out.extend_from_slice(body);
        out.extend_from_slice(b"\r\n0\r\n\r\n");
    }
    w.write_all(&out).await
}

/// Answer the client ourselves with an HTTP 403: the request never leaves.
async fn send_block(w: &mut OwnedWriteHalf, reason: &str) -> std::io::Result<()> {
    let body = serde_json::json!({"type": "error", "error": {"type": "aiguard_blocked", "message": reason}}).to_string();
    let rh = format!("HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n", body.len());
    let resp = format!(
        "ICAP/1.0 200 OK\r\nISTag: {ISTAG}\r\nEncapsulated: res-hdr=0, res-body={}\r\n\r\n{rh}{:x}\r\n{body}\r\n0\r\n\r\n",
        rh.len(),
        body.len()
    );
    w.write_all(resp.as_bytes()).await
}

async fn unchanged(w: &mut OwnedWriteHalf, allow_204: bool, http_head: &str, body: &[u8]) -> std::io::Result<()> {
    if allow_204 { send_204(w).await } else { send_request(w, http_head, body).await }
}

fn with_content_length(http_head: &str, len: usize) -> String {
    let mut lines: Vec<&str> = http_head.trim_end().split("\r\n").filter(|l| !l.to_ascii_lowercase().starts_with("content-length:")).collect();
    let cl = format!("Content-Length: {len}");
    lines.push(&cl);
    format!("{}\r\n\r\n", lines.join("\r\n"))
}

async fn reqmod(r: &mut Reader, w: &mut OwnedWriteHalf, icap_h: &[(String, String)], shared: &Shared) -> Result<(), BoxErr> {
    let id = shared.next_id();
    let enc = header(icap_h, "encapsulated").ok_or("REQMOD without Encapsulated")?;
    let mut hdr_end = None;
    let mut has_body = false;
    for part in enc.split(',') {
        let (k, v) = part.trim().split_once('=').ok_or("bad Encapsulated")?;
        let v: usize = v.trim().parse()?;
        match k.trim() {
            "req-body" => (hdr_end, has_body) = (Some(v), true),
            "null-body" => hdr_end = Some(v),
            _ => {}
        }
    }
    let hdr_len = hdr_end.ok_or("Encapsulated has no body offset")?;
    let mut raw = vec![0u8; hdr_len];
    r.read_exact(&mut raw).await?;
    let http_head = String::from_utf8_lossy(&raw).to_string();

    let mut body = Vec::new();
    if has_body {
        let complete = read_chunks(r, &mut body).await?;
        if header(icap_h, "preview").is_some() && !complete {
            w.write_all(b"ICAP/1.0 100 Continue\r\n\r\n").await?;
            read_chunks(r, &mut body).await?;
        }
    }

    let mut lines = http_head.split("\r\n");
    let request_line = lines.next().unwrap_or("").to_string();
    let h = parse_headers(lines);
    let url = request_line.split_whitespace().nth(1).unwrap_or("");
    let host = header(&h, "host")
        .map(str::to_string)
        .or_else(|| url.split("://").nth(1).map(|s| s.split('/').next().unwrap_or("").to_string()))
        .unwrap_or_default();
    let host = host.split(':').next().unwrap_or("").to_string();
    let allow_204 = header(icap_h, "allow").is_some_and(|a| a.contains("204"));
    let ctype = header(&h, "content-type").unwrap_or("").to_string();
    let method = request_line.split(' ').next().unwrap_or("");
    if !is_ai_host(&host) || body.is_empty() {
        eprintln!("[aiguard icap #{id}] {host} {method} -> pass (not an AI request with a body)");
        unchanged(w, allow_204, &http_head, &body).await?;
        return Ok(());
    }
    let path = url.split(&host).last().unwrap_or(url);
    if path.starts_with("/cdn-cgi/") {
        eprintln!("[aiguard icap #{id}] {host}{path} -> pass (bot check)");
        unchanged(w, allow_204, &http_head, &body).await?;
        return Ok(());
    }
    let telemetry = crate::telemetry::is_telemetry(&host, path);
    let unreadable = || {
        header(&h, "content-encoding").is_some() || !matches!(crate::body::mask_body(&shared.guard, &ctype, &body), Outcome::Scanned { .. })
    };
    if telemetry && (crate::telemetry::blocking() || unreadable()) {
        eprintln!("[aiguard icap #{id}] {host}{path} -> TELEMETRY dropped");
        shared.stats.record_telemetry_dropped();
        send_block(w, "aiguard: telemetry not forwarded").await?;
        return Ok(());
    }
    if header(&h, "content-encoding").is_some() {
        eprintln!("[aiguard icap #{id}] {host} -> BLOCK (compressed body)");
        shared.stats.record_block(&host, "compressed body");
        send_block(w, "aiguard: compressed request bodies are not supported (fail-closed)").await?;
        return Ok(());
    }
    let at = format!("{host}{} {:.1}KB", url.split(&host).last().unwrap_or(url), body.len() as f64 / 1024.0);
    match crate::body::mask_body(&shared.guard, &ctype, &body) {
        Outcome::Blocked { reason } => {
            eprintln!("[aiguard icap #{id}] {at} {ctype} -> BLOCK ({reason})");
            shared.stats.record_block(&host, &reason);
            send_block(w, &format!("aiguard: {reason}; not forwarded")).await?;
        }
        Outcome::Unscanned { format } => {
            eprintln!("[aiguard icap #{id}] {at} {ctype} -> NOT SCANNED ({format})");
            shared.stats.record_unscanned(&host, format);
            unchanged(w, allow_204, &http_head, &body).await?;
        }
        Outcome::Scanned { body: nb, stats, scanned, format, took_ms } => {
            shared.stats.record(&host, &stats);
            let total: usize = stats.values().sum();
            eprintln!(
                "[aiguard icap #{id}] {at} {format}, {scanned} strings, {} {total}{} in {took_ms:.2}ms",
                if shared.mode == Mode::Redact { "masked" } else { "AUDIT would mask" },
                if total > 0 { format!(" ({})", fmt_stats(&stats)) } else { String::new() },
            );
            match (shared.mode, nb) {
                (Mode::Redact, Some(nb)) => send_request(w, &with_content_length(&http_head, nb.len()), &nb).await?,
                _ => unchanged(w, allow_204, &http_head, &body).await?,
            }
        }
    }
    Ok(())
}

async fn handle(sock: TcpStream, shared: Arc<Shared>) -> Result<(), BoxErr> {
    let (rd, mut w) = sock.into_split();
    let mut r = BufReader::new(rd);
    while let Some(head) = read_head(&mut r).await? {
        let mut lines = head.lines();
        let method = lines.next().unwrap_or("").split_whitespace().next().unwrap_or("").to_string();
        let h = parse_headers(lines);
        match method.as_str() {
            "OPTIONS" => send_options(&mut w).await?,
            "REQMOD" => reqmod(&mut r, &mut w, &h, &shared).await?,
            _ => {
                w.write_all(format!("ICAP/1.0 405 Method Not Allowed\r\nISTag: {ISTAG}\r\nEncapsulated: null-body=0\r\n\r\n").as_bytes()).await?;
            }
        }
    }
    Ok(())
}

pub async fn run(listen: &str, shared: Arc<Shared>) -> Result<(), BoxErr> {
    let l = TcpListener::bind(listen).await?;
    eprintln!("[aiguard] ICAP REQMOD server on icap://{listen}/aiguard (point the firewall's ICAP profile here, for AI domains only)");
    loop {
        let (sock, peer) = l.accept().await?;
        let shared = shared.clone();
        tokio::spawn(async move {
            if let Err(e) = handle(sock, shared).await {
                eprintln!("[aiguard icap] {peer}: {e}");
            }
        });
    }
}

/// Is an aiguard ICAP scanner answering at host:port?
pub async fn probe(addr: &str) -> bool {
    let fut = async {
        let mut s = TcpStream::connect(addr).await.ok()?;
        let host = addr.split(':').next().unwrap_or(addr);
        s.write_all(format!("OPTIONS icap://{addr}/aiguard ICAP/1.0\r\nHost: {host}\r\nEncapsulated: null-body=0\r\n\r\n").as_bytes()).await.ok()?;
        let mut buf = vec![0u8; 2048];
        let n = s.read(&mut buf).await.ok()?;
        let resp = String::from_utf8_lossy(&buf[..n]).to_string();
        Some(resp.starts_with("ICAP/1.0 200") && resp.contains("aiguard"))
    };
    tokio::time::timeout(std::time::Duration::from_secs(3), fut).await.ok().flatten().unwrap_or(false)
}
