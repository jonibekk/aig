//! WebSocket pass-through for AI hosts. The browser's upgrade request is sent
//! to the real server over its own TLS connection; once the server answers
//! `101 Switching Protocols`, bytes are copied both ways untouched (frames,
//! compression and extensions included). Messages are not scanned yet: each
//! connection is logged so it is visible.

use crate::proxy::{api_error, Shared};
use axum::{
    body::Body,
    extract::Request,
    http::{header, HeaderMap, StatusCode},
    response::Response,
};
use hyper_util::rt::TokioIo;
use std::sync::{Arc, OnceLock};
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type BoxErr = Box<dyn std::error::Error + Send + Sync>;

/// `Upgrade: websocket` on an HTTP/1.1 request.
pub fn is_upgrade(headers: &HeaderMap) -> bool {
    headers.get(header::UPGRADE).and_then(|v| v.to_str().ok()).is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
}

/// Same trust as the HTTP client: public roots plus the OS store, so a
/// corporate TLS-inspecting firewall upstream still works.
fn tls_config() -> Arc<rustls::ClientConfig> {
    static CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CFG.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for c in rustls_native_certs::load_native_certs().certs {
            let _ = roots.add(c);
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        // the upgrade handshake is HTTP/1.1 only
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(cfg)
    })
    .clone()
}

/// `upstream` is `https://host` or `https://host:port`.
pub async fn tunnel(st: &Shared, id: u64, upstream: &str, mut req: Request) -> Response {
    let started = Instant::now();
    let path = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/").to_string();
    let hostport = upstream.trim_start_matches("https://");
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse().unwrap_or(443)),
        None => (hostport.to_string(), 443),
    };
    eprintln!("[aiguard #{id}] WEBSOCKET {host}{} (passed through, messages not scanned)", req.uri().path());
    st.stats.record_unscanned(&host, "websocket");

    // a server that never answers the handshake must not hold the task forever
    let answer = tokio::time::timeout(std::time::Duration::from_secs(30), handshake(&host, port, &path, req.headers())).await;
    let (mut up, head, rest) = match answer.unwrap_or_else(|_| Err("no answer within 30s".into())) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("[aiguard #{id}] WEBSOCKET {host} UPSTREAM ERR: {e}");
            return api_error(StatusCode::BAD_GATEWAY, &format!("aiguard: websocket upstream error: {e}"));
        }
    };
    let (status, headers) = parse_head(&head);
    eprintln!("[aiguard #{id}] <- {status} after {}ms", started.elapsed().as_millis());

    let mut b = Response::builder().status(status);
    for (k, v) in &headers {
        if status != 101 && matches!(k.to_ascii_lowercase().as_str(), "content-length" | "transfer-encoding" | "connection") {
            continue;
        }
        b = b.header(k.as_str(), v.as_str());
    }
    if status != 101 {
        // Refused (403, 404...): hand the answer back as is.
        return b.body(Body::from(rest)).unwrap_or_else(|_| api_error(StatusCode::BAD_GATEWAY, "aiguard: bad upstream answer"));
    }

    let on_upgrade = hyper::upgrade::on(&mut req);
    tokio::spawn(async move {
        let client = match on_upgrade.await {
            Ok(u) => u,
            Err(e) => return eprintln!("[aiguard #{id}] WEBSOCKET upgrade failed: {e}"),
        };
        let mut client = TokioIo::new(client);
        if !rest.is_empty() && client.write_all(&rest).await.is_err() {
            return;
        }
        match tokio::io::copy_bidirectional(&mut client, &mut up).await {
            Ok((sent, received)) => eprintln!("[aiguard #{id}] WEBSOCKET closed after {}s ({sent} B sent, {received} B received)", started.elapsed().as_secs()),
            // a side that drops without a clean TLS close lands here; nothing to recover
            Err(e) => eprintln!("[aiguard #{id}] WEBSOCKET ended after {}s: {e}", started.elapsed().as_secs()),
        }
    });
    b.body(Body::empty()).unwrap_or_else(|_| api_error(StatusCode::BAD_GATEWAY, "aiguard: bad upstream answer"))
}

/// Open TLS to the server, send the upgrade request, read its answer's head.
/// Returns the stream, the head, and any bytes already read past the head.
async fn handshake(
    host: &str,
    port: u16,
    path: &str,
    headers: &HeaderMap,
) -> Result<(tokio_rustls::client::TlsStream<tokio::net::TcpStream>, String, Vec<u8>), BoxErr> {
    let (tcp, _) = crate::detect::connect(host, port).await?;
    let name = rustls::pki_types::ServerName::try_from(host.to_string())?;
    let mut tls = tokio_rustls::TlsConnector::from(tls_config()).connect(name, tcp).await?;

    let mut out = format!("GET {path} HTTP/1.1\r\n");
    if !headers.contains_key(header::HOST) {
        out.push_str(&format!("Host: {host}\r\n"));
    }
    for (k, v) in headers {
        if k.as_str() == "proxy-connection" {
            continue;
        }
        out.push_str(&format!("{}: {}\r\n", k, String::from_utf8_lossy(v.as_bytes())));
    }
    out.push_str("\r\n");
    tls.write_all(out.as_bytes()).await?;

    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    let end = loop {
        let n = tls.read(&mut chunk).await?;
        if n == 0 {
            return Err("server closed before answering".into());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        if buf.len() > 64 * 1024 {
            return Err("answer head too large".into());
        }
    };
    let head = String::from_utf8_lossy(&buf[..end]).to_string();
    Ok((tls, head, buf[end..].to_vec()))
}

fn parse_head(head: &str) -> (u16, Vec<(String, String)>) {
    let mut lines = head.split("\r\n");
    let status = lines.next().and_then(|l| l.split_whitespace().nth(1)).and_then(|s| s.parse().ok()).unwrap_or(502);
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    (status, headers)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_an_upgrade_answer() {
        let (s, h) = parse_head("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: abc=\r\n\r\n");
        assert_eq!(s, 101);
        assert_eq!(h.len(), 3);
        assert_eq!(h[2], ("Sec-WebSocket-Accept".into(), "abc=".into()));
    }

    #[test]
    fn detects_upgrade_requests() {
        let mut h = HeaderMap::new();
        assert!(!is_upgrade(&h));
        h.insert(header::UPGRADE, "WebSocket".parse().unwrap());
        assert!(is_upgrade(&h));
    }
}
