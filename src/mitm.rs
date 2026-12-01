//! Local MITM proxy with our own CA. Clients set HTTPS_PROXY to us.
//!
//!   CONNECT to an AI host  -> we terminate TLS with a cert for that host,
//!                             signed by our CA, mask the request, forward it.
//!   CONNECT to anything else -> blind TCP tunnel, never decrypted.
//!
//! Upstream we trust both public roots and the OS store, so we also work
//! behind a corporate TLS-inspecting firewall (chained interception).

use crate::guard::{ai_host_list, is_ai_host};
use crate::proxy::{proxy, Ctx, Shared};
use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::service::TowerToHyperService;
use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, KeyPair, KeyUsagePurpose, NameConstraints};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use time::{Duration, OffsetDateTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type BoxErr = Box<dyn std::error::Error + Send + Sync>;

pub struct Mitm {
    ca_cert: rcgen::Certificate,
    ca_key: KeyPair,
    cache: Mutex<HashMap<String, Arc<ServerConfig>>>,
    pub ca_path: PathBuf,
    pub home: PathBuf,
}

/// Load our CA from `dir`, or create it on first run.
pub fn load_or_create(dir: &Path) -> Result<Mitm, BoxErr> {
    std::fs::create_dir_all(dir)?;
    let cert_path = dir.join("ca.pem");
    let key_path = dir.join("ca.key");
    if !cert_path.exists() || !key_path.exists() {
        let mut p = CertificateParams::new(Vec::<String>::new())?;
        p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
        // Name constraints: this CA can only vouch for AI domains. Even if the
        // key is stolen, a certificate it signs for any other site is rejected.
        p.name_constraints = Some(NameConstraints {
            permitted_subtrees: ai_host_list().into_iter().map(GeneralSubtree::DnsName).collect(),
            excluded_subtrees: vec![],
        });
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "aiguard local CA");
        dn.push(DnType::OrganizationName, "aiguard");
        p.distinguished_name = dn;
        let now = OffsetDateTime::now_utc();
        p.not_before = now - Duration::days(1);
        p.not_after = now + Duration::days(3650);
        let key = KeyPair::generate()?;
        let cert = p.self_signed(&key)?;
        std::fs::write(&cert_path, cert.pem())?;
        std::fs::write(&key_path, key.serialize_pem())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
        }
        eprintln!("[aiguard] created a new CA at {}", cert_path.display());
    }
    let ca_key = KeyPair::from_pem(&std::fs::read_to_string(&key_path)?)?;
    // Rebuild a signing handle with the same subject and key as the CA on disk.
    let ca_cert = CertificateParams::from_ca_cert_pem(&std::fs::read_to_string(&cert_path)?)?.self_signed(&ca_key)?;
    Ok(Mitm { ca_cert, ca_key, cache: Mutex::new(HashMap::new()), ca_path: cert_path, home: dir.to_path_buf() })
}

impl Mitm {
    /// `aiguard disable` drops this file: we then pass everything through untouched.
    pub fn enabled(&self) -> bool {
        !self.home.join("disabled").exists()
    }

    fn config_for(&self, host: &str) -> Result<Arc<ServerConfig>, BoxErr> {
        if let Some(c) = self.cache.lock().unwrap().get(host) {
            return Ok(c.clone());
        }
        let mut p = CertificateParams::new(vec![host.to_string()])?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, host);
        p.distinguished_name = dn;
        let now = OffsetDateTime::now_utc();
        p.not_before = now - Duration::days(1);
        p.not_after = now + Duration::days(365);
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::KeyEncipherment];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let key = KeyPair::generate()?;
        let cert = p.signed_by(&key, &self.ca_cert, &self.ca_key)?;
        let mut cfg = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())))?;
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let cfg = Arc::new(cfg);
        self.cache.lock().unwrap().insert(host.to_string(), cfg.clone());
        Ok(cfg)
    }
}

fn split_host_port(target: &str) -> (String, u16) {
    match target.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => (h.trim_matches(['[', ']']).to_string(), p.parse().unwrap()),
        _ => (target.to_string(), 443),
    }
}

/// PAC file for browsers: only AI domains go through aiguard, everything else
/// goes direct, so aiguard never even sees the user's other traffic.
pub fn pac(listen: &str) -> String {
    let hosts = ai_host_list().iter().map(|h| format!("\"{h}\"")).collect::<Vec<_>>().join(", ");
    format!(
        "function FindProxyForURL(url, host) {{\n  host = host.toLowerCase();\n  var ai = [{hosts}];\n  for (var i = 0; i < ai.length; i++) {{\n    if (host == ai[i] || dnsDomainIs(host, \".\" + ai[i])) return \"PROXY {listen}\";\n  }}\n  return \"DIRECT\";\n}}\n"
    )
}

async fn handle(mut sock: TcpStream, shared: Arc<Shared>, mitm: Arc<Mitm>, listen: Arc<str>) -> Result<(), BoxErr> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let end = loop {
        let n = sock.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        if buf.len() > 16 * 1024 {
            return Err("request head too large".into());
        }
    };
    let head = String::from_utf8_lossy(&buf[..end]).to_string();
    let mut first = head.lines().next().unwrap_or("").split_whitespace();
    let (method, target) = (first.next().unwrap_or(""), first.next().unwrap_or(""));
    if method != "CONNECT" {
        let (ctype, body, status) = match (method, target) {
            ("GET", "/proxy.pac") => ("application/x-ns-proxy-autoconfig", pac(&listen), "200 OK"),
            ("GET", "/status") => (
                "application/json",
                serde_json::json!({"service": "aiguard", "version": env!("CARGO_PKG_VERSION"), "enabled": mitm.enabled(), "pid": std::process::id()}).to_string(),
                "200 OK",
            ),
            _ => ("text/plain", "aiguard: only CONNECT (HTTPS), /proxy.pac and /status\n".to_string(), "405 Method Not Allowed"),
        };
        let resp = format!("HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}", body.len());
        sock.write_all(resp.as_bytes()).await?;
        return Ok(());
    }
    let (host, port) = split_host_port(target);
    sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;

    if is_ai_host(&host) && mitm.enabled() {
        let tls = tokio_rustls::TlsAcceptor::from(mitm.config_for(&host)?).accept(sock).await?;
        let upstream = if port == 443 { format!("https://{host}") } else { format!("https://{host}:{port}") };
        let app = Router::new().fallback(proxy).with_state(Ctx { shared, upstream });
        // Web apps send large headers (ChatGPT: bearer token, split session
        // cookies, sentinel tokens); hyper's HTTP/2 default of 16 KB answers 431.
        let mut server = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
        server.http1().max_buf_size(1 << 20);
        server.http2().max_header_list_size(256 * 1024);
        // with upgrades: a WebSocket handshake becomes a tunnel (see ws.rs)
        server.serve_connection_with_upgrades(TokioIo::new(tls), TowerToHyperService::new(app)).await?;
    } else {
        // Not an AI host: we never see inside. Bytes in, bytes out.
        let (mut up, _) = crate::detect::connect(&host, port).await?;
        let _ = tokio::io::copy_bidirectional(&mut sock, &mut up).await;
    }
    Ok(())
}

pub async fn run(listen: &str, shared: Arc<Shared>, mitm: Arc<Mitm>) -> Result<(), BoxErr> {
    let l = TcpListener::bind(listen).await?;
    let listen_arc: Arc<str> = Arc::from(listen);
    let ca = mitm.ca_path.display().to_string();
    eprintln!(
        "[aiguard] MITM proxy on http://{listen}: decrypts only AI hosts, tunnels everything else\n\
         \n  Point tools at it:\n\
         \x20   export HTTPS_PROXY=http://{listen}\n\
         \x20   export NODE_EXTRA_CA_CERTS={ca}     # Claude Code, Gemini CLI\n\
         \x20   export CODEX_CA_CERTIFICATE={ca}    # Codex\n\
         \x20 Browsers: set the system proxy to {listen} and import {ca} into the OS trust store.\n"
    );
    loop {
        let (sock, _) = l.accept().await?;
        let (shared, mitm, lst) = (shared.clone(), mitm.clone(), listen_arc.clone());
        tokio::spawn(async move {
            if let Err(e) = handle(sock, shared, mitm, lst).await {
                eprintln!("[aiguard mitm] connection error: {e}");
            }
        });
    }
}
