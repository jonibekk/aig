//! Is this network already doing TLS inspection?
//!
//! Connect to an AI host (through HTTPS_PROXY if set, honoring NO_PROXY),
//! capture the certificate chain we are shown, then check it two ways:
//!   - against the public web roots (Mozilla list)  -> passes: nobody in the middle
//!   - against this machine's OS trust store       -> passes only: corporate inspection
//!   - neither                                     -> untrusted middlebox (or attack)

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

type BoxErr = Box<dyn std::error::Error + Send + Sync>;

#[derive(Debug, PartialEq)]
pub enum Verdict {
    /// Chain verifies against public roots: no TLS inspection on this path.
    Public,
    /// Chain verifies only against the OS store: a trusted corporate CA re-signs traffic.
    Inspected,
    /// Chain verifies against neither.
    Untrusted,
}

pub struct Detection {
    pub host: String,
    pub via_proxy: Option<String>,
    pub verdict: Verdict,
    pub leaf_issuer: String,
    pub chain_top_issuer: String,
}

#[derive(Debug)]
struct Capture {
    chain: Mutex<Vec<CertificateDer<'static>>>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Capture {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let mut c = self.chain.lock().unwrap();
        c.push(end_entity.clone().into_owned());
        c.extend(intermediates.iter().map(|i| i.clone().into_owned()));
        // We only look; we never send anything over this connection.
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.provider.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.provider.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

fn env_any(names: &[&str]) -> Option<String> {
    names.iter().find_map(|n| std::env::var(n).ok()).filter(|v| !v.is_empty())
}

fn bypasses_proxy(host: &str) -> bool {
    let list = env_any(&["NO_PROXY", "no_proxy"]).unwrap_or_default();
    list.split(',').map(|s| s.trim().trim_start_matches("*.").trim_start_matches('.')).filter(|s| !s.is_empty()).any(|p| host == p || host.ends_with(&format!(".{p}")))
}

/// TCP to host:443, directly or via an HTTP CONNECT proxy.
pub async fn connect(host: &str, port: u16) -> Result<(TcpStream, Option<String>), BoxErr> {
    let proxy = env_any(&["HTTPS_PROXY", "https_proxy"]).filter(|_| !bypasses_proxy(host));
    let Some(p) = proxy else {
        return Ok((TcpStream::connect((host, port)).await?, None));
    };
    let addr = p.trim_start_matches("http://").trim_end_matches('/').rsplit('@').next().unwrap_or("").to_string();
    let mut s = TcpStream::connect(&addr).await?;
    s.write_all(format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n").as_bytes()).await?;
    let mut buf = Vec::new();
    let mut b = [0u8; 512];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = s.read(&mut b).await?;
        if n == 0 || buf.len() > 8192 {
            return Err("proxy closed during CONNECT".into());
        }
        buf.extend_from_slice(&b[..n]);
    }
    let status = String::from_utf8_lossy(&buf).lines().next().unwrap_or("").to_string();
    if !status.contains(" 200") {
        return Err(format!("proxy refused CONNECT: {status}").into());
    }
    Ok((s, Some(addr)))
}

fn issuer_of(der: &CertificateDer<'_>) -> String {
    x509_parser::parse_x509_certificate(der.as_ref())
        .map(|(_, c)| c.issuer().to_string())
        .unwrap_or_else(|_| "<unparseable>".into())
}

pub async fn detect(host: &str) -> Result<Detection, BoxErr> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let (tcp, via_proxy) = connect(host, 443).await?;
    let capture = Arc::new(Capture { chain: Mutex::new(Vec::new()), provider: provider.clone() });
    let cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(capture.clone())
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_string())?;
    let _tls = tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name.clone(), tcp).await?;

    let chain = capture.chain.lock().unwrap().clone();
    let leaf = chain.first().ok_or("server sent no certificate")?;
    let verifies = |roots: RootCertStore| -> bool {
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()
            .map(|v| v.verify_server_cert(leaf, &chain[1..], &name, &[], UnixTime::now()).is_ok())
            .unwrap_or(false)
    };

    let mut public = RootCertStore::empty();
    public.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut os = RootCertStore::empty();
    for c in rustls_native_certs::load_native_certs().certs {
        let _ = os.add(c);
    }

    let verdict = if verifies(public) {
        Verdict::Public
    } else if verifies(os) {
        Verdict::Inspected
    } else {
        Verdict::Untrusted
    };
    Ok(Detection {
        host: host.to_string(),
        via_proxy,
        verdict,
        leaf_issuer: issuer_of(leaf),
        chain_top_issuer: issuer_of(chain.last().unwrap()),
    })
}

pub fn print(d: &Detection) {
    let path = d.via_proxy.as_ref().map(|p| format!("via proxy {p}")).unwrap_or_else(|| "direct".into());
    let what = match d.verdict {
        Verdict::Public => "PUBLIC chain: no TLS inspection on this path",
        Verdict::Inspected => "TLS INSPECTION: re-signed by a CA your OS trusts (corporate firewall/proxy)",
        Verdict::Untrusted => "UNTRUSTED chain: something re-signs traffic with a CA this machine does not trust",
    };
    eprintln!("[aiguard detect] {} ({path})\n  verdict: {what}\n  leaf issued by: {}\n  chain ends at:  {}", d.host, d.leaf_issuer, d.chain_top_issuer);
}
