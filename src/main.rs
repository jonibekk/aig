//! aiguard: masks secrets and Uzbek PII before they reach AI assistants.
//!
//!   aig     install         set up this laptop/PC (CA, trust, service, routing) and enable
//!   aig     enable|disable  masking on / off (disable = pass-through, nothing decrypted)
//!   aig     status          what is set up, and a live interception check
//!   aig     uninstall       remove everything, CA included
//!   aig     run             the daemon the service runs (local HTTPS proxy + PAC)
//!   aig     reverse         reverse proxy (tools set ANTHROPIC_BASE_URL to it)
//!   aig     icap            ICAP scanner for an existing TLS-inspecting firewall
//!   aig     detect [host]   is this network already doing TLS inspection?
//!   aig     auto            detect, then pick: central ICAP scanning, or local MITM
//!   aig     scan < file     mask stdin (tune detectors)

mod detect;
mod icap;
mod mitm;
mod procs;
mod proxy;
mod sdk;
mod stats;
mod telemetry;
mod ws;

use aig_core::guard::{fmt_stats, Guard, Stats};
use aig_core::{body, guard};
use axum::Router;
use proxy::{Ctx, Mode, Shared};
use std::{env, io::Read, path::PathBuf, sync::atomic::AtomicU64, sync::Arc};

type BoxErr = Box<dyn std::error::Error + Send + Sync>;

fn load_key() -> Vec<u8> {
    match env::var("GUARD_KEY") {
        Ok(k) if !k.is_empty() => k.into_bytes(),
        _ if sdk::home().join("key").exists() => std::fs::read(sdk::home().join("key")).unwrap_or_default(),
        _ => {
            eprintln!("[aiguard] GUARD_KEY not set: using a random key. Tags change on restart (breaks prompt cache across restarts).");
            let k: [u8; 32] = rand::random();
            k.to_vec()
        }
    }
}


/// Our own upstream client. Trusts public roots AND the OS store, so a
/// corporate TLS-inspecting firewall in front of us is accepted.
fn build_shared(own_listen: Option<&str>) -> Shared {
    // Web apps answer with large headers (gemini.google.com: security policies
    // and cookies); hyper's HTTP/2 default of 16 KB treats them as a protocol error.
    let mut b = reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(10))
        .http2_max_header_list_size(256 * 1024);
    // If the shell exports HTTPS_PROXY pointing at ourselves, ignore it (no loop).
    let proxy_env = env::var("HTTPS_PROXY").or_else(|_| env::var("https_proxy")).unwrap_or_default();
    if let Some(l) = own_listen {
        let port = l.rsplit(':').next().unwrap_or("");
        if !port.is_empty() && proxy_env.ends_with(&format!(":{port}")) && (proxy_env.contains("127.0.0.1") || proxy_env.contains("localhost")) {
            eprintln!("[aiguard] HTTPS_PROXY points at aiguard itself; ignoring it for upstream traffic");
            b = b.no_proxy();
        }
    }
    let dump = env::var("GUARD_DUMP").ok().map(PathBuf::from);
    if let Some(d) = &dump {
        std::fs::create_dir_all(d).expect("create dump dir");
    }
    Shared {
        client: b.build().expect("http client"),
        guard: Guard::new(load_key()),
        mode: if env::var("GUARD_MODE").as_deref() == Ok("audit") { Mode::Audit } else { Mode::Redact },
        dump,
        seq: AtomicU64::new(0),
        stats: stats::Recorder::load(Some(sdk::home().join("stats.json"))),
    }
}

async fn run_reverse() -> Result<(), BoxErr> {
    let listen = env::var("GUARD_LISTEN").unwrap_or_else(|_| "127.0.0.1:8787".into());
    let upstream = env::var("GUARD_UPSTREAM").unwrap_or_else(|_| "https://api.anthropic.com".into());
    let shared = Arc::new(build_shared(Some(&listen)));
    let app = Router::new().fallback(proxy::proxy).with_state(Ctx { shared, upstream: upstream.trim_end_matches('/').to_string() });
    let l = tokio::net::TcpListener::bind(&listen).await?;
    eprintln!("[aiguard] reverse proxy on http://{listen} -> {upstream}");
    axum::serve(l, app).await?;
    Ok(())
}

/// The daemon. Never routes its own upstream traffic through itself: an
/// inherited HTTPS_PROXY pointing at aiguard is replaced by the user's saved
/// upstream proxy (from before install), or removed.
async fn run_mitm() -> Result<(), BoxErr> {
    let listen = env::var("GUARD_MITM_LISTEN").unwrap_or_else(|_| sdk::listen());
    let port = listen.rsplit(':').next().unwrap_or("").to_string();
    for v in ["HTTPS_PROXY", "https_proxy"] {
        if env::var(v).is_ok_and(|p| p.ends_with(&format!(":{port}")) && (p.contains("127.0.0.1") || p.contains("localhost"))) {
            env::remove_var(v);
        }
    }
    if let Ok(up) = std::fs::read_to_string(sdk::home().join("upstream_proxy")) {
        let up = up.trim().to_string();
        if !up.is_empty() {
            env::set_var("HTTPS_PROXY", &up);
            eprintln!("[aiguard] upstream proxy: {up}");
        }
    }
    let m = Arc::new(mitm::load_or_create(&sdk::home())?);
    mitm::run(&listen, Arc::new(build_shared(Some(&listen))), m).await
}

async fn run_icap() -> Result<(), BoxErr> {
    let listen = env::var("GUARD_ICAP_LISTEN").unwrap_or_else(|_| "127.0.0.1:1344".into());
    icap::run(&listen, Arc::new(build_shared(None))).await
}

/// The decision: do we need a local MITM on this machine?
async fn run_auto() -> Result<(), BoxErr> {
    let host = env::var("GUARD_PROBE_HOST").unwrap_or_else(|_| "api.openai.com".into());
    let inspected = match detect::detect(&host).await {
        Ok(d) => {
            detect::print(&d);
            if d.verdict == detect::Verdict::Untrusted {
                eprintln!("[aiguard auto] the chain to {host} is not trusted by this machine. Stopping: fix that first.");
                return Ok(());
            }
            d.verdict == detect::Verdict::Inspected
        }
        Err(e) => {
            eprintln!("[aiguard auto] could not check {host}: {e}. Assuming no inspection.");
            false
        }
    };
    let central = env::var("GUARD_CENTRAL_ICAP").ok().filter(|s| !s.is_empty());
    match (inspected, central) {
        (true, Some(addr)) if icap::probe(&addr).await => {
            eprintln!(
                "[aiguard auto] Corporate TLS inspection is on AND the central aiguard ICAP scanner at {addr} answers.\n\
                 \x20 AI traffic is already scanned at the firewall. No local proxy needed on this machine."
            );
            Ok(())
        }
        (true, central) => {
            match central {
                Some(a) => eprintln!("[aiguard auto] TLS inspection is on, but the central scanner at {a} does not answer."),
                None => eprintln!("[aiguard auto] TLS inspection is on, but no central aiguard scanner is configured (GUARD_CENTRAL_ICAP)."),
            }
            eprintln!("  The firewall decrypts for its own reasons, not for PII. Starting a local MITM, chained behind it.\n");
            run_mitm().await
        }
        (false, _) => {
            eprintln!("[aiguard auto] No TLS inspection on this network. Starting a local MITM with our own CA.\n");
            run_mitm().await
        }
    }
}

#[tokio::main]
async fn main() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let args: Vec<String> = env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("");

    let result: Result<(), BoxErr> = match cmd {
        "scan" => {
            let guard = Guard::new(env::var("GUARD_KEY").unwrap_or_else(|_| "scan".into()).into_bytes());
            // --content-type T: read stdin as a request body of that type (JSON,
            // form, protobuf...) through the same path the proxy uses.
            if let Some(ct) = args.iter().position(|a| a == "--content-type").and_then(|i| args.get(i + 1)) {
                let mut input = Vec::new();
                std::io::stdin().read_to_end(&mut input).expect("read stdin");
                let summary = match body::mask_body(&guard, ct, &input) {
                    body::Outcome::Scanned { body, stats, .. } => {
                        use std::io::Write;
                        std::io::stdout().write_all(body.as_deref().unwrap_or(&input)).expect("write stdout");
                        if stats.is_empty() { "nothing".into() } else { fmt_stats(&stats) }
                    }
                    body::Outcome::Unscanned { format } => format!("not scanned ({format})"),
                    body::Outcome::Blocked { reason } => format!("blocked: {reason}"),
                };
                eprintln!("\n[aiguard scan] masked: {summary}");
                return;
            }
            let mut input = String::new();
            std::io::stdin().read_to_string(&mut input).expect("read stdin");
            let mut stats = Stats::new();
            let out = guard.redact_str(&input, &mut stats).unwrap_or(input);
            print!("{out}");
            eprintln!("\n[aiguard scan] masked: {}", if stats.is_empty() { "nothing".into() } else { fmt_stats(&stats) });
            Ok(())
        }
        "detect" => {
            let hosts: Vec<String> = if args.len() > 2 { args[2..].to_vec() } else { vec!["api.anthropic.com".into(), "api.openai.com".into()] };
            for h in hosts {
                match detect::detect(&h).await {
                    Ok(d) => detect::print(&d),
                    Err(e) => eprintln!("[aiguard detect] {h}: could not connect: {e}"),
                }
            }
            Ok(())
        }
        "install" => sdk::install(),
        "uninstall" => sdk::uninstall(),
        "enable" => sdk::enable(),
        "disable" => sdk::disable(),
        "status" => sdk::status().await,
        "telemetry" => sdk::telemetry(args.get(2).map(String::as_str)),
        "stats" if args.get(2).map(String::as_str) == Some("reset") => {
            stats::reset(&sdk::home().join("stats.json"));
            println!("stats cleared (restart the daemon to clear its in-memory counts too)");
            Ok(())
        }
        "stats" => sdk::status().await,
        "run" | "mitm" => run_mitm().await,
        "icap" => run_icap().await,
        "auto" => run_auto().await,
        "reverse" => run_reverse().await,
        "--version" | "-V" | "version" => {
            println!("aig {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "" | "help" | "-h" | "--help" => {
            println!("aig (aiguard) {}: masks secrets and personal data before they reach AI assistants\n\n\
                      \x20 install      set up this machine and enable\n\
                      \x20 status       show what is set up, with a live check\n\
                      \x20 enable       turn masking on\n\
                      \x20 disable      turn masking off (pass-through)\n\
                      \x20 uninstall    remove everything, CA included\n\
                      \x20 stats reset  clear the caught counters\n\
                      \x20 telemetry    allow | block AI apps' analytics calls\n\
                      \x20 --version    print the version\n\n\
                      advanced: run | detect [host..] | auto | icap | reverse | scan [--content-type T] < file", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        other => {
            eprintln!("unknown command {other:?}. Run `aig help`.");
            std::process::exit(2);
        }
    };
    if let Err(e) = result {
        eprintln!("[aiguard] error: {e}");
        std::process::exit(1);
    }
}
