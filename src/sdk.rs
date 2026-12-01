//! Lifecycle commands for a laptop/PC: install, uninstall, enable, disable, status.
//!
//! Everything lives in ~/.aiguard (override with GUARD_HOME):
//!   bin/aiguard     copy of this binary the service runs
//!   ca.pem, ca.key  our CA, valid only for AI domains (name constraints)
//!   node-ca.pem     ca.pem + the user's previous NODE_EXTRA_CA_CERTS, for Node CLIs
//!   key             HMAC key, so mask tags stay stable across restarts
//!   env.sh          sourced by shell rc files: routes CLIs while enabled
//!   disabled        present = pass-through mode
//!   state.json      what install changed, so uninstall can put it back
//!   upstream_proxy  the user's own HTTPS_PROXY from before install, if any

use crate::guard::ai_host_list;
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

type BoxErr = Box<dyn std::error::Error + Send + Sync>;

const CA_NAME: &str = "aiguard local CA";
const RC_MARK: &str = "# aiguard";

pub fn home() -> PathBuf {
    std::env::var("GUARD_HOME").map(PathBuf::from).unwrap_or_else(|_| user_home().join(".aiguard"))
}
fn user_home() -> PathBuf {
    PathBuf::from(std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")).unwrap_or_else(|_| ".".into()))
}
pub fn port() -> u16 {
    std::env::var("GUARD_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(8788)
}
pub fn listen() -> String {
    format!("127.0.0.1:{}", port())
}
fn proxy_url() -> String {
    format!("http://{}", listen())
}
fn pac_url() -> String {
    format!("{}/proxy.pac", proxy_url())
}
fn os() -> &'static str {
    std::env::consts::OS
}

// ---------- small helpers ----------

/// Run a command, return (success, combined output). Never panics.
fn run(cmd: &str, args: &[&str]) -> (bool, String) {
    match Command::new(cmd).args(args).output() {
        Ok(o) => (o.status.success(), format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)).trim().to_string()),
        Err(e) => (false, e.to_string()),
    }
}
fn have(cmd: &str) -> bool {
    let finder = if os() == "windows" { "where" } else { "which" };
    run(finder, &[cmd]).0
}
fn is_root() -> bool {
    os() != "windows" && run("id", &["-u"]).1 == "0"
}
/// Run as root on Unix: directly if we are root, else through sudo.
fn run_root(cmd: &str, args: &[&str]) -> (bool, String) {
    if is_root() {
        run(cmd, args)
    } else if have("sudo") {
        let mut a = vec![cmd];
        a.extend_from_slice(args);
        run("sudo", &a)
    } else {
        (false, "needs root and sudo is not available".into())
    }
}
fn step(ok: bool, what: &str, detail: &str) {
    let mark = if ok { "ok  " } else { "skip" };
    if detail.is_empty() {
        println!("  [{mark}] {what}");
    } else {
        println!("  [{mark}] {what}: {detail}");
    }
}

fn load_state(h: &Path) -> Value {
    fs::read_to_string(h.join("state.json")).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_else(|| json!({}))
}
fn save_state(h: &Path, v: &Value) {
    let _ = fs::write(h.join("state.json"), serde_json::to_string_pretty(v).unwrap_or_default());
}
#[cfg(unix)]
fn chmod600(p: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o600));
}
#[cfg(not(unix))]
fn chmod600(_p: &Path) {}

/// GET /status from the daemon.
pub fn daemon_status() -> Option<Value> {
    let mut s = TcpStream::connect_timeout(&listen().parse().ok()?, Duration::from_millis(800)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    s.write_all(b"GET /status HTTP/1.1\r\nHost: aiguard\r\nConnection: close\r\n\r\n").ok()?;
    let mut buf = String::new();
    s.read_to_string(&mut buf).ok()?;
    serde_json::from_str(buf.split("\r\n\r\n").nth(1)?).ok()
}

// ---------- CA trust ----------

fn linux_anchor() -> Option<(&'static str, &'static str, &'static str)> {
    // (anchor dir, refresh command, label)
    if Path::new("/usr/local/share/ca-certificates").exists() && have("update-ca-certificates") {
        Some(("/usr/local/share/ca-certificates/aiguard.crt", "update-ca-certificates", "Debian/Ubuntu system store"))
    } else if Path::new("/etc/pki/ca-trust/source/anchors").exists() && have("update-ca-trust") {
        Some(("/etc/pki/ca-trust/source/anchors/aiguard.pem", "update-ca-trust", "Fedora/RHEL system store"))
    } else {
        None
    }
}

fn trust_ca(ca: &Path) -> (bool, String) {
    let ca_s = ca.to_string_lossy().to_string();
    match os() {
        "macos" => {
            let kc = user_home().join("Library/Keychains/login.keychain-db");
            let r = run("security", &["add-trusted-cert", "-r", "trustRoot", "-k", &kc.to_string_lossy(), &ca_s]);
            (r.0, if r.0 { "login keychain".into() } else { r.1 })
        }
        "windows" => {
            let r = run("certutil", &["-user", "-addstore", "Root", &ca_s]);
            (r.0, if r.0 { "current user Root store".into() } else { r.1 })
        }
        _ => match linux_anchor() {
            Some((dest, refresh, label)) => {
                let c = run_root("cp", &[&ca_s, dest]);
                let r = if c.0 { run_root(refresh, &[]) } else { c };
                (r.0, if r.0 { label.into() } else { r.1 })
            }
            None => (false, "no known system CA store; CLIs still work through NODE_EXTRA_CA_CERTS".into()),
        },
    }
}

fn untrust_ca() -> (bool, String) {
    match os() {
        "macos" => {
            let kc = user_home().join("Library/Keychains/login.keychain-db");
            let r = run("security", &["delete-certificate", "-c", CA_NAME, &kc.to_string_lossy()]);
            (r.0, r.1)
        }
        "windows" => run("certutil", &["-user", "-delstore", "Root", CA_NAME]),
        _ => match linux_anchor() {
            Some((dest, refresh, _)) if Path::new(dest).exists() => {
                let r = run_root("rm", &["-f", dest]);
                if !r.0 {
                    return r;
                }
                let args: &[&str] = if refresh == "update-ca-certificates" { &["--fresh"] } else { &[] };
                let r = run_root(refresh, args);
                (r.0, if r.0 { String::new() } else { r.1 })
            }
            _ => (true, "was not in the system store".into()),
        },
    }
}

fn ca_trusted() -> Option<bool> {
    match os() {
        "macos" => Some(run("security", &["find-certificate", "-c", CA_NAME]).0),
        "windows" => Some(run("certutil", &["-user", "-verifystore", "Root", CA_NAME]).0),
        _ => linux_anchor().map(|(dest, _, _)| Path::new(dest).exists()),
    }
}

/// Whether the existing CA can stay: its key is there, it allows exactly the
/// current AI host list, and it has more than 30 days left.
fn ca_reusable(h: &Path) -> bool {
    if !h.join("ca.key").exists() {
        return false;
    }
    let Ok(pem) = fs::read(h.join("ca.pem")) else { return false };
    let Ok((_, p)) = x509_parser::pem::parse_x509_pem(&pem) else { return false };
    let Ok(cert) = p.parse_x509() else { return false };
    let mut allowed: Vec<String> = match cert.name_constraints() {
        Ok(Some(nc)) => nc
            .value
            .permitted_subtrees
            .iter()
            .flatten()
            .filter_map(|s| match &s.base {
                x509_parser::extensions::GeneralName::DNSName(d) => Some(d.to_ascii_lowercase()),
                _ => None,
            })
            .collect(),
        _ => return false,
    };
    let mut want = ai_host_list();
    allowed.sort();
    want.sort();
    let days_left = (cert.validity().not_after.timestamp() - time::OffsetDateTime::now_utc().unix_timestamp()) / 86_400;
    allowed == want && days_left > 30
}

/// "aig was updated" notice: this binary is newer than the running daemon
/// (a package manager upgraded it, and `aig install` hasn't restarted the service yet).
pub fn update_notice() -> Option<String> {
    let running = daemon_status()?["version"].as_str()?.to_string();
    let v = |s: &str| s.split('.').map(|p| p.parse::<u32>().unwrap_or(0)).collect::<Vec<_>>();
    (v(env!("CARGO_PKG_VERSION")) > v(&running)).then(|| {
        format!("aig was updated to v{} but the service still runs v{running}: run `aig install` to restart it on the new version (your certificate is kept).", env!("CARGO_PKG_VERSION"))
    })
}

/// How many DNS names the CA's name constraints allow (None = unconstrained).
fn ca_constraint_count(ca: &Path) -> Option<usize> {
    let pem = fs::read(ca).ok()?;
    let (_, p) = x509_parser::pem::parse_x509_pem(&pem).ok()?;
    let cert = p.parse_x509().ok()?;
    let nc = cert.name_constraints().ok()??;
    Some(nc.value.permitted_subtrees.as_ref().map(|v| v.len()).unwrap_or(0))
}

// ---------- system proxy (browsers, via PAC) ----------

fn mac_services() -> Vec<String> {
    run("networksetup", &["-listallnetworkservices"])
        .1
        .lines()
        .skip(1)
        .filter(|l| !l.starts_with('*') && !l.trim().is_empty())
        .map(str::to_string)
        .collect()
}

const WIN_INET: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";

fn set_system_proxy(state: &mut Value) -> (bool, String) {
    let url = pac_url();
    match os() {
        "macos" => {
            let mut prev = serde_json::Map::new();
            let mut n = 0;
            for svc in mac_services() {
                prev.insert(svc.clone(), json!(run("networksetup", &["-getautoproxyurl", &svc]).1));
                if run("networksetup", &["-setautoproxyurl", &svc, &url]).0 {
                    n += 1;
                }
            }
            state["prev_proxy"] = Value::Object(prev);
            (n > 0, format!("PAC on {n} network service(s)"))
        }
        "windows" => {
            state["prev_proxy"] = json!(run("reg", &["query", WIN_INET, "/v", "AutoConfigURL"]).1);
            let r = run("reg", &["add", WIN_INET, "/v", "AutoConfigURL", "/t", "REG_SZ", "/d", &url, "/f"]);
            (r.0, if r.0 { "AutoConfigURL (restart browsers)".into() } else { r.1 })
        }
        _ => {
            if !have("gsettings") {
                return (false, "no gsettings (non-GNOME desktop): set the PAC URL in your browser or desktop settings".into());
            }
            state["prev_proxy"] = json!({
                "mode": run("gsettings", &["get", "org.gnome.system.proxy", "mode"]).1,
                "url": run("gsettings", &["get", "org.gnome.system.proxy", "autoconfig-url"]).1,
            });
            let a = run("gsettings", &["set", "org.gnome.system.proxy", "autoconfig-url", &url]);
            let b = run("gsettings", &["set", "org.gnome.system.proxy", "mode", "auto"]);
            (a.0 && b.0, "GNOME proxy settings".into())
        }
    }
}

fn unset_system_proxy(state: &Value) -> (bool, String) {
    match os() {
        "macos" => {
            for svc in mac_services() {
                let prev = state["prev_proxy"][&svc].as_str().unwrap_or("");
                let prev_url = prev.lines().find_map(|l| l.strip_prefix("URL: ")).unwrap_or("(null)");
                if prev.contains("Enabled: Yes") && prev_url != pac_url() {
                    run("networksetup", &["-setautoproxyurl", &svc, prev_url]);
                } else {
                    run("networksetup", &["-setautoproxystate", &svc, "off"]);
                }
            }
            (true, "restored".into())
        }
        "windows" => {
            let prev = state["prev_proxy"].as_str().unwrap_or("");
            let old = prev.lines().find(|l| l.contains("AutoConfigURL")).and_then(|l| l.split_whitespace().last()).filter(|u| *u != pac_url());
            match old {
                Some(u) => run("reg", &["add", WIN_INET, "/v", "AutoConfigURL", "/t", "REG_SZ", "/d", u, "/f"]),
                None => run("reg", &["delete", WIN_INET, "/v", "AutoConfigURL", "/f"]),
            }
        }
        _ => {
            if !have("gsettings") {
                return (true, "nothing to restore".into());
            }
            let mode = state["prev_proxy"]["mode"].as_str().unwrap_or("'none'").trim_matches('\'').to_string();
            let url = state["prev_proxy"]["url"].as_str().unwrap_or("''").trim_matches('\'').to_string();
            run("gsettings", &["set", "org.gnome.system.proxy", "autoconfig-url", &url]);
            let r = run("gsettings", &["set", "org.gnome.system.proxy", "mode", if mode == "auto" && url != pac_url() { "auto" } else { &mode }]);
            (r.0, "restored".into())
        }
    }
}

fn system_proxy_on() -> Option<bool> {
    let url = pac_url();
    match os() {
        "macos" => Some(mac_services().iter().any(|s| run("networksetup", &["-getautoproxyurl", s]).1.contains(&url))),
        "windows" => Some(run("reg", &["query", WIN_INET, "/v", "AutoConfigURL"]).1.contains(&url)),
        _ => have("gsettings").then(|| run("gsettings", &["get", "org.gnome.system.proxy", "autoconfig-url"]).1.contains(&url)),
    }
}

// ---------- CLI routing (env vars) ----------

fn write_env_sh(h: &Path, orig_node_ca: &str) -> Result<(), BoxErr> {
    let hs = h.to_string_lossy();
    let (p, nc) = (proxy_url(), h.join("node-ca.pem").to_string_lossy().to_string());
    let script = format!(
        r#"# aiguard: routes AI CLI traffic (Claude Code, Codex, Gemini CLI...) through the local masking proxy.
# Managed by `aig enable/disable`. Do not edit; `aig uninstall` removes it.
case ":$PATH:" in *":{hs}/bin:"*) ;; *) export PATH="{hs}/bin:$PATH";; esac
if [ ! -f "{hs}/disabled" ] && [ -f "{hs}/ca.pem" ]; then
  export HTTPS_PROXY="{p}" https_proxy="{p}"
  case ",${{NO_PROXY:-}}," in *",127.0.0.1,"*) ;; *) export NO_PROXY="localhost,127.0.0.1,::1${{NO_PROXY:+,$NO_PROXY}}"; export no_proxy="$NO_PROXY";; esac
  export NODE_EXTRA_CA_CERTS="{nc}"
  export CODEX_CA_CERTIFICATE="{nc}"
elif [ "${{HTTPS_PROXY:-}}" = "{p}" ]; then
  unset HTTPS_PROXY https_proxy CODEX_CA_CERTIFICATE
  if [ -n "{orig_node_ca}" ]; then export NODE_EXTRA_CA_CERTS="{orig_node_ca}"; else unset NODE_EXTRA_CA_CERTS; fi
fi
# Before each prompt, re-apply this file; once `aig uninstall` has deleted it,
# drop the proxy, so open terminals don't keep pointing at a stopped proxy.
_aiguard_sync() {{
  if [ -f "{hs}/env.sh" ]; then . "{hs}/env.sh"
  elif [ "${{HTTPS_PROXY:-}}" = "{p}" ]; then
    unset HTTPS_PROXY https_proxy CODEX_CA_CERTIFICATE
    if [ -n "{orig_node_ca}" ]; then export NODE_EXTRA_CA_CERTS="{orig_node_ca}"; else unset NODE_EXTRA_CA_CERTS; fi
  fi
}}
if [ -n "${{ZSH_VERSION:-}}" ]; then
  eval 'case " ${{precmd_functions[*]}} " in *" _aiguard_sync "*) ;; *) precmd_functions+=(_aiguard_sync);; esac'
elif [ -n "${{BASH_VERSION:-}}" ]; then
  case ";${{PROMPT_COMMAND:-}};" in *"_aiguard_sync"*) ;; *) PROMPT_COMMAND="_aiguard_sync${{PROMPT_COMMAND:+;$PROMPT_COMMAND}}";; esac
fi
"#
    );
    fs::write(h.join("env.sh"), script)?;
    Ok(())
}

fn rc_files() -> Vec<PathBuf> {
    let u = user_home();
    let mut v: Vec<PathBuf> = [".bashrc", ".zshrc"].iter().map(|f| u.join(f)).filter(|p| p.exists()).collect();
    // macOS uses zsh by default, and a fresh Mac often has no ~/.zshrc yet.
    if os() == "macos" && !v.iter().any(|p| p.ends_with(".zshrc")) {
        v.push(u.join(".zshrc"));
    }
    if v.is_empty() {
        v.push(u.join(".profile"));
    }
    v
}

/// Windows: add or remove ~/.aiguard/bin in the user PATH. Uses .NET through
/// PowerShell, which (unlike setx) never truncates a long PATH.
fn windows_path(add: bool, h: &Path) {
    if os() != "windows" {
        return;
    }
    let bin = h.join("bin").to_string_lossy().replace('\'', "''");
    let script = if add {
        format!("$p=[Environment]::GetEnvironmentVariable('Path','User'); if (-not $p) {{$p=''}}; if (($p -split ';') -notcontains '{bin}') {{ [Environment]::SetEnvironmentVariable('Path', ($p.TrimEnd(';') + ';{bin}').TrimStart(';'), 'User') }}")
    } else {
        format!("$p=[Environment]::GetEnvironmentVariable('Path','User'); if ($p) {{ [Environment]::SetEnvironmentVariable('Path', (($p -split ';') | Where-Object {{ $_ -ne '{bin}' -and $_ -ne '' }}) -join ';', 'User') }}")
    };
    run("powershell", &["-NoProfile", "-Command", &script]);
}

fn add_rc_lines(h: &Path) -> Vec<String> {
    let line = format!("[ -f \"{0}/env.sh\" ] && . \"{0}/env.sh\"  {RC_MARK}", h.to_string_lossy());
    let mut done = vec![];
    for f in rc_files() {
        let cur = fs::read_to_string(&f).unwrap_or_default();
        if !cur.contains(RC_MARK) {
            let sep = if cur.is_empty() || cur.ends_with('\n') { "" } else { "\n" };
            if fs::write(&f, format!("{cur}{sep}{line}\n")).is_ok() {
                done.push(f.to_string_lossy().to_string());
            }
        } else {
            done.push(f.to_string_lossy().to_string());
        }
    }
    done
}

fn remove_rc_lines() -> usize {
    let u = user_home();
    let mut n = 0;
    for f in [".bashrc", ".zshrc", ".profile"].iter().map(|f| u.join(f)) {
        if let Ok(cur) = fs::read_to_string(&f) {
            if cur.contains(RC_MARK) {
                let kept: Vec<&str> = cur.lines().filter(|l| !l.contains(RC_MARK)).collect();
                let _ = fs::write(&f, kept.join("\n") + "\n");
                n += 1;
            }
        }
    }
    n
}

const WIN_ENV_VARS: &[&str] = &["HTTPS_PROXY", "NODE_EXTRA_CA_CERTS", "CODEX_CA_CERTIFICATE"];

/// Windows user variables. Off puts back what the user had before install
/// (state.orig_env), or removes the variable. Uses .NET through PowerShell:
/// unlike `reg delete`, it tells Windows the environment changed, so programs
/// started afterwards really stop seeing the proxy.
fn windows_env(on: bool, h: &Path, state: &Value) {
    if os() != "windows" {
        return;
    }
    let nc = h.join("node-ca.pem").to_string_lossy().to_string();
    let q = |s: &str| format!("'{}'", s.replace('\'', "''"));
    let script: Vec<String> = WIN_ENV_VARS
        .iter()
        .map(|v| {
            let val = if on {
                q(&if *v == "HTTPS_PROXY" { proxy_url() } else { nc.clone() })
            } else {
                match state["orig_env"][*v].as_str().filter(|s| !s.is_empty()) {
                    Some(orig) => q(orig),
                    None => "$null".into(),
                }
            };
            format!("[Environment]::SetEnvironmentVariable('{v}', {val}, 'User')")
        })
        .collect();
    run("powershell", &["-NoProfile", "-Command", &script.join("; ")]);
}

/// What to paste into a terminal that was open before uninstall: no program
/// can change the variables of a shell that is already running.
fn unset_hint(state: &Value) -> String {
    let orig = |v: &str| state["orig_env"][v].as_str().filter(|s| !s.is_empty()).map(str::to_string);
    if os() == "windows" {
        let mut cmds = vec![];
        for v in WIN_ENV_VARS {
            match orig(v) {
                Some(o) => cmds.push(format!("$env:{v}='{}'", o.replace('\'', "''"))),
                None => cmds.push(format!("Remove-Item Env:{v} -ErrorAction SilentlyContinue")),
            }
        }
        format!("PowerShell: {}", cmds.join("; "))
    } else {
        let mut s = "unset HTTPS_PROXY https_proxy NODE_EXTRA_CA_CERTS CODEX_CA_CERTIFICATE".to_string();
        if let Some(p) = orig("HTTPS_PROXY") {
            s.push_str(&format!("; export HTTPS_PROXY='{p}' https_proxy='{p}'"));
        }
        if let Some(n) = orig("NODE_EXTRA_CA_CERTS") {
            s.push_str(&format!("; export NODE_EXTRA_CA_CERTS='{n}'"));
        }
        s
    }
}

// ---------- background service ----------

/// The installed copy of the binary (the command is `aig`).
fn bin_path(h: &Path) -> PathBuf {
    h.join("bin").join(if os() == "windows" { "aig.exe" } else { "aig" })
}

fn service_install(h: &Path, state: &mut Value) -> (bool, String) {
    let bin = bin_path(h);
    let bin_s = bin.to_string_lossy().to_string();
    let log = h.join("aiguard.log").to_string_lossy().to_string();
    let hs = h.to_string_lossy().to_string();
    match os() {
        "macos" => {
            let plist = user_home().join("Library/LaunchAgents/uz.aiguard.plist");
            let _ = fs::create_dir_all(plist.parent().unwrap());
            let body = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>uz.aiguard</string>
  <key>ProgramArguments</key><array><string>{bin_s}</string><string>run</string></array>
  <key>EnvironmentVariables</key><dict><key>GUARD_HOME</key><string>{hs}</string></dict>
  <key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>{log}</string><key>StandardOutPath</key><string>{log}</string>
</dict></plist>
"#
            );
            let _ = fs::write(&plist, body);
            // unload first: `load` on an already-loaded agent does nothing,
            // which would keep a daemon holding the previous CA key.
            run("launchctl", &["unload", &plist.to_string_lossy()]);
            let r = run("launchctl", &["load", "-w", &plist.to_string_lossy()]);
            state["service"] = json!("launchd");
            (r.0, "launchd agent uz.aiguard (starts at login)".into())
        }
        "windows" => {
            let tr = format!("\"{bin_s}\" run");
            let r = run("schtasks", &["/Create", "/SC", "ONLOGON", "/TN", "aiguard", "/TR", &tr, "/F"]);
            if r.0 {
                run("schtasks", &["/Run", "/TN", "aiguard"]);
                state["service"] = json!("schtasks");
                return (true, "scheduled task 'aiguard' (starts at logon)".into());
            }
            spawn_detached(h, &bin, state)
        }
        _ => {
            if have("systemctl") && run("systemctl", &["--user", "show-environment"]).0 {
                let unit = user_home().join(".config/systemd/user/aiguard.service");
                let _ = fs::create_dir_all(unit.parent().unwrap());
                let body = format!(
                    "[Unit]\nDescription=aiguard AI DLP proxy\n\n[Service]\nExecStart={bin_s} run\nEnvironment=GUARD_HOME={hs}\nRestart=on-failure\n\n[Install]\nWantedBy=default.target\n"
                );
                let _ = fs::write(&unit, body);
                run("systemctl", &["--user", "daemon-reload"]);
                run("systemctl", &["--user", "daemon-reload"]);
                run("systemctl", &["--user", "enable", "aiguard"]);
                let r = run("systemctl", &["--user", "restart", "aiguard"]);
                if r.0 {
                    state["service"] = json!("systemd-user");
                    return (true, "systemd user service (starts at login)".into());
                }
            }
            spawn_detached(h, &bin, state)
        }
    }
}

/// No service manager available: start in the background and remember the pid.
fn spawn_detached(h: &Path, bin: &Path, state: &mut Value) -> (bool, String) {
    let log = fs::OpenOptions::new().create(true).append(true).open(h.join("aiguard.log"));
    let (out, err) = match log.and_then(|f| Ok((f.try_clone()?, f))) {
        Ok((a, b)) => (Stdio::from(a), Stdio::from(b)),
        Err(_) => (Stdio::null(), Stdio::null()),
    };
    match Command::new(bin).arg("run").env("GUARD_HOME", h).stdin(Stdio::null()).stdout(out).stderr(err).spawn() {
        Ok(c) => {
            let _ = fs::write(h.join("aiguard.pid"), c.id().to_string());
            state["service"] = json!("pidfile");
            (true, format!("background process pid {} (no service manager: will not auto-start after reboot)", c.id()))
        }
        Err(e) => (false, e.to_string()),
    }
}

/// Stop a running aig daemon, independent of state.json (which may be
/// missing or stale). The service definition is left in place.
fn service_stop() {
    match os() {
        "macos" => {
            let plist = user_home().join("Library/LaunchAgents/uz.aiguard.plist");
            if plist.exists() {
                run("launchctl", &["unload", &plist.to_string_lossy()]);
            }
        }
        "windows" => {
            run("schtasks", &["/End", "/TN", "aiguard"]);
            run("taskkill", &["/IM", "aig.exe", "/F"]);
            run("taskkill", &["/IM", "aiguard.exe", "/F"]);
        }
        _ => {
            run("systemctl", &["--user", "stop", "aiguard"]);
        }
    }
    // A daemon started by hand or by the fallback spawner: stop by pid.
    if let Some(pid) = daemon_status().and_then(|v| v["pid"].as_u64()) {
        let p = pid.to_string();
        if os() == "windows" { run("taskkill", &["/PID", &p, "/F"]); } else { run("kill", &[&p]); }
    }
    std::thread::sleep(Duration::from_millis(300));
}

fn service_remove(h: &Path, state: &Value) {
    match state["service"].as_str().unwrap_or("") {
        "launchd" => {
            let plist = user_home().join("Library/LaunchAgents/uz.aiguard.plist");
            run("launchctl", &["unload", "-w", &plist.to_string_lossy()]);
            let _ = fs::remove_file(plist);
        }
        "schtasks" => {
            run("schtasks", &["/End", "/TN", "aiguard"]);
            run("schtasks", &["/Delete", "/TN", "aiguard", "/F"]);
            run("taskkill", &["/IM", "aig.exe", "/F"]);
            run("taskkill", &["/IM", "aiguard.exe", "/F"]); // before the rename
        }
        "systemd-user" => {
            run("systemctl", &["--user", "disable", "--now", "aiguard"]);
            let _ = fs::remove_file(user_home().join(".config/systemd/user/aiguard.service"));
            run("systemctl", &["--user", "daemon-reload"]);
        }
        _ => {
            if let Ok(pid) = fs::read_to_string(h.join("aiguard.pid")) {
                let pid = pid.trim();
                if os() == "windows" {
                    run("taskkill", &["/PID", pid, "/F"]);
                } else {
                    run("kill", &[pid]);
                }
            }
        }
    }
}

// ---------- commands ----------

pub fn install() -> Result<(), BoxErr> {
    let h = home();
    println!("aig install -> {}", h.display());
    fs::create_dir_all(h.join("bin"))?;
    let mut state = load_state(&h);

    // 1. Our own copy of the binary, so the service path never changes.
    let me = std::env::current_exe()?;
    let bin = bin_path(&h);
    // Stop whatever aig daemon runs now, whatever installed it: it holds the
    // old CA key in memory, and the CA is replaced below.
    service_stop();
    if me != bin {
        let _ = fs::copy(&me, &bin);
    }
    // Versions before the rename installed the binary as `aiguard`.
    let _ = fs::remove_file(h.join("bin").join(if os() == "windows" { "aiguard.exe" } else { "aiguard" }));
    step(bin.exists(), "binary", &bin.to_string_lossy());

    // 2. HMAC key: stable mask tags across restarts.
    let key = h.join("key");
    if !key.exists() {
        let k: [u8; 32] = rand::random();
        fs::write(&key, hex::encode(k))?;
        chmod600(&key);
    }

    // 3. The CA, valid only for AI domains. An upgrade keeps the existing one
    //    (no new keychain prompt) unless the AI host list changed, it is close
    //    to expiry, or `--new-ca` asks for a fresh one.
    let reuse = !std::env::args().any(|a| a == "--new-ca") && ca_reusable(&h);
    if !reuse {
        let _ = untrust_ca();
        let _ = fs::remove_file(h.join("ca.pem"));
        let _ = fs::remove_file(h.join("ca.key"));
    }
    let m = crate::mitm::load_or_create(&h)?;
    let n = ca_constraint_count(&m.ca_path).unwrap_or(0);
    let what = if reuse { "CA kept" } else { "CA created" };
    step(n > 0, what, &format!("valid only for {n} AI domains (name constraints); key is chmod 600"));

    // 4. Keep the user's existing setup working: their proxy becomes our upstream,
    //    their extra Node CA stays trusted next to ours.
    let own = proxy_url();
    let prev_proxy = std::env::var("HTTPS_PROXY").or_else(|_| std::env::var("https_proxy")).unwrap_or_default();
    if !prev_proxy.is_empty() && prev_proxy != own {
        fs::write(h.join("upstream_proxy"), &prev_proxy)?;
        step(true, "upstream proxy", &format!("{prev_proxy} (yours, kept as aiguard's upstream)"));
    }
    let orig_node_ca = std::env::var("NODE_EXTRA_CA_CERTS").ok().filter(|p| !p.starts_with(&*h.to_string_lossy())).unwrap_or_default();
    if state.get("orig_env").is_none() {
        let codex = std::env::var("CODEX_CA_CERTIFICATE").ok().filter(|p| !p.starts_with(&*h.to_string_lossy())).unwrap_or_default();
        let proxy = if prev_proxy == own { String::new() } else { prev_proxy.clone() };
        state["orig_env"] = json!({"HTTPS_PROXY": proxy, "NODE_EXTRA_CA_CERTS": orig_node_ca, "CODEX_CA_CERTIFICATE": codex});
    }
    let mut bundle = fs::read_to_string(&m.ca_path)?;
    if !orig_node_ca.is_empty() {
        if let Ok(extra) = fs::read_to_string(&orig_node_ca) {
            bundle.push('\n');
            bundle.push_str(&extra);
        }
    }
    fs::write(h.join("node-ca.pem"), bundle)?;

    // 5. OS trust store (browsers, desktop apps). A kept CA that is already
    //    trusted is left as it is.
    let (ok, d) = if reuse && ca_trusted() == Some(true) { (true, "already trusted".into()) } else { trust_ca(&m.ca_path) };
    step(ok, "CA trusted by the OS", &d);

    // 6. CLI routing.
    if os() == "windows" {
        windows_path(true, &h);
        step(true, "CLI routing", "user environment variables + `aig` on your PATH (new terminals)");
    } else {
        write_env_sh(&h, &orig_node_ca)?;
        let files = add_rc_lines(&h);
        step(!files.is_empty(), "CLI routing", &format!("env.sh sourced from {}", files.join(", ")));
    }
    save_state(&h, &state);

    // 7. Background service.
    let (ok, d) = service_install(&h, &mut state);
    step(ok, "background service", &d);
    save_state(&h, &state);
    std::thread::sleep(Duration::from_millis(700));

    // 8. Turn it on.
    enable_inner(&h, &mut state, true);
    save_state(&h, &state);

    let running = crate::procs::running_ai_tools();
    if !running.is_empty() {
        println!("\n[warn] These AI tools were started before install, so they are NOT masked until restarted:");
        for (pid, name) in &running {
            println!("         {name} (pid {pid})");
        }
        println!("       Quit them, open a new terminal, and start them again (restart VS Code for its extension).");
    }

    println!("\nDone. Open a new terminal (or run: . {}/env.sh), then `aig status`.", h.display());
    Ok(())
}

fn enable_inner(h: &Path, state: &mut Value, quiet_header: bool) {
    if !quiet_header {
        println!("aig enable");
    }
    let _ = fs::remove_file(h.join("disabled"));
    windows_env(true, h, state);
    let (ok, d) = set_system_proxy(state);
    // Trust but verify: some systems accept the command but do not keep it.
    let really = system_proxy_on();
    let (ok, d) = match really {
        Some(true) => (ok, d),
        Some(false) => (false, format!("{d} did not stick; set {} as the PAC URL in your browser or desktop proxy settings", pac_url())),
        None => (false, d),
    };
    step(ok, "browsers routed through PAC", &d);
    let running = daemon_status().is_some();
    step(running, "daemon", if running { "running, masking AI traffic" } else { "not running: run `aig install` again or `aig run`" });
}

pub fn enable() -> Result<(), BoxErr> {
    let h = home();
    if !h.join("ca.pem").exists() {
        return Err("not installed: run `aig install` first".into());
    }
    let mut state = load_state(&h);
    enable_inner(&h, &mut state, false);
    save_state(&h, &state);
    if os() != "windows" {
        println!("\nNew terminals are routed. In this one: . {}/env.sh", h.display());
    }
    Ok(())
}

pub fn disable() -> Result<(), BoxErr> {
    let h = home();
    println!("aig disable");
    fs::write(h.join("disabled"), "")?;
    let state = load_state(&h);
    windows_env(false, &h, &state);
    let (ok, d) = unset_system_proxy(&state);
    step(ok, "browser proxy", &d);
    step(true, "daemon", "keeps running in pass-through mode (nothing decrypted), so open terminals keep working");
    if os() != "windows" {
        println!("\nNew terminals go direct. In this one: . {}/env.sh", h.display());
    }
    Ok(())
}

pub fn uninstall() -> Result<(), BoxErr> {
    let h = home();
    println!("aig uninstall");
    let state = load_state(&h);
    if h.exists() {
        let _ = fs::write(h.join("disabled"), "");
    }
    let (ok, d) = unset_system_proxy(&state);
    step(ok, "browser proxy restored", &d);
    windows_env(false, &h, &state);
    windows_path(false, &h);
    service_remove(&h, &state);
    step(true, "background service removed", state["service"].as_str().unwrap_or("none"));
    let (ok, d) = untrust_ca();
    step(ok, "CA removed from the OS trust store", &d);
    let n = remove_rc_lines();
    step(true, "shell rc lines removed", &format!("{n} file(s)"));
    let _ = fs::remove_dir_all(&h);
    step(!h.exists(), "deleted", &format!("{} (CA key included)", h.display()));

    let running = crate::procs::running_ai_tools();
    if !running.is_empty() {
        println!("\n[warn] These AI tools still point at aiguard and will fail to connect until restarted:");
        for (pid, name) in &running {
            println!("         {name} (pid {pid})");
        }
    }
    if os() == "windows" {
        println!("\nNew windows are clean. Close open terminals and VS Code, or in each one run:\n  {}", unset_hint(&state));
    } else {
        println!("\nNew terminals are clean, and terminals opened after this version's install clean themselves at the next prompt.\nOlder open terminals: close them, or run:\n  {}", unset_hint(&state));
    }
    if os() != "windows" {
        println!("\nOpen terminals still have the old variables until you close them, or run:\n  unset HTTPS_PROXY https_proxy NODE_EXTRA_CA_CERTS CODEX_CA_CERTIFICATE");
    }
    Ok(())
}

// ---------- status view ----------

struct Ui {
    color: bool,
}
impl Ui {
    fn new() -> Self {
        use std::io::IsTerminal;
        let color = std::env::var_os("NO_COLOR").is_none() && (std::io::stdout().is_terminal() || std::env::var_os("FORCE_COLOR").is_some());
        Ui { color }
    }
    fn c(&self, code: &str, s: &str) -> String {
        if self.color { format!("\x1b[{code}m{s}\x1b[0m") } else { s.to_string() }
    }
    fn dot(&self, level: u8) -> String {
        self.c(["32", "33", "31"][level.min(2) as usize], "●")
    }
    fn row(&self, label: &str, level: u8, text: &str) {
        println!("  {} {:<10} {}", self.dot(level), label, text);
    }
    fn rule(&self) {
        println!("{}", self.c("2", &"─".repeat(64)));
    }
    fn bar(&self, label: &str, n: u64, max: u64, width: usize) {
        let filled = if max == 0 { 0 } else { ((n as f64 / max as f64) * width as f64).round().max(1.0) as usize };
        let bar = format!("{}{}", "█".repeat(filled), " ".repeat(width - filled.min(width)));
        println!("    {:<20} {} {:>5}", label, self.c("36", &bar), n);
    }
}

fn ago(t: u64) -> String {
    let s = crate::stats::now().saturating_sub(t);
    match s {
        0..=59 => "just now".into(),
        60..=3599 => format!("{}m ago", s / 60),
        3600..=86399 => format!("{}h ago", s / 3600),
        _ => format!("{}d ago", s / 86400),
    }
}

fn friendly(t: &str) -> &str {
    match t {
        "SECRET" => "Secrets (key=value)",
        "CONN_PASSWORD" => "DB passwords",
        "ANTHROPIC_KEY" => "Anthropic API keys",
        "OPENAI_KEY" => "OpenAI API keys",
        "AWS_KEY" => "AWS keys",
        "GITHUB_TOKEN" => "GitHub tokens",
        "JWT" => "JWTs",
        "PRIVATE_KEY" => "Private keys",
        "EMAIL" => "Emails",
        "PHONE" => "Phones (+998)",
        "PINFL" => "PINFL",
        "PASSPORT" => "Passports",
        "CARD" => "Cards",
        "SSN" => "US SSN",
        "NINO" => "UK NI numbers",
        "PAN" => "India PAN",
        "AADHAAR" => "Aadhaar",
        "MYNUMBER" => "Japan My Number",
        "IIN" => "Kazakhstan IIN",
        "INN" => "Russia INN",
        "SNILS" => "Russia SNILS",
        "CPF" => "Brazil CPF",
        "TCKN" => "Turkey ID",
        "CN_ID" => "China ID",
        "RRN" => "Korea RRN",
        "IBAN" => "IBANs",
        "STRIPE_KEY" => "Stripe keys",
        "SLACK_TOKEN" => "Slack tokens",
        "GOOGLE_KEY" => "Google API keys",
        "SENDGRID_KEY" => "SendGrid keys",
        "NPM_TOKEN" => "npm tokens",
        "GITLAB_TOKEN" => "GitLab tokens",
        "RESEND_KEY" => "Resend keys",
        "ADDRESS" => "Addresses",
        other => other,
    }
}

/// `aig telemetry [allow|block]`
pub fn telemetry(arg: Option<&str>) -> Result<(), BoxErr> {
    match arg {
        Some("block") => crate::telemetry::set_blocking(true)?,
        Some("allow") => crate::telemetry::set_blocking(false)?,
        None => {}
        Some(other) => return Err(format!("unknown option {other:?}: use `aig telemetry allow` or `aig telemetry block`").into()),
    }
    if crate::telemetry::blocking() {
        println!("telemetry: blocked. AI apps' analytics and monitoring calls are dropped; chats and API calls are not affected.");
    } else {
        println!("telemetry: allowed. Analytics calls are scanned and masked like any request; ones the app compressed (unreadable) are dropped.");
    }
    Ok(())
}

pub async fn status() -> Result<(), BoxErr> {
    let ui = Ui::new();
    let h = home();
    let state = load_state(&h);
    let installed = h.join("ca.pem").exists();
    let enabled = !h.join("disabled").exists();
    let d = daemon_status();

    let (word, level) = match (installed, d.is_some(), enabled) {
        (false, _, _) => ("not installed", 2),
        (true, false, _) => ("daemon not running", 2),
        (true, true, false) => ("masking OFF (pass-through)", 1),
        (true, true, true) => ("masking ON", 0),
    };
    println!();
    let head = format!(" {}  {} {}", ui.c("1", "aiguard"), ui.dot(level), ui.c("1", word));
    let pad = 64usize.saturating_sub(12 + word.len() + 7);
    println!("{head}{}{}", " ".repeat(pad), ui.c("2", &format!("v{}", env!("CARGO_PKG_VERSION"))));
    ui.rule();
    if !installed {
        println!("  Run `aig install` to set up this machine.\n");
        return Ok(());
    }

    if let Some(n) = update_notice() {
        println!("  {}\n", ui.c("33", &n));
    }
    match &d {
        Some(_) => ui.row("Daemon", 0, &format!("running · {} · {}", listen(), state["service"].as_str().unwrap_or("?"))),
        None => ui.row("Daemon", 2, &format!("not running on {} · try `aig install` again", listen())),
    }
    match ca_constraint_count(&h.join("ca.pem")) {
        Some(n) => {
            let trusted = match ca_trusted() {
                Some(true) => "trusted by OS".to_string(),
                Some(false) => "NOT in OS store (browsers will warn)".to_string(),
                None => "CLIs only (no system store)".to_string(),
            };
            ui.row("CA", if ca_trusted() == Some(false) { 1 } else { 0 }, &format!("valid for {n} AI domains only · {trusted}"));
        }
        None => ui.row("CA", 2, "unconstrained CA: run `aig install` to replace it"),
    }
    match system_proxy_on() {
        Some(true) => ui.row("Browsers", if enabled { 0 } else { 1 }, "routed through PAC (AI domains only)"),
        Some(false) => ui.row("Browsers", 1, "not routed"),
        None => ui.row("Browsers", 1, &format!("no system proxy API · set {} in the browser", pac_url())),
    }
    let shell_proxy = std::env::var("HTTPS_PROXY").or_else(|_| std::env::var("https_proxy")).unwrap_or_default();
    if shell_proxy == proxy_url() {
        ui.row("Terminal", 0, "routed (Claude Code, Codex, Gemini CLI)");
    } else {
        ui.row("Terminal", 1, &format!("not routed · open a new terminal or `. {}/env.sh`", h.display()));
    }
    let np = std::env::var("NO_PROXY").or_else(|_| std::env::var("no_proxy")).unwrap_or_default();
    let bypassed: Vec<String> = ai_host_list().into_iter().filter(|a| np.split(',').any(|x| x.trim().trim_start_matches('.') == a)).collect();
    if !bypassed.is_empty() {
        ui.row("NO_PROXY", 2, &format!("bypasses aiguard for {}", bypassed.join(", ")));
    }
    if enabled {
        tools_rows(&ui);
    }
    let st_now: Value = fs::read_to_string(h.join("stats.json")).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_else(|| json!({}));
    let dropped = st_now["telemetry_dropped"].as_u64().unwrap_or(0);
    if crate::telemetry::blocking() {
        ui.row("Telemetry", 0, &format!("blocked: AI apps' analytics calls are dropped ({dropped} so far) · `aig telemetry allow`"));
    } else {
        ui.row("Telemetry", 0, &format!("allowed: scanned and masked; unreadable ones dropped ({dropped}) · `aig telemetry block`"));
    }
    if d.is_some() {
        let lc = live_check(&h).await;
        let lvl = if lc.contains("intercepted") { 0 } else { 1 };
        ui.row("Live", lvl, &lc);
    }

    // What was caught: counts only.
    ui.rule();
    let st: Value = fs::read_to_string(h.join("stats.json")).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_else(|| json!({}));
    let n = |k: &str| st[k].as_u64().unwrap_or(0);
    let since = st["since"].as_u64().map(ago).unwrap_or_else(|| "install".into());
    println!(
        "  {}  {}",
        ui.c("1", &format!("Caught since {since}")),
        ui.c("2", &format!(
            "{} scanned · {} masked · {} values · {} blocked{}",
            n("scanned"), n("masked_requests"), n("values"), n("blocked"),
            if n("unscanned") > 0 { format!(" · {} not scanned", n("unscanned")) } else { String::new() }
        ))
    );
    let sorted = |k: &str| {
        let mut v: Vec<(String, u64)> = st[k].as_object().map(|o| o.iter().map(|(a, b)| (a.clone(), b.as_u64().unwrap_or(0))).collect()).unwrap_or_default();
        v.sort_by(|a, b| b.1.cmp(&a.1));
        v
    };
    let types = sorted("by_type");
    if types.is_empty() {
        println!("\n    Nothing caught yet. Masked values show up here as counts.");
    } else {
        println!();
        let max = types[0].1;
        for (t, c) in types.iter().take(8) {
            ui.bar(friendly(t), *c, max, 26);
        }
        let hosts = sorted("by_host");
        if !hosts.is_empty() {
            println!("\n  {}", ui.c("1", "By AI service"));
            let max = hosts[0].1;
            for (hst, c) in hosts.iter().take(5) {
                ui.bar(hst, *c, max, 26);
            }
        }
    }
    if let Some(recent) = st["recent"].as_array().filter(|a| !a.is_empty()) {
        println!("\n  {}", ui.c("1", "Recent"));
        for e in recent.iter().take(5) {
            let when = e["t"].as_u64().map(ago).unwrap_or_default();
            let host = e["host"].as_str().unwrap_or("?");
            let what = if let Some(b) = e["blocked"].as_str() {
                ui.c("31", &format!("blocked: {b}"))
            } else if let Some(f) = e["unscanned"].as_str() {
                ui.c("33", &format!("not scanned: {f}"))
            } else {
                let mut items: Vec<(String, u64)> = e["types"].as_object().map(|o| o.iter().map(|(k, v)| (k.clone(), v.as_u64().unwrap_or(0))).collect()).unwrap_or_default();
                items.sort_by(|a, b| b.1.cmp(&a.1));
                let mut types = items.iter().take(3).map(|(k, v)| format!("{k} {v}")).collect::<Vec<_>>().join(" · ");
                if items.len() > 3 {
                    types.push_str(&format!(" +{} more", items.len() - 3));
                }
                format!("{} masked  {}", e["n"].as_u64().unwrap_or(0), ui.c("2", &types))
            };
            println!("    {:<9} {:<20} {}", when, host, what);
        }
    }
    ui.rule();
    println!("  {}\n", ui.c("2", "Counts only: values are never stored.  Reset: aig stats reset"));
    Ok(())
}

/// One row per AI tool that talks to the AI service directly (started before
/// install, or from a shell without env.sh), plus a summary row.
fn tools_rows(ui: &Ui) {
    use crate::procs::Route;
    let Some(tools) = crate::procs::ai_tools(port()) else {
        ui.row("AI tools", 1, "can't inspect connections here (needs lsof or netstat)");
        return;
    };
    if tools.is_empty() {
        return;
    }
    for t in tools.iter().filter(|t| t.route == Route::Bypassing) {
        ui.row("AI tools", 2, &format!("{} (pid {}) goes direct, NOT masked · quit it and restart from a new terminal", t.name, t.pid));
    }
    let routed = tools.iter().filter(|t| t.route == Route::Routed).count();
    let idle = tools.iter().filter(|t| t.route == Route::Idle).count();
    let bypass = tools.len() - routed - idle;
    let mut parts = vec![format!("{routed} routed")];
    if idle > 0 {
        parts.push(format!("{idle} idle (no connection yet, can't tell)"));
    }
    if bypass > 0 {
        parts.push(format!("{bypass} bypassing"));
    }
    let lvl = if bypass > 0 { 2 } else if idle > 0 { 1 } else { 0 };
    ui.row("AI tools", lvl, &format!("{} running: {}", tools.len(), parts.join(" · ")));
}

/// CONNECT api.anthropic.com through the daemon; trust ONLY our CA.
/// Handshake succeeds -> the daemon is intercepting with our CA.
async fn live_check(h: &Path) -> String {
    use rustls::pki_types::{CertificateDer, ServerName};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let r: Result<bool, BoxErr> = async {
        let mut s = tokio::net::TcpStream::connect(listen()).await?;
        s.write_all(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n").await?;
        let mut b = [0u8; 256];
        let n = s.read(&mut b).await?;
        if !String::from_utf8_lossy(&b[..n]).contains(" 200") {
            return Err("CONNECT refused".into());
        }
        let pem = fs::read(h.join("ca.pem"))?;
        let (_, p) = x509_parser::pem::parse_x509_pem(&pem).map_err(|e| e.to_string())?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(p.contents.clone()))?;
        let cfg = rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
        let name = ServerName::try_from("api.anthropic.com")?;
        let ok = tokio::time::timeout(Duration::from_secs(5), tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg)).connect(name, s))
            .await
            .map(|r| r.is_ok())
            .unwrap_or(false);
        Ok(ok)
    }
    .await;
    match r {
        Ok(true) => "api.anthropic.com is intercepted with the aiguard CA (masking active)".into(),
        Ok(false) => "api.anthropic.com is passed through untouched (not decrypted)".into(),
        Err(e) => format!("could not check: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("aig-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn an_upgrade_keeps_a_ca_that_still_fits() {
        let d = tmp("ca-keep");
        crate::mitm::load_or_create(&d).unwrap();
        assert!(ca_reusable(&d), "fresh CA for the current host list is kept");
        fs::remove_file(d.join("ca.key")).unwrap();
        assert!(!ca_reusable(&d), "no key, no reuse");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_ca_for_another_host_list_is_replaced() {
        use rcgen::{BasicConstraints, CertificateParams, GeneralSubtree, IsCa, KeyPair, NameConstraints};
        let d = tmp("ca-old");
        fs::create_dir_all(&d).unwrap();
        // like a CA from before a host was added (v0.7.0: no Gemini WebChannel host)
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        p.name_constraints = Some(NameConstraints {
            permitted_subtrees: ai_host_list().into_iter().skip(1).map(GeneralSubtree::DnsName).collect(),
            excluded_subtrees: vec![],
        });
        let key = KeyPair::generate().unwrap();
        fs::write(d.join("ca.pem"), p.self_signed(&key).unwrap().pem()).unwrap();
        fs::write(d.join("ca.key"), key.serialize_pem()).unwrap();
        assert!(!ca_reusable(&d));
        let _ = fs::remove_dir_all(&d);
    }
}
