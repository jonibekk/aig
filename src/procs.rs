//! Which running AI tools actually go through aiguard?
//!
//! A tool reads HTTPS_PROXY once, when it starts. One started from a shell that
//! was open before `install` talks to the AI service directly and nothing is
//! masked, while `status` (run from a new terminal) looks all green. This finds
//! those tools by looking at their open TCP connections:
//!
//!   connected to 127.0.0.1:<port>             -> Routed
//!   direct :443 connections, none to us       -> Bypassing (restart it)
//!   no connections right now                  -> Idle (can't tell yet)
//!
//! Sources: `ps` + `lsof` (macOS/Linux), `tasklist` + `netstat -ano` (Windows).

use std::collections::HashMap;
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Routed,
    Bypassing,
    Idle,
}

#[derive(Debug, Clone)]
pub struct AiProc {
    pub pid: u32,
    pub name: &'static str,
    pub route: Route,
}

fn out(cmd: &str, args: &[&str]) -> Option<String> {
    let o = Command::new(cmd).args(args).output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).into_owned())
}

fn basename(s: &str) -> &str {
    s.rsplit(['/', '\\']).next().unwrap_or(s)
}

/// Name an AI CLI from its command line, or None. Claude Code's own helper
/// processes (daemon, pty hosts, browser bridge) are skipped: they are not
/// the sessions that send prompts.
pub fn classify(cmdline: &str) -> Option<&'static str> {
    let mut parts = cmdline.split_whitespace();
    let exe = basename(parts.next()?).trim_end_matches(".exe").to_ascii_lowercase();
    let arg1 = parts.next().map(|a| basename(a).to_ascii_lowercase()).unwrap_or_default();
    const HELPERS: &[&str] = &["daemon", "bg-pty-host", "bg-spare", "--chrome-native-host", "mcp"];
    if exe == "claude" {
        // The desktop app (Claude.app) follows the system proxy, not HTTPS_PROXY.
        if HELPERS.contains(&arg1.as_str()) || cmdline.contains(".app/Contents/MacOS/") {
            return None;
        }
        return Some(if cmdline.contains("anthropic.claude-code") { "Claude Code (VS Code)" } else { "Claude Code" });
    }
    if exe == "codex" {
        return Some("Codex");
    }
    if exe == "gemini" || (exe == "node" && arg1 == "gemini") {
        return Some("Gemini CLI");
    }
    None
}

/// pid -> name, for every running AI CLI except this process.
fn find() -> HashMap<u32, &'static str> {
    let me = std::process::id();
    let mut m = HashMap::new();
    if cfg!(windows) {
        // Image names only; Gemini CLI runs as node.exe and can't be told apart here.
        for line in out("tasklist", &["/FO", "CSV", "/NH"]).unwrap_or_default().lines() {
            let cols: Vec<&str> = line.split("\",\"").map(|c| c.trim_matches('"')).collect();
            if let (Some(img), Some(pid)) = (cols.first(), cols.get(1).and_then(|p| p.parse::<u32>().ok())) {
                if let Some(n) = classify(img) {
                    if pid != me {
                        m.insert(pid, n);
                    }
                }
            }
        }
    } else {
        for line in out("ps", &["-axo", "pid=,command="]).unwrap_or_default().lines() {
            let line = line.trim_start();
            let (pid, cmd) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
            if let (Ok(pid), Some(n)) = (pid.parse::<u32>(), classify(cmd.trim())) {
                if pid != me {
                    m.insert(pid, n);
                }
            }
        }
    }
    m
}

/// (pid, remote address) for established TCP connections of the given pids.
fn connections(pids: &[u32]) -> Option<Vec<(u32, String)>> {
    let mut v = Vec::new();
    if cfg!(windows) {
        // "  TCP    127.0.0.1:54805    127.0.0.1:8788    ESTABLISHED    1234"
        for line in out("netstat", &["-ano", "-p", "TCP"])?.lines() {
            let c: Vec<&str> = line.split_whitespace().collect();
            if c.len() == 5 && c[3] == "ESTABLISHED" {
                if let Ok(pid) = c[4].parse::<u32>() {
                    if pids.contains(&pid) {
                        v.push((pid, c[2].to_string()));
                    }
                }
            }
        }
    } else {
        let list = pids.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
        // lsof exits 1 when some pids have no matching files: read stdout anyway.
        let o = Command::new("lsof").args(["-nP", "-a", "-iTCP", "-sTCP:ESTABLISHED", "-p", &list]).output().ok()?;
        for line in String::from_utf8_lossy(&o.stdout).lines().skip(1) {
            let c: Vec<&str> = line.split_whitespace().collect();
            let pid = c.get(1).and_then(|p| p.parse::<u32>().ok());
            let remote = c.iter().find_map(|t| t.split_once("->").map(|(_, r)| r.to_string()));
            if let (Some(pid), Some(r)) = (pid, remote) {
                v.push((pid, r));
            }
        }
    }
    Some(v)
}

/// Verdict for one process from its remote addresses.
pub fn route_of(remotes: &[&str], port: u16) -> Route {
    let ours = format!(":{port}");
    let local = |r: &str| r.starts_with("127.0.0.1:") || r.starts_with("[::1]:") || r.starts_with("localhost:");
    if remotes.iter().any(|r| local(r) && r.ends_with(&ours)) {
        Route::Routed
    } else if remotes.iter().any(|r| !local(r) && r.ends_with(":443")) {
        Route::Bypassing
    } else {
        Route::Idle
    }
}

/// Running AI CLIs and whether each goes through aiguard. None = couldn't
/// inspect connections on this machine (no lsof/netstat).
pub fn ai_tools(port: u16) -> Option<Vec<AiProc>> {
    let found = find();
    if found.is_empty() {
        return Some(vec![]);
    }
    let pids: Vec<u32> = found.keys().copied().collect();
    let conns = connections(&pids)?;
    let mut v: Vec<AiProc> = found
        .into_iter()
        .map(|(pid, name)| {
            let remotes: Vec<&str> = conns.iter().filter(|(p, _)| *p == pid).map(|(_, r)| r.as_str()).collect();
            AiProc { pid, name, route: route_of(&remotes, port) }
        })
        .collect();
    v.sort_by_key(|p| p.pid);
    Some(v)
}

/// Running AI CLIs by pid, connections not inspected (for `install`: every
/// tool already running started before install, so none of them is routed).
pub fn running_ai_tools() -> Vec<(u32, &'static str)> {
    let mut v: Vec<(u32, &'static str)> = find().into_iter().collect();
    v.sort();
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_tools_and_skips_helpers() {
        assert_eq!(classify("claude"), Some("Claude Code"));
        assert_eq!(classify("/Users/x/.local/bin/claude --resume"), Some("Claude Code"));
        assert_eq!(
            classify("/Users/x/.vscode/extensions/anthropic.claude-code-2.1.319-darwin-arm64/resources/native-binary/claude"),
            Some("Claude Code (VS Code)")
        );
        assert_eq!(classify("claude.exe"), Some("Claude Code"));
        assert_eq!(classify("/Users/x/.local/bin/claude daemon run --origin transient"), None);
        assert_eq!(classify("claude bg-pty-host --bg-pty-host /tmp/x"), None);
        assert_eq!(classify("/Users/x/.local/bin/claude --chrome-native-host"), None);
        assert_eq!(classify("/opt/homebrew/bin/codex"), Some("Codex"));
        assert_eq!(classify("node /usr/local/bin/gemini"), Some("Gemini CLI"));
        assert_eq!(classify("/usr/bin/zsh"), None);
        assert_eq!(classify("/Applications/Claude.app/Contents/MacOS/Claude"), None);
    }

    #[test]
    fn verdicts() {
        assert_eq!(route_of(&["127.0.0.1:8788", "160.79.104.10:443"], 8788), Route::Routed);
        assert_eq!(route_of(&["160.79.104.10:443", "35.190.46.17:443"], 8788), Route::Bypassing);
        assert_eq!(route_of(&["127.0.0.1:57382"], 8788), Route::Idle);
        assert_eq!(route_of(&[], 8788), Route::Idle);
    }
}
