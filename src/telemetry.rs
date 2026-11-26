//! Analytics and monitoring calls that AI apps make in the background.
//!
//! Two explicit modes, chosen with `aig telemetry allow|block`:
//!   allow (default)  scanned and masked like any request; one the app
//!                    compressed itself (unreadable) is dropped, not sent
//!   block            all of them are dropped, only real traffic gets through
//!
//! Dropped calls get 204 No Content, so the app treats them as delivered and
//! doesn't retry. They are counted apart from real blocks in `aig status`.

/// Path fragments of known analytics endpoints, per host suffix ("" = any AI host).
const ENDPOINTS: &[(&str, &str)] = &[
    ("claude.ai", "/api/v2/rum"),
    ("claude.ai", "/api/frame/telemetry"),
    ("claude.ai", "/api/frame/track"),
    ("chatgpt.com", "/ces/"),
    ("chatgpt.com", "/v1/rgstr"),
    ("chatgpt.com", "/v1/sdk_exception"),
    ("", "/event_logging/"),
    ("", "/telemetry"),
    ("", "/rum"),
];

pub fn is_telemetry(host: &str, path: &str) -> bool {
    let path = path.to_ascii_lowercase();
    ENDPOINTS.iter().any(|(h, p)| (h.is_empty() || host == *h || host.ends_with(&format!(".{h}"))) && path.contains(p))
}

fn flag() -> std::path::PathBuf {
    crate::sdk::home().join("telemetry-blocked")
}

/// True in block mode. A file check, made only for telemetry paths.
pub fn blocking() -> bool {
    flag().exists()
}

pub fn set_blocking(on: bool) -> std::io::Result<()> {
    if on {
        std::fs::write(flag(), "")
    } else {
        match std::fs::remove_file(flag()) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analytics_yes_chats_no() {
        for (h, p) in [
            ("claude.ai", "/api/v2/rum"),
            ("claude.ai", "/api/event_logging/v2/batch"),
            ("chatgpt.com", "/ces/v1/rgstr"),
            ("ab.chatgpt.com", "/v1/sdk_exception"),
            ("api.anthropic.com", "/api/event_logging/batch"),
        ] {
            assert!(is_telemetry(h, p), "{h}{p}");
        }
        for (h, p) in [
            ("claude.ai", "/claudeai-rpc/anthropic.bard.api.v1alpha.ConversationService/PerformAction"),
            ("chatgpt.com", "/backend-api/f/conversation"),
            ("api.anthropic.com", "/v1/messages"),
            ("gemini.google.com", "/_/BardChatUi/data/batchexecute"),
        ] {
            assert!(!is_telemetry(h, p), "{h}{p}");
        }
    }
}
