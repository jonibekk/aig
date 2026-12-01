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

// Whether a host and path is analytics
pub fn is_telemetry(host: &str, path: &str) -> bool {
    let path = path.to_ascii_lowercase();
    ENDPOINTS.iter().any(|(h, p)| (h.is_empty() || host == *h || host.ends_with(&format!(".{h}"))) && path.contains(p))
}

// Path of the file that turns blocking on
fn flag() -> std::path::PathBuf {
    crate::sdk::home().join("telemetry-blocked")
}

// Whether analytics calls are blocked right now
pub fn blocking() -> bool {
    flag().exists()
}

// Turn blocking of analytics calls on or off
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

    // Test: analytics paths match, chat paths do not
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
