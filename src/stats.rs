use crate::guard::Stats;
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const RECENT: usize = 8;

// Current time as Unix seconds, for timestamps
pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[derive(Default)]
struct Data {
    since: u64,
    scanned: u64,
    masked_requests: u64,
    values: u64,
    blocked: u64,
    unscanned: u64,
    telemetry_dropped: u64,
    by_type: BTreeMap<String, u64>,
    by_host: BTreeMap<String, u64>,
    recent: VecDeque<Value>,
}

pub struct Recorder {
    path: Option<PathBuf>,
    d: Mutex<Data>,
}

impl Recorder {
    // Load saved counters from disk, or start empty
    pub fn load(path: Option<PathBuf>) -> Self {
        let mut d = Data { since: now(), ..Default::default() };
        if let Some(v) = path.as_ref().and_then(|p| std::fs::read_to_string(p).ok()).and_then(|s| serde_json::from_str::<Value>(&s).ok()) {
            let n = |k: &str| v[k].as_u64().unwrap_or(0);
            let map = |k: &str| v[k].as_object().map(|o| o.iter().map(|(a, b)| (a.clone(), b.as_u64().unwrap_or(0))).collect()).unwrap_or_default();
            d = Data {
                since: v["since"].as_u64().unwrap_or(d.since),
                scanned: n("scanned"),
                masked_requests: n("masked_requests"),
                values: n("values"),
                blocked: n("blocked"),
                unscanned: n("unscanned"),
                telemetry_dropped: n("telemetry_dropped"),
                by_type: map("by_type"),
                by_host: map("by_host"),
                recent: v["recent"].as_array().map(|a| a.iter().cloned().collect()).unwrap_or_default(),
            };
        }
        Recorder { path, d: Mutex::new(d) }
    }

    // Write the counters to the stats file
    fn save(&self, d: &Data) {
        if let Some(p) = &self.path {
            let v = json!({
                "since": d.since, "scanned": d.scanned, "masked_requests": d.masked_requests,
                "values": d.values, "blocked": d.blocked, "unscanned": d.unscanned, "telemetry_dropped": d.telemetry_dropped,
                "by_type": d.by_type, "by_host": d.by_host, "recent": d.recent,
            });
            let tmp = p.with_extension("json.tmp");
            if std::fs::write(&tmp, v.to_string()).is_ok() {
                let _ = std::fs::rename(&tmp, p);
            }
        }
    }

    // Count one scanned request by type and host
    pub fn record(&self, host: &str, stats: &Stats) {
        let mut d = self.d.lock().unwrap();
        d.scanned += 1;
        let total: usize = stats.values().sum();
        if total > 0 {
            d.masked_requests += 1;
            d.values += total as u64;
            for (k, v) in stats {
                *d.by_type.entry(k.to_string()).or_default() += *v as u64;
            }
            *d.by_host.entry(host.to_string()).or_default() += total as u64;
            d.recent.push_front(json!({"t": now(), "host": host, "n": total, "types": stats}));
            d.recent.truncate(RECENT);
        }
        self.save(&d);
    }

    // Count one blocked request and its reason
    pub fn record_block(&self, host: &str, reason: &str) {
        let mut d = self.d.lock().unwrap();
        d.blocked += 1;
        d.recent.push_front(json!({"t": now(), "host": host, "blocked": reason}));
        d.recent.truncate(RECENT);
        self.save(&d);
    }
}

impl Recorder {
    // Count one dropped analytics call, routine not alert
    pub fn record_telemetry_dropped(&self) {
        let mut d = self.d.lock().unwrap();
        d.telemetry_dropped += 1;
        self.save(&d);
    }

    // Count a request body we could not read
    pub fn record_unscanned(&self, host: &str, format: &str) {
        let mut d = self.d.lock().unwrap();
        d.unscanned += 1;
        d.recent.push_front(json!({"t": now(), "host": host, "unscanned": format}));
        d.recent.truncate(RECENT);
        self.save(&d);
    }
}

// Clear all counters in the stats file
pub fn reset(path: &std::path::Path) {
    let _ = std::fs::remove_file(path);
}
