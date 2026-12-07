//! A dedicated logger thread.
//!
//! Proxy connections run across concurrent async tasks, so writing directly to
//! stdout or a file from each task would race and interleave output. Instead,
//! each task pushes an [`Entry`] onto a single channel, and one logger thread
//! drains it and writes everything in order. This keeps connection tasks free
//! of blocking disk I/O under high concurrency.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Default interval between periodic Traffic Analytics Summaries when traffic is active.
pub const SUMMARY_INTERVAL: Duration = Duration::from_secs(60);

/// Number of top destination domains included in each Traffic Analytics Summary.
const TOP_DOMAINS_LIMIT: usize = 5;

/// A structured log record describing one proxied request.
///
/// Tracks timestamps, target hosts, ports, bytes transferred, status codes,
/// request duration, outcome classification, and whether the record is terminal.
#[derive(Clone, Debug)]
pub struct Entry {
    /// Milliseconds since the Unix epoch.
    pub timestamp_ms: u128,
    /// Local time string for human-readable logs.
    pub local_time: String,
    /// Client source address and port.
    pub client: String,
    /// Destination host from the Host header.
    pub host: String,
    /// Resolved destination port, such as 80 or 443.
    pub port: u16,
    /// Protocol used, either HTTP or TLS for CONNECT tunnels.
    pub protocol: &'static str,
    /// Inbound HTTP method, such as GET or POST.
    pub method: String,
    /// Request target path and query without the host.
    pub path: String,
    /// Bytes the client sent to the proxy.
    pub bytes_in: u64,
    /// Bytes the proxy sent back to the client from the origin response.
    pub bytes_out: u64,
    /// HTTP status code from the origin or proxy error response, or 0 if none.
    pub status: u16,
    /// Elapsed request duration in milliseconds.
    pub duration_ms: u64,
    /// Short outcome tag (e.g., `"ok"`, `"started"`, `"bad_request"`, `"blocked"`, `"connect_failed"`, `"timeout"`, `"upstream_error"`).
    pub outcome: &'static str,
    /// Distinguishes final completion entries (`true`) from live `"started"` entries (`false`).
    pub is_terminal: bool,
}

impl Entry {
    /// Render as a single line, suitable for appending to a log file.
    pub fn to_line(&self) -> String {
        format!(
            "{ts} | {time} | {client} -> {host}:{port} [{protocol}] {method} {path} \
             {bytes_in}i/{bytes_out}o -> {status} | {duration_ms}ms | {outcome}",
            ts = self.timestamp_ms,
            time = self.local_time,
            client = self.client,
            host = self.host,
            port = self.port,
            protocol = self.protocol,
            method = self.method,
            path = self.path,
            bytes_in = self.bytes_in,
            bytes_out = self.bytes_out,
            status = self.status,
            duration_ms = self.duration_ms,
            outcome = self.outcome,
        )
    }
}

/// Lock-free active and peak connection counters shared across proxy tasks.
#[derive(Debug, Default)]
pub struct ConnectionStats {
    active: AtomicUsize,
    peak: AtomicUsize,
}

impl ConnectionStats {
    /// Create zero-initialized connection counters.
    pub fn new() -> Self {
        Self::default()
    }

    /// Increment active connections, update peak connections, and return an RAII
    /// guard that decrements active connections on drop.
    pub fn enter(self: &Arc<Self>) -> ConnectionGuard {
        let current = self.active.fetch_add(1, Ordering::AcqRel) + 1;
        self.peak.fetch_max(current, Ordering::AcqRel);
        ConnectionGuard {
            stats: Arc::clone(self),
        }
    }

    /// Current number of active client connections.
    pub fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    /// Peak concurrent client connections observed since startup.
    pub fn peak(&self) -> usize {
        self.peak.load(Ordering::Acquire)
    }
}

/// RAII guard that decrements `active` when a connection handler exits.
#[derive(Debug)]
pub struct ConnectionGuard {
    stats: Arc<ConnectionStats>,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.stats.active.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Aggregated traffic metrics accumulated on the dedicated logger thread.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Analytics {
    pub total_requests: u64,
    pub http_requests: u64,
    pub connect_requests: u64,
    pub error_count: u64,
    pub total_bytes_in: u64,
    pub total_bytes_out: u64,
    pub total_duration_ms: u64,
    pub host_counts: HashMap<String, u64>,
}

impl Analytics {
    /// Incorporate one log [`Entry`] into aggregate traffic metrics.
    ///
    /// Non-terminal `"started"` entries are ignored so each request is counted once.
    pub fn record(&mut self, entry: &Entry) {
        if !entry.is_terminal {
            return;
        }

        self.total_requests += 1;
        if entry.method.eq_ignore_ascii_case("CONNECT") || entry.protocol == "TLS" {
            self.connect_requests += 1;
        } else {
            self.http_requests += 1;
        }

        // Successful CONNECT tunnels report status 0 with outcome "ok"; any status >= 400
        // or status 0 with a non-"ok" outcome counts as an error.
        if entry.status >= 400 || (entry.status == 0 && entry.outcome != "ok") {
            self.error_count += 1;
        }

        self.total_bytes_in += entry.bytes_in;
        self.total_bytes_out += entry.bytes_out;
        self.total_duration_ms += entry.duration_ms;

        if !entry.host.is_empty() && entry.host != "-" {
            *self.host_counts.entry(entry.host.clone()).or_insert(0) += 1;
        }
    }

    /// Mean duration in milliseconds across all recorded terminal requests.
    pub fn average_duration_ms(&self) -> f64 {
        if self.total_requests == 0 {
            0.0
        } else {
            self.total_duration_ms as f64 / self.total_requests as f64
        }
    }

    /// Percentage of recorded terminal requests that resulted in an error.
    pub fn error_rate_percent(&self) -> f64 {
        if self.total_requests == 0 {
            0.0
        } else {
            (self.error_count as f64 / self.total_requests as f64) * 100.0
        }
    }

    /// Return up to `limit` destination hosts sorted by descending request count,
    /// breaking ties alphabetically.
    pub fn top_hosts(&self, limit: usize) -> Vec<(String, u64)> {
        let mut items: Vec<(String, u64)> = self
            .host_counts
            .iter()
            .map(|(host, &count)| (host.clone(), count))
            .collect();
        items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        items.truncate(limit);
        items
    }

    /// Render a human-readable Traffic Analytics Summary block.
    pub fn format_summary(&self, stats: &ConnectionStats) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "=== Traffic Analytics Summary ===");
        let _ = writeln!(
            out,
            "Total requests: {} (HTTP: {}, CONNECT: {})",
            self.total_requests, self.http_requests, self.connect_requests
        );
        let _ = writeln!(
            out,
            "Active connections: {} | Peak connections: {}",
            stats.active(),
            stats.peak()
        );
        let _ = writeln!(
            out,
            "Errors: {} ({:.2}%)",
            self.error_count,
            self.error_rate_percent()
        );
        let _ = writeln!(
            out,
            "Bandwidth: {} bytes in / {} bytes out",
            self.total_bytes_in, self.total_bytes_out
        );
        let _ = writeln!(out, "Average duration: {:.2} ms", self.average_duration_ms());
        let top = self.top_hosts(TOP_DOMAINS_LIMIT);
        if top.is_empty() {
            let _ = writeln!(out, "Top domains: (none)");
        } else {
            let formatted: Vec<String> = top
                .into_iter()
                .map(|(host, count)| format!("{host} ({count})"))
                .collect();
            let _ = writeln!(out, "Top domains: {}", formatted.join(", "));
        }
        let _ = writeln!(out, "=================================");
        out
    }
}

/// Sender used by proxy connection threads to hand an [`Entry`] to the logger.
pub type LogSender = Sender<Entry>;

/// Handle to the logger thread, returned by [`spawn_logger`] so the caller can
/// join it on shutdown. Joining the thread forces the log file to flush.
pub type LogJoinHandle = JoinHandle<std::io::Result<()>>;

/// Start the logger thread and return a [`LogSender`] for the caller to clone.
///
/// The file is created once here, and the logger thread appends one line per
/// [`Entry`] until every sender drops, then emits a Traffic Analytics Summary.
pub fn spawn_logger(path: &str, stats: Arc<ConnectionStats>) -> (LogSender, LogJoinHandle) {
    spawn_logger_with_interval(path, stats, SUMMARY_INTERVAL)
}

/// Start the logger thread with a custom periodic analytics summary interval.
fn spawn_logger_with_interval(
    path: &str,
    stats: Arc<ConnectionStats>,
    summary_interval: Duration,
) -> (LogSender, LogJoinHandle) {
    // Create the channel and launch the background writer thread.
    let path = path.to_string();
    let (tx, rx) = std::sync::mpsc::channel::<Entry>();
    let handle = std::thread::spawn(move || {
        let result = run(&path, rx, &stats, summary_interval);
        // Surface any logger failure instead of silently ignoring it.
        if let Err(e) = &result {
            eprintln!("logger error: {e}");
        }
        result
    });
    (tx, handle)
}

/// Write a block of text to both the log file and stdout.
fn write_to_file_and_stdout(file: &mut std::fs::File, text: &str) -> std::io::Result<()> {
    file.write_all(text.as_bytes())?;
    std::io::stdout().write_all(text.as_bytes()).ok();
    Ok(())
}

/// Keep the log file open, append one line per entry, and emit analytics summaries.
fn run(
    path: &str,
    rx: Receiver<Entry>,
    stats: &ConnectionStats,
    summary_interval: Duration,
) -> std::io::Result<()> {
    // Open the log file once and reuse a line buffer for each entry.
    let mut file = std::fs::File::create(path)?;
    let mut line = String::with_capacity(256);
    let mut analytics = Analytics::default();
    let mut last_summary = Instant::now();
    let mut last_summary_requests: u64 = 0;

    // Drain entries until every sender drops on shutdown.
    loop {
        match rx.recv_timeout(summary_interval) {
            Ok(entry) => {
                line.clear();
                line.push_str(&entry.to_line());
                line.push('\n');
                write_to_file_and_stdout(&mut file, &line)?;
                analytics.record(&entry);

                if last_summary.elapsed() >= summary_interval
                    && analytics.total_requests > last_summary_requests
                {
                    let summary = analytics.format_summary(stats);
                    write_to_file_and_stdout(&mut file, &summary)?;
                    last_summary = Instant::now();
                    last_summary_requests = analytics.total_requests;
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                if analytics.total_requests > last_summary_requests {
                    let summary = analytics.format_summary(stats);
                    write_to_file_and_stdout(&mut file, &summary)?;
                    last_summary_requests = analytics.total_requests;
                }
                last_summary = Instant::now();
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }

    // Emit the final Traffic Analytics Summary on graceful shutdown.
    let summary = analytics.format_summary(stats);
    write_to_file_and_stdout(&mut file, &summary)?;

    // Flush any remaining buffered bytes before the thread exits.
    file.flush()
}

/// Milliseconds since the Unix epoch.
pub fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

/// Current time of day formatted as hours, minutes, and seconds.
pub fn local_time() -> String {
    // Derive a simple clock from seconds since epoch to stay dependency-free.
    let secs = now_ms() / 1000;
    let hour = (secs / 3600) % 24;
    let min = (secs % 3600) / 60;
    let sec = secs % 60;
    format!("{hour:02}:{min:02}:{sec:02}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn sample_entry(
        host: &str,
        protocol: &'static str,
        bytes: (u64, u64),
        status: u16,
        duration_ms: u64,
        outcome: &'static str,
    ) -> Entry {
        let method = if host == "-" {
            "-"
        } else if protocol == "TLS" {
            "CONNECT"
        } else {
            "GET"
        };
        Entry {
            timestamp_ms: 1_700_000_000_000,
            local_time: "12:00:00".to_string(),
            client: "127.0.0.1:50000".to_string(),
            host: host.to_string(),
            port: if protocol == "TLS" { 443 } else { 80 },
            protocol,
            method: method.to_string(),
            path: "/".to_string(),
            bytes_in: bytes.0,
            bytes_out: bytes.1,
            status,
            duration_ms,
            outcome,
            is_terminal: outcome != "started",
        }
    }

    #[test]
    fn entry_to_line_appends_duration_and_outcome() {
        let entry = sample_entry("example.com", "HTTP", (120, 450), 200, 42, "ok");
        let line = entry.to_line();
        assert_eq!(
            line,
            "1700000000000 | 12:00:00 | 127.0.0.1:50000 -> example.com:80 [HTTP] GET / 120i/450o -> 200 | 42ms | ok"
        );
    }

    #[test]
    fn connection_stats_tracks_active_and_peak_via_raii_guard() {
        let stats = Arc::new(ConnectionStats::new());
        assert_eq!(stats.active(), 0);
        assert_eq!(stats.peak(), 0);

        {
            let _g1 = stats.enter();
            assert_eq!(stats.active(), 1);
            assert_eq!(stats.peak(), 1);

            {
                let _g2 = stats.enter();
                assert_eq!(stats.active(), 2);
                assert_eq!(stats.peak(), 2);
            }

            assert_eq!(stats.active(), 1);
            assert_eq!(stats.peak(), 2);
        }

        assert_eq!(stats.active(), 0);
        assert_eq!(stats.peak(), 2);
    }

    #[test]
    fn analytics_ignores_non_terminal_entries_and_aggregates_totals() {
        let mut analytics = Analytics::default();

        // Non-terminal "started" entries must never be double-counted.
        analytics.record(&sample_entry("example.com", "HTTP", (100, 0), 0, 0, "started"));
        analytics.record(&sample_entry(
            "secure.example.com",
            "TLS",
            (80, 0),
            0,
            0,
            "started",
        ));
        assert_eq!(analytics.total_requests, 0);

        // Terminal entries: 2 HTTP (one 200 ok, one 502 connect_failed) + 2 TLS CONNECT (one ok, one timeout).
        analytics.record(&sample_entry("example.com", "HTTP", (100, 500), 200, 10, "ok"));
        analytics.record(&sample_entry(
            "example.com",
            "HTTP",
            (200, 100),
            502,
            30,
            "connect_failed",
        ));
        analytics.record(&sample_entry(
            "secure.example.com",
            "TLS",
            (300, 900),
            0,
            20,
            "ok",
        ));
        analytics.record(&sample_entry(
            "slow.example.com",
            "TLS",
            (50, 0),
            504,
            100,
            "timeout",
        ));

        assert_eq!(analytics.total_requests, 4);
        assert_eq!(analytics.http_requests, 2);
        assert_eq!(analytics.connect_requests, 2);
        // 502 and 504 are errors; status=0 with outcome="ok" is NOT an error.
        assert_eq!(analytics.error_count, 2);
        assert!((analytics.error_rate_percent() - 50.0).abs() < 1e-9);
        assert_eq!(analytics.total_bytes_in, 650);
        assert_eq!(analytics.total_bytes_out, 1500);
        assert!((analytics.average_duration_ms() - 40.0).abs() < 1e-9);

        // Top hosts sorted descending by count, tie-broken alphabetically.
        let top = analytics.top_hosts(2);
        assert_eq!(
            top,
            vec![
                ("example.com".to_string(), 2),
                ("secure.example.com".to_string(), 1),
            ]
        );
    }

    #[test]
    fn analytics_counts_status_zero_with_error_outcome_and_skips_placeholder_host() {
        let mut analytics = Analytics::default();
        analytics.record(&sample_entry("-", "HTTP", (0, 0), 0, 5, "client_error"));
        analytics.record(&sample_entry("-", "HTTP", (0, 85), 400, 3, "bad_request"));

        assert_eq!(analytics.total_requests, 2);
        assert_eq!(analytics.error_count, 2);
        assert!((analytics.error_rate_percent() - 100.0).abs() < 1e-9);
        assert!(analytics.top_hosts(5).is_empty());
    }

    #[test]
    fn analytics_zero_requests_returns_zero_rates_and_averages() {
        let analytics = Analytics::default();
        assert_eq!(analytics.average_duration_ms(), 0.0);
        assert_eq!(analytics.error_rate_percent(), 0.0);
        assert!(analytics.top_hosts(5).is_empty());
    }

    #[test]
    fn logger_writes_entries_and_shutdown_summary_to_file() {
        let mut temp_path = std::env::temp_dir();
        temp_path.push(format!(
            "proxy_logger_test_{}_{}.log",
            std::process::id(),
            now_ms()
        ));
        let path_str = temp_path.to_string_lossy().to_string();

        let stats = Arc::new(ConnectionStats::new());
        let (tx, handle) = spawn_logger(&path_str, stats.clone());

        {
            let _g = stats.enter();
            tx.send(sample_entry("alpha.test", "HTTP", (10, 20), 0, 0, "started"))
                .unwrap();
            tx.send(sample_entry("alpha.test", "HTTP", (10, 200), 200, 15, "ok"))
                .unwrap();
        }
        drop(tx);

        handle.join().unwrap().unwrap();

        let contents = std::fs::read_to_string(&temp_path).unwrap();
        let _ = std::fs::remove_file(&temp_path);

        assert!(contents.contains("alpha.test:80 [HTTP] GET / 10i/200o -> 200 | 15ms | ok"));
        assert!(contents.contains("Traffic Analytics Summary"));
        assert!(contents.contains("Total requests: 1"));
        assert!(contents.contains("Peak connections: 1"));
        assert!(contents.contains("alpha.test (1)"));
    }

    #[test]
    fn logger_emits_periodic_summary_only_when_new_traffic_arrives() {
        let mut temp_path = std::env::temp_dir();
        temp_path.push(format!(
            "proxy_logger_periodic_test_{}_{}.log",
            std::process::id(),
            now_ms()
        ));
        let path_str = temp_path.to_string_lossy().to_string();

        let stats = Arc::new(ConnectionStats::new());
        let (tx, handle) =
            spawn_logger_with_interval(&path_str, stats, Duration::from_millis(25));

        tx.send(sample_entry(
            "periodic.test",
            "HTTP",
            (12, 34),
            200,
            5,
            "ok",
        ))
        .unwrap();

        // Wait long enough for at least one periodic timeout tick, then remain idle.
        std::thread::sleep(Duration::from_millis(90));
        drop(tx);
        handle.join().unwrap().unwrap();

        let contents = std::fs::read_to_string(&temp_path).unwrap();
        let _ = std::fs::remove_file(&temp_path);

        // One periodic summary after the request + one final shutdown summary = exactly 2.
        let summary_count = contents.matches("=== Traffic Analytics Summary ===").count();
        assert_eq!(summary_count, 2, "unexpected summary count in:\n{contents}");
    }
}
