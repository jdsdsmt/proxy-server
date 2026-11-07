//! A dedicated logger thread.
//!
//! Every proxy connection owns its own OS thread, so writing telemetry directly
//! to stdout or a file from each thread would race and interleave garbage.
//! Instead, each thread pushes an [`Entry`] onto a single channel; one logger
//! thread drains it and serializes all output. This keeps connection threads
//! free of blocking I/O — an important property once we stress-test with
//! thousands of connections.

use std::io::Write;
use std::sync::mpsc::{Receiver, Sender};
use std::time::{SystemTime, UNIX_EPOCH};

/// A single, structured log record describing one proxied request.
///
/// These fields map directly to the "Logging accuracy" evaluation criterion in
/// the project spec: timestamps, target hosts, ports, bytes transferred, and
/// status codes.
#[derive(Clone, Debug)]
pub struct Entry {
    /// Milliseconds since the Unix epoch (wall-clock, monotonic-ish).
    pub timestamp_ms: u128,
    /// Local time as `HH:MM:SS`, for human-readable logs.
    pub local_time: String,
    /// Client source address (`ip:port`).
    pub client: String,
    /// Destination host (the `Host` header authority).
    pub host: String,
    /// Destination port (the resolved connect port, e.g. 80 or 443).
    pub port: u16,
    /// Protocol used: `HTTP` or `TLS` (for CONNECT tunnels).
    pub protocol: &'static str,
    /// The inbound HTTP method (`GET`, `POST`, ...).
    pub method: String,
    /// The request target path/query (without the authority), e.g. `/path?q=1`.
    pub path: String,
    /// Bytes the client sent to the proxy.
    pub bytes_in: u64,
    /// Bytes the proxy sent back to the client from the origin response.
    pub bytes_out: u64,
    /// HTTP status code from the origin (0 if no response arrived).
    pub status: u16,
}

impl Entry {
    /// Render as a single line, suitable for appending to a log file.
    pub fn to_line(&self) -> String {
        format!(
            "{ts} | {time} | {client} -> {host}:{port} [{protocol}] {method} {path} \
             {bytes_in}i/{bytes_out}o -> {status}",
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
        )
    }
}

/// Sender used by proxy connection threads to hand an [`Entry`] to the logger.
pub type LogSender = Sender<Entry>;

/// Start the logger thread and return a [`LogSender`] for the caller to clone.
///
/// The file is opened (truncated) here once; the logger thread then appends one
/// line per [`Entry`] until every sender drops.
pub fn spawn_logger(path: &str) -> LogSender {
    let path = path.to_string();
    let (tx, rx) = std::sync::mpsc::channel::<Entry>();
    std::thread::spawn(move || {
        if let Err(e) = run(&path, rx) {
            // Nothing meaningful we can do if logging itself fails, but at least
            // surface it rather than silently swallowing it.
            eprintln!("logger error: {e}");
        }
    });
    tx
}

/// The logger loop: keep the file open and append one line per entry.
fn run(path: &str, rx: Receiver<Entry>) -> std::io::Result<()> {
    let mut file = std::fs::File::create(path)?;
    let mut line = String::with_capacity(256);
    while let Ok(entry) = rx.recv() {
        line.clear();
        line.push_str(&entry.to_line());
        line.push('\n');
        file.write_all(line.as_bytes())?;
        // Also mirror to stdout for live visibility while running.
        use std::io::Write as _;
        std::io::stdout().write_all(line.as_bytes()).ok();
    }
    file.flush()
}

/// Milliseconds since the Unix epoch.
pub fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

/// Current wall-clock time as `HH:MM:SS` (local time, best effort).
pub fn local_time() -> String {
    // Rust std has no calendar API; derive an approximate clock from seconds-since-
    // epoch so the log stays dependency-free. (Milestone 3 can add a real time lib.)
    let secs = now_ms() / 1000;
    let hour = (secs / 3600) % 24;
    let min = (secs % 3600) / 60;
    let sec = secs % 60;
    format!("{hour:02}:{min:02}:{sec:02}")
}
