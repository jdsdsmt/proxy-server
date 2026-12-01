//! A dedicated logger thread.
//!
//! Proxy connections run across concurrent async tasks, so writing directly to
//! stdout or a file from each task would race and interleave output. Instead,
//! each task pushes an [`Entry`] onto a single channel, and one logger thread
//! drains it and writes everything in order. This keeps connection tasks free
//! of blocking disk I/O under high concurrency.

use std::io::Write;
use std::sync::mpsc::{Receiver, Sender};
use std::thread::JoinHandle;
use std::time::{SystemTime, UNIX_EPOCH};

/// A structured log record describing one proxied request.
///
/// Tracks timestamps, target hosts, ports, bytes transferred, and status codes.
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
    /// HTTP status code from the origin, or 0 if no response arrived.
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

/// Handle to the logger thread, returned by [`spawn_logger`] so the caller can
/// join it on shutdown. Joining the thread forces the log file to flush.
pub type LogJoinHandle = JoinHandle<std::io::Result<()>>;

/// Start the logger thread and return a [`LogSender`] for the caller to clone.
///
/// The file is created once here, and the logger thread appends one line per
/// [`Entry`] until every sender drops.
pub fn spawn_logger(path: &str) -> (LogSender, LogJoinHandle) {
    // Create the channel and launch the background writer thread.
    let path = path.to_string();
    let (tx, rx) = std::sync::mpsc::channel::<Entry>();
    let handle = std::thread::spawn(move || {
        let result = run(&path, rx);
        // Surface any logger failure instead of silently ignoring it.
        if let Err(e) = &result {
            eprintln!("logger error: {e}");
        }
        result
    });
    (tx, handle)
}

/// Keep the log file open and append one line per entry.
fn run(path: &str, rx: Receiver<Entry>) -> std::io::Result<()> {
    // Open the log file once and reuse a line buffer for each entry.
    let mut file = std::fs::File::create(path)?;
    let mut line = String::with_capacity(256);

    // Drain entries until every sender drops on shutdown.
    while let Ok(entry) = rx.recv() {
        line.clear();
        line.push_str(&entry.to_line());
        line.push('\n');
        file.write_all(line.as_bytes())?;
        // Also mirror to stdout for live visibility while running.
        use std::io::Write as _;
        std::io::stdout().write_all(line.as_bytes()).ok();
    }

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
