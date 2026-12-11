//! Per connection handling and the bidirectional relay.
//!
//! [`handle_client`] reads a request using [`http::Http::parse`], connects to
//! the target server, forwards the request or opens a CONNECT tunnel, relays
//! bytes until the connection closes or shutdown triggers, and logs the result.

use crate::filter::{FilterConfig, strip_ipv6_brackets};
use crate::http::{Http, Target};
use crate::logger::{ConnectionStats, Entry, LogSender, local_time, now_ms};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

/// Status line sent back to a client after a successful CONNECT.
pub use crate::http::CONNECT_OK;

/// Maximum time allowed to receive a complete inbound HTTP request.
pub const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum time allowed for upstream DNS resolution and TCP handshake.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum idle time allowed while relaying bytes in either direction.
pub const IDLE_RELAY_TIMEOUT: Duration = Duration::from_secs(60);

/// Configurable socket timeouts applied per connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    pub request_read: Duration,
    pub connect: Duration,
    pub idle_relay: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        // Initialize timeouts using the module default constants
        Self {
            request_read: REQUEST_READ_TIMEOUT,
            connect: CONNECT_TIMEOUT,
            idle_relay: IDLE_RELAY_TIMEOUT,
        }
    }
}

/// Bytes held in the request read buffer before giving up.
///
/// HTTP request headers and moderate bodies fit comfortably inside 1 MiB.
const MAX_REQUEST_BUFFER: usize = 1 << 20;

/// Typed proxy failure modes mapped to client facing HTTP error responses.
#[derive(Debug)]
enum ProxyError {
    /// Request was malformed or exceeded `MAX_REQUEST_BUFFER` (`400 Bad Request`).
    BadRequest(&'static str),
    /// Request was blocked by port, domain, IP, or SSRF policy (`403 Forbidden`).
    Forbidden(String),
    /// Upstream connection or write failed (`502 Bad Gateway`).
    BadGateway(String),
    /// Reading client request or connecting upstream timed out (`504 Gateway Timeout`).
    GatewayTimeout(&'static str),
    /// Client socket I/O failed before a response could be sent.
    ClientIo(std::io::Error),
}

/// Send a plain text HTTP error response, shut down the client write half, and
/// return the number of bytes sent on success.
async fn send_error_response<W>(
    stream: &mut W,
    status: u16,
    reason: &str,
    msg: &str,
) -> std::io::Result<usize>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    // Format a plain text HTTP error response with connection closed
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: text/plain\r\n\
         Content-Length: {len}\r\n\
         Connection: close\r\n\
         \r\n\
         {msg}",
        len = msg.len(),
    );
    // Write, flush, and shut down the client write half
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    stream.shutdown().await?;
    Ok(response.len())
}

/// Shared request metadata used to emit consistent start and terminal log entries.
struct RequestMeta {
    client: String,
    host: String,
    port: u16,
    protocol: &'static str,
    method: String,
    path: String,
    started: Instant,
}

impl RequestMeta {
    fn unparsed(client: String, started: Instant) -> Self {
        // Create placeholder metadata before the request line is parsed
        Self {
            client,
            host: "-".to_string(),
            port: 0,
            protocol: "HTTP",
            method: "-".to_string(),
            path: "-".to_string(),
            started,
        }
    }

    fn emit(
        &self,
        log_tx: &LogSender,
        bytes_in: u64,
        bytes_out: u64,
        status: u16,
        outcome: &'static str,
        is_terminal: bool,
    ) {
        // Send a structured log entry with elapsed duration to the logger thread
        let _ = log_tx.send(Entry {
            timestamp_ms: now_ms(),
            local_time: local_time(),
            client: self.client.clone(),
            host: self.host.clone(),
            port: self.port,
            protocol: self.protocol,
            method: self.method.clone(),
            path: self.path.clone(),
            bytes_in,
            bytes_out,
            status,
            duration_ms: self.started.elapsed().as_millis() as u64,
            outcome,
            is_terminal,
        });
    }
}

/// Map a [`ProxyError`] to an HTTP error response when applicable and log a terminal [`Entry`].
async fn handle_proxy_error(
    stream: &mut TcpStream,
    log_tx: &LogSender,
    meta: &RequestMeta,
    bytes_in: u64,
    err: ProxyError,
    connect_phase: bool,
) -> std::io::Result<()> {
    // Map the proxy error variant to status code, reason phrase, and outcome label
    let (status, reason, msg, outcome) = match err {
        ProxyError::BadRequest(msg) => (400, "Bad Request", msg.to_string(), "bad_request"),
        ProxyError::Forbidden(msg) => (403, "Forbidden", msg, "blocked"),
        ProxyError::BadGateway(msg) => (
            502,
            "Bad Gateway",
            msg,
            if connect_phase {
                "connect_failed"
            } else {
                "upstream_error"
            },
        ),
        ProxyError::GatewayTimeout(msg) => (504, "Gateway Timeout", msg.to_string(), "timeout"),
        ProxyError::ClientIo(e) => {
            meta.emit(log_tx, bytes_in, 0, 0, "client_error", true);
            return Err(e);
        }
    };

    // Send the HTTP error response to the client and record the terminal log entry
    let bytes_out = send_error_response(stream, status, reason, &msg)
        .await
        .unwrap_or(0) as u64;
    meta.emit(log_tx, bytes_in, bytes_out, status, outcome, true);
    Ok(())
}

/// Wait until the shutdown watch channel signals true or closes.
async fn wait_for_shutdown(shutdown: &mut watch::Receiver<bool>) {
    // Return right away if shutdown already fired
    if *shutdown.borrow() {
        return;
    }
    // Wait for watch updates until shutdown becomes true or the sender drops
    while shutdown.changed().await.is_ok() {
        if *shutdown.borrow() {
            return;
        }
    }
}

/// Per connection async handler.
///
/// Runs inside its own Tokio task so a slow client or origin never stalls other
/// connections.
pub async fn handle_client(
    stream: TcpStream,
    log_tx: LogSender,
    shutdown: watch::Receiver<bool>,
    timeouts: Timeouts,
    stats: Arc<ConnectionStats>,
    filter: Arc<FilterConfig>,
) -> std::io::Result<()> {
    // Delegate to the inner handler using the live filtered TCP connector
    handle_client_inner(
        stream,
        log_tx,
        shutdown,
        timeouts,
        stats,
        filter,
        connect_with_filter,
    )
    .await
}

/// Core client handler parameterized over the upstream connector for testing.
async fn handle_client_inner<F, Fut>(
    mut stream: TcpStream,
    log_tx: LogSender,
    mut shutdown: watch::Receiver<bool>,
    timeouts: Timeouts,
    stats: Arc<ConnectionStats>,
    filter: Arc<FilterConfig>,
    connect_fn: F,
) -> std::io::Result<()>
where
    F: FnOnce(Target, u16, Arc<FilterConfig>) -> Fut,
    Fut: Future<Output = Result<TcpStream, ProxyError>>,
{
    // Record start time, enter active connection guard, and prepare initial metadata
    let started = Instant::now();
    let _conn_guard = stats.enter();
    let client = peer_label(&stream)?;
    let pre_meta = RequestMeta::unparsed(client.clone(), started);

    // Read and parse the inbound request, stopping early on shutdown
    let request = tokio::select! {
        res = read_request(&mut stream, timeouts.request_read) => match res {
            Ok(Some(req)) => req,
            Ok(None) => return Ok(()), // Client connected without sending bytes
            Err(err) => return handle_proxy_error(&mut stream, &log_tx, &pre_meta, 0, err, false).await,
        },
        () = wait_for_shutdown(&mut shutdown) => return Ok(()),
    };

    // Determine whether this is a CONNECT tunnel and count initial inbound bytes
    let is_connect = request.method.eq_ignore_ascii_case("CONNECT");
    let initial_bytes_in =
        (request.request_line.len() + request.headers.len() + request.body.len() + 2) as u64;

    // Build structured request metadata for logging and filtering
    let target = request.target.clone();
    let port = target.effective_port(is_connect);
    let path = request_path(&request);
    let mut meta = RequestMeta {
        client,
        host: request.target.host.clone(),
        port,
        protocol: if is_connect { "TLS" } else { "HTTP" },
        method: request.method.clone(),
        path,
        started,
    };

    // Enforce the CONNECT port allowlist before dialing upstream
    if is_connect && !filter.is_connect_port_allowed(port) {
        return handle_proxy_error(
            &mut stream,
            &log_tx,
            &meta,
            initial_bytes_in,
            ProxyError::Forbidden(format!("CONNECT port {port} is not allowed")),
            false,
        )
        .await;
    }

    // Check the target host against blocklist rules and private IP policy before DNS lookup
    if let Some(reason) = filter.check_target_host(&target.host) {
        return handle_proxy_error(
            &mut stream,
            &log_tx,
            &meta,
            initial_bytes_in,
            ProxyError::Forbidden(reason),
            false,
        )
        .await;
    }

    // Resolve and connect to the target server within connect timeout, stopping early on shutdown
    let mut outbound = tokio::select! {
        res = tokio::time::timeout(timeouts.connect, connect_fn(target, port, filter)) => match res {
            Ok(Ok(conn)) => conn,
            Ok(Err(err)) => {
                return handle_proxy_error(
                    &mut stream,
                    &log_tx,
                    &meta,
                    initial_bytes_in,
                    err,
                    true,
                )
                .await;
            }
            Err(_) => {
                return handle_proxy_error(
                    &mut stream,
                    &log_tx,
                    &meta,
                    initial_bytes_in,
                    ProxyError::GatewayTimeout("upstream connect timed out"),
                    true,
                )
                .await;
            }
        },
        () = wait_for_shutdown(&mut shutdown) => return Ok(()),
    };

    // Send the rewritten request immediately for direct HTTP connections
    if !is_connect {
        let req_bytes = build_inbound_request(&request);
        if let Err(e) = outbound.write_all(&req_bytes).await {
            return handle_proxy_error(
                &mut stream,
                &log_tx,
                &meta,
                initial_bytes_in,
                ProxyError::BadGateway(format!("upstream write failed: {e}")),
                false,
            )
            .await;
        }
    }

    // Capture the destination port for logging before splitting the sockets
    meta.port = outbound.peer_addr().ok().map(|a| a.port()).unwrap_or(port);

    // Log the request right away so long running tunnels show up immediately
    meta.emit(&log_tx, initial_bytes_in, 0, 0, "started", false);

    // Split both sockets and relay traffic in both directions
    let relay_result = relay_streams(
        stream,
        outbound,
        is_connect,
        shutdown,
        timeouts.idle_relay,
    )
    .await;

    // Classify the final connection outcome for logging and analytics
    let outcome = if relay_result.connect_ok_failed {
        "client_error"
    } else if !is_connect && relay_result.status == 0 && relay_result.bytes_out == 0 {
        "upstream_error"
    } else {
        "ok"
    };

    // Log the completed request with final byte counts, status, duration, and outcome
    meta.emit(
        &log_tx,
        initial_bytes_in + relay_result.bytes_in,
        relay_result.bytes_out,
        relay_result.status,
        outcome,
        true,
    );
    Ok(())
}

/// Summary of a finished relay, captured for logging.
struct RelayResult {
    bytes_in: u64,
    bytes_out: u64,
    status: u16,
    connect_ok_failed: bool,
}

/// Split both sockets and relay traffic between client and origin.
///
/// When shutdown becomes true, active relay tasks are aborted and socket
/// halves drop so peers close cleanly.
async fn relay_streams(
    client: TcpStream,
    origin: TcpStream,
    is_connect: bool,
    shutdown: watch::Receiver<bool>,
    idle_timeout: Duration,
) -> RelayResult {
    // Split both streams so read and write directions can run concurrently
    let (origin_read, origin_write) = origin.into_split();
    let (client_read, client_write) = client.into_split();
    // Delegate the directional transfer loops to relay_halves
    relay_halves(
        origin_read,
        origin_write,
        client_read,
        client_write,
        is_connect,
        shutdown,
        idle_timeout,
    )
    .await
}

/// Core bidirectional relay operating on split read and write halves so
/// it can be tested with real TcpStreams or in memory duplex pipes.
async fn relay_halves<OR, OW, CR, CW>(
    origin_read: OR,
    origin_write: OW,
    client_read: CR,
    mut client_write: CW,
    is_connect: bool,
    mut shutdown: watch::Receiver<bool>,
    idle_timeout: Duration,
) -> RelayResult
where
    OR: tokio::io::AsyncRead + Unpin + Send + 'static,
    OW: tokio::io::AsyncWrite + Unpin + Send + 'static,
    CR: tokio::io::AsyncRead + Unpin + Send + 'static,
    CW: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    // Send the CONNECT established banner before starting tunnel relay tasks
    if is_connect {
        if let Err(e) = client_write.write_all(CONNECT_OK).await {
            eprintln!("failed to send CONNECT_OK: {e}");
            return RelayResult {
                bytes_in: 0,
                bytes_out: 0,
                status: 0,
                connect_ok_failed: true,
            };
        }
        let _ = client_write.flush().await;
    }

    // Spawn the task that copies bytes from the origin back to the client
    let mut origin_task =
        tokio::spawn(async move { relay_b_to_a(origin_read, client_write, idle_timeout).await });

    if is_connect {
        // Spawn the task that copies tunnel bytes from the client to the origin
        let mut client_task =
            tokio::spawn(async move { relay_a_to_b(client_read, origin_write, idle_timeout).await });

        // Wait for both tunnel directions to finish, or abort them on shutdown
        tokio::select! {
            () = wait_for_shutdown(&mut shutdown) => {
                // Abort both relay tasks and return partial byte counts on shutdown
                origin_task.abort();
                client_task.abort();
                let (bytes_out, status) = origin_task.await.unwrap_or((0, 0));
                let bytes_in = client_task.await.unwrap_or(0);
                RelayResult { bytes_in, bytes_out, status, connect_ok_failed: false }
            }
            (origin_res, client_res) = async { tokio::join!(&mut origin_task, &mut client_task) } => {
                // Collect byte counts and status once both relay tasks complete
                let (bytes_out, status) = origin_res.unwrap_or((0, 0));
                let bytes_in = client_res.unwrap_or(0);
                RelayResult { bytes_in, bytes_out, status, connect_ok_failed: false }
            }
        }
    } else {
        // Keep origin write open until the response finishes to avoid premature TCP FIN
        drop(client_read);
        let _keep_origin_write = origin_write;

        // Wait for the origin response to finish, or abort on shutdown
        tokio::select! {
            () = wait_for_shutdown(&mut shutdown) => {
                // Abort the origin response task on shutdown
                origin_task.abort();
                let (bytes_out, status) = origin_task.await.unwrap_or((0, 0));
                RelayResult { bytes_in: 0, bytes_out, status, connect_ok_failed: false }
            }
            origin_res = &mut origin_task => {
                // Return the completed HTTP response byte count and status code
                let (bytes_out, status) = origin_res.unwrap_or((0, 0));
                RelayResult { bytes_in: 0, bytes_out, status, connect_ok_failed: false }
            }
        }
    }
}

/// Copy bytes from `from` to `to` until EOF or idle timeout, then shut down the write half.
///
/// Returns the byte count and parsed HTTP status, or 0 for TLS traffic.
async fn relay_b_to_a<R, W>(mut from: R, mut to: W, idle_timeout: Duration) -> (u64, u16)
where
    R: tokio::io::AsyncRead + std::marker::Unpin,
    W: tokio::io::AsyncWrite + std::marker::Unpin,
{
    // Initialize the transfer buffer, byte counter, and status tracker
    let mut buf = [0u8; 8192];
    let mut bytes_out: u64 = 0;
    let mut status_out: u16 = 0;
    let mut saw_first = false;

    // Copy response chunks and inspect the first chunk for an HTTP status code
    loop {
        match tokio::time::timeout(idle_timeout, from.read(&mut buf)).await {
            // Shut down the write half when the upstream reaches EOF or times out
            Ok(Ok(0)) | Err(_) => {
                let _ = to.shutdown().await;
                break;
            }
            Ok(Ok(n)) => {
                // Extract the HTTP status code from the first response chunk if present
                if !saw_first {
                    if let Some(code) = try_parse_status(&buf[..n]) {
                        status_out = code;
                    }
                    saw_first = true;
                }
                // Count transferred bytes and write the chunk to the destination
                bytes_out += n as u64;
                if to.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
            // Stop relaying on a read error
            Ok(Err(_)) => break,
        }
    }
    // Return total bytes forwarded and parsed status code
    (bytes_out, status_out)
}

/// Copy bytes from `a` to `b` until EOF or idle timeout, shut down the write half,
/// and return the byte count.
async fn relay_a_to_b<R, W>(mut a: R, mut b: W, idle_timeout: Duration) -> u64
where
    R: tokio::io::AsyncRead + std::marker::Unpin,
    W: tokio::io::AsyncWrite + std::marker::Unpin,
{
    // Initialize the transfer buffer and sent byte counter
    let mut buf = [0u8; 8192];
    let mut sent: u64 = 0;

    // Forward client chunks until EOF, idle timeout, or write failure
    loop {
        match tokio::time::timeout(idle_timeout, a.read(&mut buf)).await {
            // Shut down the write half on EOF or idle timeout and return total bytes
            Ok(Ok(0)) | Err(_) => {
                let _ = b.shutdown().await;
                return sent;
            }
            Ok(Ok(n)) => {
                // Record transferred bytes and write the chunk to the peer
                sent += n as u64;
                if b.write_all(&buf[..n]).await.is_err() {
                    return sent;
                }
            }
            // Return total bytes sent when a read error occurs
            Ok(Err(_)) => return sent,
        }
    }
}

/// Read from the client within `timeout` until a complete request is available.
async fn read_request(
    stream: &mut TcpStream,
    timeout: Duration,
) -> Result<Option<Http>, ProxyError> {
    // Enforce the request read timeout around the buffered read loop
    tokio::time::timeout(timeout, read_request_loop(stream))
        .await
        .unwrap_or(Err(ProxyError::GatewayTimeout("request read timed out")))
}

/// Inner read loop buffered until `Http::parse` succeeds or rejects the input.
async fn read_request_loop(stream: &mut TcpStream) -> Result<Option<Http>, ProxyError> {
    // Allocate the accumulation buffer and temporary read chunk
    let mut buffer = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];

    // Buffer incoming chunks until a complete HTTP request can be parsed
    loop {
        match stream.read(&mut chunk).await {
            Ok(0) => {
                // Distinguish a clean idle close from a truncated request
                if buffer.is_empty() {
                    return Ok(None);
                }
                return Err(ProxyError::BadRequest("incomplete HTTP request"));
            }
            Ok(n) => {
                // Append newly read bytes and enforce the maximum request size
                buffer.extend_from_slice(&chunk[..n]);
                if buffer.len() > MAX_REQUEST_BUFFER {
                    return Err(ProxyError::BadRequest("request exceeds buffer limit"));
                }
                // Attempt to parse the accumulated bytes into an HTTP request
                match crate::http::Http::parse(&buffer) {
                    Ok(http) => return Ok(Some(http)),
                    Err(crate::http::ParseError::TryAgain) => continue,
                    Err(crate::http::ParseError::Malformed) => {
                        return Err(ProxyError::BadRequest("malformed HTTP request"));
                    }
                }
            }
            // Surface client socket I/O failures
            Err(e) => return Err(ProxyError::ClientIo(e)),
        }
    }
}

/// Validate all DNS resolved socket addresses against filter rules and SSRF policy.
fn filter_resolved_addrs(
    addrs: impl IntoIterator<Item = SocketAddr>,
    filter: &FilterConfig,
) -> Result<Vec<SocketAddr>, ProxyError> {
    // Reject the target if any resolved address violates filter or private IP rules
    let mut allowed = Vec::new();
    for addr in addrs {
        if let Some(reason) = filter.check_resolved_ip(addr.ip()) {
            return Err(ProxyError::Forbidden(reason));
        }
        allowed.push(addr);
    }
    // Fail when DNS lookup produced zero usable addresses
    if allowed.is_empty() {
        return Err(ProxyError::BadGateway(
            "DNS resolution returned no addresses".to_string(),
        ));
    }
    Ok(allowed)
}

/// Resolve the target host, validate every resolved IP against filter and SSRF rules,
/// and dial the resolved [`SocketAddr`]s to prevent DNS rebinding.
async fn connect_with_filter(
    target: Target,
    port: u16,
    filter: Arc<FilterConfig>,
) -> Result<TcpStream, ProxyError> {
    // Strip IPv6 brackets and resolve all candidate socket addresses
    let host = strip_ipv6_brackets(&target.host);
    let resolved = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| ProxyError::BadGateway(format!("upstream connection failed: {e}")))?;
    let addrs = filter_resolved_addrs(resolved, &filter)?;

    // Try connecting to each validated address in order
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }

    // Return a bad gateway error containing the last dial failure
    let err = last_err.expect("filter_resolved_addrs guarantees at least one address");
    Err(ProxyError::BadGateway(format!(
        "upstream connection failed: {err}"
    )))
}

/// Combine the request line, headers, and body for the origin server.
fn build_inbound_request(req: &Http) -> Vec<u8> {
    // Serialize request line, headers, and optional body into one byte buffer
    let mut out = Vec::new();
    out.extend_from_slice(&req.request_line);
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&req.headers);
    out.extend_from_slice(&req.body);
    out
}

/// Best effort parse of an HTTP status code from the start of a response.
fn try_parse_status(bytes: &[u8]) -> Option<u16> {
    // Check that the first line begins with an HTTP version prefix
    let line = match crate::http::find_subsequence(bytes, b"\r\n") {
        Some(i) => &bytes[..i],
        None => bytes,
    };
    if !line.starts_with(b"HTTP/") {
        return None;
    }

    // Skip spaces after the version token and slice the status digits
    let space = line.iter().position(|&c| c == b' ')?;
    let after_space = &line[space + 1..];
    let trimmed_start = after_space
        .iter()
        .position(|&c| c != b' ')
        .map(|i| &after_space[i..])?;
    let end = trimmed_start
        .iter()
        .position(|&c| c == b' ' || c == b'\t' || c == 0)
        .unwrap_or(trimmed_start.len());
    // Validate that the status token is three ASCII digits and parse it
    let digits = &trimmed_start[..end];
    if digits.len() != 3 || !digits.iter().all(|c| c.is_ascii_digit()) {
        return None;
    }
    std::str::from_utf8(digits).ok().and_then(|s| s.parse().ok())
}

/// Extract the path and query portion of the request target for logging.
fn request_path(req: &Http) -> String {
    // Split the request line into method, target, and version
    let request_line = String::from_utf8_lossy(&req.request_line);
    let parts: Vec<&str> = request_line.splitn(3, ' ').collect();
    if parts.len() < 3 {
        return request_line.to_string();
    }
    // Return origin form paths directly without modification
    let target = parts[1];
    if target.starts_with('/') {
        return target.to_string();
    }

    // Strip the scheme and host from full URLs, or drop the port on CONNECT targets
    if let Some(after_scheme) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
    {
        // Slice everything after the matched host name
        let after_host = match after_scheme.find(&req.target.host) {
            Some(i) => &after_scheme[i + req.target.host.len()..],
            None => after_scheme,
        };
        if after_host.is_empty() {
            "/".to_string()
        } else {
            after_host.to_string()
        }
    } else if target.starts_with('[') {
        // Keep only the bracketed IPv6 host for CONNECT logs
        if let Some(end) = target.find(']') {
            target[..=end].to_string()
        } else {
            target.to_string()
        }
    } else if let Some(colon) = target.find(':') {
        // Drop the port from CONNECT targets for brevity
        target[..colon].to_string()
    } else {
        // Return the raw target as a fallback
        target.to_string()
    }
}

/// Format the peer address and port as a string.
fn peer_label(stream: &TcpStream) -> std::io::Result<String> {
    // Query the remote socket address and format it as text
    stream.peer_addr().map(|a| a.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{Http, Target};

    fn req_line(url: &str) -> Http {
        // Construct a synthetic HTTP request struct from a request target string
        let target = Target {
            host: "example.com".to_string(),
            port: None,
        };
        let request_line = format!("GET {url} HTTP/1.1");
        Http {
            method: "GET".to_string(),
            target,
            request_line: request_line.into_bytes(),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    #[test]
    fn origin_form_path_is_preserved_including_colons() {
        // Verify origin form paths with colons are preserved unchanged
        let r = req_line("/xyz:123?a=1");
        assert_eq!(request_path(&r), "/xyz:123?a=1");
    }

    #[test]
    fn strips_scheme_and_host_from_absolute_form() {
        // Verify scheme and host are stripped from full URLs
        let r = req_line("http://example.com/xyz?a=1");
        assert_eq!(request_path(&r), "/xyz?a=1");
    }

    #[test]
    fn absolute_form_without_path_defaults_to_root() {
        // Verify an absolute URL with an empty path resolves to root slash
        let r = req_line("http://example.com/");
        assert_eq!(request_path(&r), "/");
    }

    #[test]
    fn connect_authority_form_drops_port() {
        // Verify CONNECT authority targets drop their port suffix in logs
        let r = req_line("jdools.com:443");
        assert_eq!(request_path(&r), "jdools.com");
    }

    #[test]
    fn try_parse_status_handles_short_or_malformed_lines_without_panicking() {
        // Verify short or missing status lines return None and valid ones return the code
        assert_eq!(try_parse_status(b"HTTP/1"), None);
        assert_eq!(try_parse_status(b"HTTP/1.1"), None);
        assert_eq!(try_parse_status(b"HTTP/1.0 404 Not Found\r\n"), Some(404));
        assert_eq!(try_parse_status(b"HTTP/1.1 200\r\n"), Some(200));
    }

    #[test]
    fn build_inbound_request_keeps_origin_form_and_strips_request_line_from_headers() {
        // Parse an absolute HTTP request and serialize it for the origin
        let raw = b"GET http://example.com/hello?a=1 HTTP/1.1\r\n\
                    Host: example.com\r\n\
                    Proxy-Connection: keep-alive\r\n\
                    X-Test: 1\r\n\r\n";
        let req = Http::parse(raw).expect("parsed");
        let built = String::from_utf8(build_inbound_request(&req)).expect("utf8");
        // Verify origin form, normalized headers, and blank terminating line
        assert!(built.starts_with("GET /hello?a=1 HTTP/1.1\r\n"));
        assert!(!built.contains("Proxy-Connection"));
        assert!(!built.contains("http://example.com"));
        assert!(built.contains("Host: example.com\r\n"));
        assert!(built.contains("X-Test: 1\r\n"));
        assert!(built.contains("Connection: close\r\n"));
        assert!(built.ends_with("\r\n\r\n"));
    }

    /// Drive `relay_a_to_b` on its own task while feeding the given bytes in,
    /// then return everything that came out the other end.
    #[tokio::test]
    async fn relay_a_to_b_streams_bytes() {
        // Create paired duplex streams and write test bytes into the source
        let (a_in, mut a_out) = tokio::io::duplex(4096);
        let (mut b_in, b_out) = tokio::io::duplex(4096);
        let data = b"hello from the relay";

        a_out.write_all(data).await.unwrap();
        drop(a_out);
        let handle =
            tokio::spawn(async move { relay_a_to_b(a_in, b_out, IDLE_RELAY_TIMEOUT).await });

        // Read all forwarded bytes and verify the byte count matches
        let mut out_buf = Vec::new();
        b_in.read_to_end(&mut out_buf).await.unwrap();
        let sent = handle.await.expect("relay task panicked");
        assert_eq!(sent, data.len() as u64);
        assert_eq!(out_buf, b"hello from the relay");
    }

    /// `relay_b_to_a` should read from `from`, write to `to`, and report the
    /// HTTP status parsed from the first chunk.
    #[tokio::test]
    async fn relay_b_to_a_reads_writes_and_parses_status() {
        // Create paired duplex streams and write a sample HTTP response
        let (input_read, mut input_write) = tokio::io::duplex(4096);
        let (mut output_read, output_write) = tokio::io::duplex(4096);
        let response = b"HTTP/1.1 200 OK\r\n\r\n";
        let payload = b"<html></html>";
        let combined = [response.as_slice(), payload.as_slice()].concat();

        input_write.write_all(&combined).await.unwrap();
        drop(input_write);
        let handle = tokio::spawn(async move {
            relay_b_to_a(input_read, output_write, IDLE_RELAY_TIMEOUT).await
        });

        // Read the relayed response and verify parsed status and byte count
        let mut out_buf = Vec::new();
        output_read.read_to_end(&mut out_buf).await.unwrap();
        let (bytes_out, status) = handle.await.expect("relay task panicked");
        assert_eq!(status, 200);
        assert_eq!(bytes_out, combined.len() as u64);
        assert_eq!(out_buf, combined);
    }

    /// Verify `relay_halves` relays a direct HTTP response and propagates both
    /// `bytes_out` and `status` cleanly.
    #[tokio::test]
    async fn relay_halves_relays_direct_http() {
        // Set up split client and origin duplex streams
        let (client_proxy_side, mut client_peer) = tokio::io::duplex(4096);
        let (origin_proxy_side, mut origin_peer) = tokio::io::duplex(4096);
        let (client_read, client_write) = tokio::io::split(client_proxy_side);
        let (origin_read, origin_write) = tokio::io::split(origin_proxy_side);
        let (_sd_tx, sd_rx) = watch::channel(false);

        // Spawn mock origin response and client reader tasks
        let origin_srv = tokio::spawn(async move {
            origin_peer
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
                .await
                .unwrap();
            let _ = origin_peer.shutdown().await;
        });

        let client_read_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            client_peer.read_to_end(&mut buf).await.unwrap();
            buf
        });

        // Run relay_halves in direct HTTP mode and verify relayed response
        let result = relay_halves(
            origin_read,
            origin_write,
            client_read,
            client_write,
            false,
            sd_rx,
            IDLE_RELAY_TIMEOUT,
        )
        .await;
        let received = client_read_task.await.unwrap();
        origin_srv.await.unwrap();

        assert_eq!(result.status, 200);
        assert_eq!(result.bytes_out, received.len() as u64);
        assert_eq!(received, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    }

    /// Direct HTTP must NOT drop or half close `origin_write` before the origin finishes
    /// replying, otherwise reverse proxies treat the premature FIN
    /// as a client disconnect.
    #[tokio::test]
    async fn relay_halves_keeps_origin_write_open_until_direct_http_response_finishes() {
        // Set up split client and origin duplex streams
        let (client_proxy_side, mut client_peer) = tokio::io::duplex(4096);
        let (origin_proxy_side, mut origin_peer) = tokio::io::duplex(4096);
        let (client_read, client_write) = tokio::io::split(client_proxy_side);
        let (origin_read, origin_write) = tokio::io::split(origin_proxy_side);
        let (_sd_tx, sd_rx) = watch::channel(false);

        // Verify origin does not receive premature EOF before sending its response
        let origin_srv = tokio::spawn(async move {
            let mut tmp = [0u8; 8];
            let premature_eof =
                tokio::time::timeout(std::time::Duration::from_millis(30), origin_peer.read(&mut tmp))
                    .await;
            assert!(
                premature_eof.is_err(),
                "origin saw premature EOF/FIN before responding: {premature_eof:?}"
            );

            origin_peer
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
            let _ = origin_peer.shutdown().await;
        });

        // Read the relayed response on the client peer
        let client_read_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            client_peer.read_to_end(&mut buf).await.unwrap();
            buf
        });

        // Run relay_halves and verify full response delivery
        let result = relay_halves(
            origin_read,
            origin_write,
            client_read,
            client_write,
            false,
            sd_rx,
            IDLE_RELAY_TIMEOUT,
        )
        .await;
        let received = client_read_task.await.unwrap();
        origin_srv.await.unwrap();

        assert_eq!(result.status, 200);
        assert_eq!(received, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    }

    /// Verify `relay_halves` aborts an idle CONNECT relay promptly when
    /// shutdown is signaled.
    #[tokio::test]
    async fn relay_halves_unblocks_on_shutdown_signal() {
        // Set up split duplex streams and a shutdown watch channel
        let (client_proxy_side, mut client_peer) = tokio::io::duplex(4096);
        let (origin_proxy_side, _origin_peer) = tokio::io::duplex(4096);
        let (client_read, client_write) = tokio::io::split(client_proxy_side);
        let (origin_read, origin_write) = tokio::io::split(origin_proxy_side);
        let (sd_tx, sd_rx) = watch::channel(false);

        // Start an idle CONNECT relay in a background task
        let relay_fut = tokio::spawn(async move {
            relay_halves(
                origin_read,
                origin_write,
                client_read,
                client_write,
                true,
                sd_rx,
                IDLE_RELAY_TIMEOUT,
            )
            .await
        });

        // Read the CONNECT banner then trigger shutdown while both peers are idle
        let mut ack = [0u8; CONNECT_OK.len()];
        client_peer.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, CONNECT_OK);

        let _ = sd_tx.send(true);

        // Verify the relay exits promptly without hanging
        let res = tokio::time::timeout(std::time::Duration::from_secs(1), relay_fut)
            .await
            .expect("relay_halves hung after shutdown")
            .expect("relay task panicked");
        assert_eq!(res.bytes_out, 0);
    }

    /// Verify `relay_halves` in CONNECT mode relays traffic in both directions,
    /// propagates half closes, and reports both `bytes_in` and `bytes_out`.
    #[tokio::test]
    async fn relay_halves_connect_tunnel_tracks_both_directions() {
        // Set up split client and origin duplex streams
        let (client_proxy_side, mut client_peer) = tokio::io::duplex(4096);
        let (origin_proxy_side, mut origin_peer) = tokio::io::duplex(4096);
        let (client_read, client_write) = tokio::io::split(client_proxy_side);
        let (origin_read, origin_write) = tokio::io::split(origin_proxy_side);
        let (_sd_tx, sd_rx) = watch::channel(false);

        // Spawn client peer task that verifies CONNECT banner and sends payload
        let client_task = tokio::spawn(async move {
            let mut ack = [0u8; CONNECT_OK.len()];
            client_peer.read_exact(&mut ack).await.unwrap();
            assert_eq!(&ack, CONNECT_OK);

            client_peer.write_all(b"client-hello").await.unwrap();
            let _ = client_peer.shutdown().await;

            let mut resp = Vec::new();
            client_peer.read_to_end(&mut resp).await.unwrap();
            resp
        });

        // Spawn origin peer task that reads client payload and sends reply
        let origin_task = tokio::spawn(async move {
            let mut req = Vec::new();
            origin_peer.read_to_end(&mut req).await.unwrap();
            origin_peer.write_all(b"server-hello").await.unwrap();
            let _ = origin_peer.shutdown().await;
            req
        });

        // Run relay_halves and verify bidirectional data and byte counters
        let result = relay_halves(
            origin_read,
            origin_write,
            client_read,
            client_write,
            true,
            sd_rx,
            IDLE_RELAY_TIMEOUT,
        )
        .await;

        let origin_got = origin_task.await.unwrap();
        let client_got = client_task.await.unwrap();
        assert_eq!(origin_got, b"client-hello");
        assert_eq!(client_got, b"server-hello");
        assert_eq!(result.bytes_in, b"client-hello".len() as u64);
        assert_eq!(result.bytes_out, b"server-hello".len() as u64);
        assert_eq!(result.status, 0);
    }

    async fn spawn_proxy_client_pair(
        timeouts: Timeouts,
    ) -> (
        TcpStream,
        tokio::task::JoinHandle<std::io::Result<()>>,
        watch::Sender<bool>,
        std::sync::mpsc::Receiver<Entry>,
        Arc<ConnectionStats>,
    ) {
        // Spawn a test proxy server pair using a permissive filter
        spawn_proxy_client_pair_with_filter(timeouts, Arc::new(FilterConfig::allow_all())).await
    }

    async fn spawn_proxy_client_pair_with_filter(
        timeouts: Timeouts,
        filter: Arc<FilterConfig>,
    ) -> (
        TcpStream,
        tokio::task::JoinHandle<std::io::Result<()>>,
        watch::Sender<bool>,
        std::sync::mpsc::Receiver<Entry>,
        Arc<ConnectionStats>,
    ) {
        // Bind a local listener and create channels and stats for one connection
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (log_tx, log_rx) = std::sync::mpsc::channel();
        let (sd_tx, sd_rx) = watch::channel(false);
        let stats = Arc::new(ConnectionStats::new());
        let stats_clone = stats.clone();

        // Accept one connection inside a spawned handler task
        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_client(stream, log_tx, sd_rx, timeouts, stats_clone, filter).await
        });

        // Connect a test client socket to the proxy listener
        let client = TcpStream::connect(addr).await.unwrap();
        (client, server_task, sd_tx, log_rx, stats)
    }

    #[test]
    fn timeout_constants_match_plan_defaults() {
        // Verify default timeout constants match expected durations
        assert_eq!(REQUEST_READ_TIMEOUT, std::time::Duration::from_secs(15));
        assert_eq!(CONNECT_TIMEOUT, std::time::Duration::from_secs(10));
        assert_eq!(IDLE_RELAY_TIMEOUT, std::time::Duration::from_secs(60));
        assert_eq!(
            Timeouts::default(),
            Timeouts {
                request_read: REQUEST_READ_TIMEOUT,
                connect: CONNECT_TIMEOUT,
                idle_relay: IDLE_RELAY_TIMEOUT,
            }
        );
    }

    #[tokio::test]
    async fn send_error_response_writes_expected_http_format_and_shuts_down() {
        // Send an error response over a duplex pipe and read it back
        let (mut client, mut server_side) = tokio::io::duplex(4096);
        send_error_response(&mut server_side, 502, "Bad Gateway", "upstream failed")
            .await
            .unwrap();

        let mut raw = Vec::new();
        client.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8(raw).unwrap();
        // Verify exact HTTP headers, content length, and body text
        assert_eq!(
            text,
            "HTTP/1.1 502 Bad Gateway\r\n\
             Content-Type: text/plain\r\n\
             Content-Length: 15\r\n\
             Connection: close\r\n\
             \r\n\
             upstream failed"
        );
    }

    #[tokio::test]
    async fn handle_client_returns_400_on_malformed_request() {
        // Start a single connection proxy listener on localhost
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (log_tx, _log_rx) = std::sync::mpsc::channel();
        let (_sd_tx, sd_rx) = watch::channel(false);
        let stats = Arc::new(ConnectionStats::new());

        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_client(
                stream,
                log_tx,
                sd_rx,
                Timeouts::default(),
                stats,
                Arc::new(FilterConfig::allow_all()),
            )
            .await
        });

        // Send a malformed request and read the proxy error reply
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(b"GARBAGE REQUEST\r\n\r\n").await.unwrap();

        let mut raw = Vec::new();
        client.read_to_end(&mut raw).await.unwrap();
        server_task.await.unwrap().unwrap();

        // Verify the proxy returned 400 Bad Request and closed the connection
        let text = String::from_utf8(raw).unwrap();
        assert!(
            text.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "unexpected response: {text}"
        );
        assert!(text.contains("Connection: close\r\n"));
    }

    #[tokio::test]
    async fn handle_client_returns_400_when_request_exceeds_max_buffer() {
        // Send an oversized payload exceeding the maximum request buffer
        let (mut client, server_task, _sd_tx, _log_rx, _stats) =
            spawn_proxy_client_pair(Timeouts::default()).await;

        let oversized = vec![b'A'; MAX_REQUEST_BUFFER + 16];
        let _ = client.write_all(&oversized).await;

        // Verify the proxy responds with 400 Bad Request
        let mut raw = Vec::new();
        client.read_to_end(&mut raw).await.unwrap();
        server_task.await.unwrap().unwrap();

        let text = String::from_utf8(raw).unwrap();
        assert!(
            text.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "unexpected response: {text}"
        );
    }

    #[tokio::test]
    async fn handle_client_returns_502_on_closed_target_port() {
        // Bind and immediately drop a listener so the port is closed
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);

        // Send a direct GET request targeting the closed port
        let (mut client, server_task, _sd_tx, _log_rx, _stats) =
            spawn_proxy_client_pair(Timeouts::default()).await;

        let req = format!(
            "GET http://127.0.0.1:{closed_port}/test HTTP/1.1\r\n\
             Host: 127.0.0.1:{closed_port}\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();

        // Verify the proxy responds with 502 Bad Gateway
        let mut raw = Vec::new();
        client.read_to_end(&mut raw).await.unwrap();
        server_task.await.unwrap().unwrap();

        let text = String::from_utf8(raw).unwrap();
        assert!(
            text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "unexpected response: {text}"
        );
    }

    #[tokio::test]
    async fn handle_client_connect_returns_502_on_closed_target_port() {
        // Allocate a closed port by binding and dropping a temporary listener
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);

        // Send a CONNECT request targeting the closed port
        let (mut client, server_task, _sd_tx, _log_rx, _stats) =
            spawn_proxy_client_pair(Timeouts::default()).await;

        let req = format!(
            "CONNECT 127.0.0.1:{closed_port} HTTP/1.1\r\n\
             Host: 127.0.0.1:{closed_port}\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();

        // Verify the proxy responds with 502 Bad Gateway
        let mut raw = Vec::new();
        client.read_to_end(&mut raw).await.unwrap();
        server_task.await.unwrap().unwrap();

        let text = String::from_utf8(raw).unwrap();
        assert!(
            text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "unexpected response: {text}"
        );
    }

    #[tokio::test]
    async fn handle_client_returns_504_on_request_read_timeout() {
        // Configure a short request read timeout and spawn a client pair
        let timeouts = Timeouts {
            request_read: std::time::Duration::from_millis(50),
            ..Timeouts::default()
        };
        let (mut client, server_task, _sd_tx, _log_rx, _stats) =
            spawn_proxy_client_pair(timeouts).await;

        // Send an incomplete request header and stall until timeout
        client.write_all(b"GET http://example.com/").await.unwrap();

        // Verify the proxy responds with 504 Gateway Timeout
        let mut raw = Vec::new();
        client.read_to_end(&mut raw).await.unwrap();
        server_task.await.unwrap().unwrap();

        let text = String::from_utf8(raw).unwrap();
        assert!(
            text.starts_with("HTTP/1.1 504 Gateway Timeout\r\n"),
            "unexpected response: {text}"
        );
    }

    #[tokio::test]
    async fn handle_client_returns_504_on_connect_timeout() {
        // Spawn a handler with a hanging upstream connector and short connect timeout
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (log_tx, log_rx) = std::sync::mpsc::channel();
        let (_sd_tx, sd_rx) = watch::channel(false);
        let stats = Arc::new(ConnectionStats::new());
        let timeouts = Timeouts {
            connect: std::time::Duration::from_millis(50),
            ..Timeouts::default()
        };

        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_client_inner(
                stream,
                log_tx,
                sd_rx,
                timeouts,
                stats,
                Arc::new(FilterConfig::default()),
                |_target, _port, _filter| std::future::pending::<Result<TcpStream, ProxyError>>(),
            )
            .await
        });

        // Send a CONNECT request and wait for the connect timeout response
        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .await
            .unwrap();

        let mut raw = Vec::new();
        client.read_to_end(&mut raw).await.unwrap();
        server_task.await.unwrap().unwrap();

        // Verify 504 response and terminal timeout log entry
        let text = String::from_utf8(raw).unwrap();
        assert!(
            text.starts_with("HTTP/1.1 504 Gateway Timeout\r\n"),
            "unexpected response: {text}"
        );

        let entries: Vec<Entry> = log_rx.try_iter().collect();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].is_terminal);
        assert_eq!(entries[0].status, 504);
        assert_eq!(entries[0].outcome, "timeout");
        assert_eq!(entries[0].host, "example.com");
        assert_eq!(entries[0].port, 443);
    }

    #[tokio::test(start_paused = true)]
    async fn relay_a_to_b_breaks_and_shuts_down_on_idle_timeout() {
        // Send partial data while keeping the writer open so the reader stalls
        let (a_in, mut a_out) = tokio::io::duplex(4096);
        let (mut b_in, b_out) = tokio::io::duplex(4096);

        a_out.write_all(b"partial").await.unwrap();
        let handle =
            tokio::spawn(async move { relay_a_to_b(a_in, b_out, IDLE_RELAY_TIMEOUT).await });

        // Verify idle timeout shuts down the relay after forwarding partial bytes
        let mut out_buf = Vec::new();
        b_in.read_to_end(&mut out_buf).await.unwrap();
        let sent = handle.await.unwrap();
        assert_eq!(sent, 7);
        assert_eq!(out_buf, b"partial");
    }

    #[tokio::test(start_paused = true)]
    async fn relay_b_to_a_breaks_and_shuts_down_on_idle_timeout() {
        // Write a partial HTTP response while keeping the origin writer open
        let (input_read, mut input_write) = tokio::io::duplex(4096);
        let (mut output_read, output_write) = tokio::io::duplex(4096);

        input_write
            .write_all(b"HTTP/1.1 200 OK\r\n\r\nchunk")
            .await
            .unwrap();
        let handle = tokio::spawn(async move {
            relay_b_to_a(input_read, output_write, IDLE_RELAY_TIMEOUT).await
        });

        // Verify idle timeout closes the downstream writer and preserves status
        let mut out_buf = Vec::new();
        output_read.read_to_end(&mut out_buf).await.unwrap();
        let (bytes_out, status) = handle.await.unwrap();
        assert_eq!(status, 200);
        assert_eq!(bytes_out, out_buf.len() as u64);
        assert_eq!(out_buf, b"HTTP/1.1 200 OK\r\n\r\nchunk");
    }

    #[tokio::test(start_paused = true)]
    async fn relay_halves_connect_exits_on_idle_timeout_without_hanging() {
        // Start an idle CONNECT relay over split duplex streams
        let (client_proxy_side, mut client_peer) = tokio::io::duplex(4096);
        let (origin_proxy_side, _origin_peer) = tokio::io::duplex(4096);
        let (client_read, client_write) = tokio::io::split(client_proxy_side);
        let (origin_read, origin_write) = tokio::io::split(origin_proxy_side);
        let (_sd_tx, sd_rx) = watch::channel(false);

        let relay_fut = tokio::spawn(async move {
            relay_halves(
                origin_read,
                origin_write,
                client_read,
                client_write,
                true,
                sd_rx,
                IDLE_RELAY_TIMEOUT,
            )
            .await
        });

        // Verify CONNECT banner arrives and the tunnel exits cleanly on idle timeout
        let mut ack = [0u8; CONNECT_OK.len()];
        client_peer.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, CONNECT_OK);

        let mut trailing = Vec::new();
        client_peer.read_to_end(&mut trailing).await.unwrap();
        assert!(trailing.is_empty());

        let res = relay_fut.await.unwrap();
        assert_eq!(res.bytes_in, 0);
        assert_eq!(res.bytes_out, 0);
    }

    #[tokio::test]
    async fn handle_client_logs_started_and_terminal_entries_for_http_ok_and_tracks_stats() {
        // Spawn a mock local HTTP origin server
        let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            let (mut sock, _) = origin.accept().await.unwrap();
            let mut req_buf = [0u8; 1024];
            let _ = sock.read(&mut req_buf).await.unwrap();
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
                .await
                .unwrap();
            let _ = sock.shutdown().await;
        });

        // Send a proxied GET request and read the full response
        let (mut client, server_task, _sd_tx, log_rx, stats) =
            spawn_proxy_client_pair(Timeouts::default()).await;

        let req = format!(
            "GET http://127.0.0.1:{}/hello HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            origin_addr.port(),
            origin_addr.port()
        );
        client.write_all(req.as_bytes()).await.unwrap();

        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        origin_task.await.unwrap();
        server_task.await.unwrap().unwrap();

        // Verify connection counters and both started and terminal log entries
        assert_eq!(stats.active(), 0);
        assert_eq!(stats.peak(), 1);

        let entries: Vec<Entry> = log_rx.try_iter().collect();
        assert_eq!(entries.len(), 2, "expected started + terminal entries: {entries:?}");

        assert!(!entries[0].is_terminal);
        assert_eq!(entries[0].outcome, "started");
        assert_eq!(entries[0].status, 0);

        assert!(entries[1].is_terminal);
        assert_eq!(entries[1].outcome, "ok");
        assert_eq!(entries[1].status, 200);
        assert_eq!(entries[1].protocol, "HTTP");
        assert_eq!(entries[1].host, "127.0.0.1");
        assert_eq!(entries[1].port, origin_addr.port());
        assert!(entries[1].bytes_in > 0);
        assert_eq!(entries[1].bytes_out, resp.len() as u64);
    }

    #[tokio::test]
    async fn handle_client_logs_terminal_entry_for_connect_tunnel() {
        // Spawn a mock TCP echo origin for CONNECT tunnel testing
        let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            let (mut sock, _) = origin.accept().await.unwrap();
            let mut got = Vec::new();
            sock.read_to_end(&mut got).await.unwrap();
            sock.write_all(b"pong").await.unwrap();
            let _ = sock.shutdown().await;
            got
        });

        // Open a CONNECT tunnel, exchange ping and pong bytes, and close
        let (mut client, server_task, _sd_tx, log_rx, _stats) =
            spawn_proxy_client_pair(Timeouts::default()).await;

        let req = format!(
            "CONNECT 127.0.0.1:{0} HTTP/1.1\r\nHost: 127.0.0.1:{0}\r\n\r\n",
            origin_addr.port()
        );
        client.write_all(req.as_bytes()).await.unwrap();

        let mut ack = [0u8; CONNECT_OK.len()];
        client.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, CONNECT_OK);

        client.write_all(b"ping").await.unwrap();
        let _ = client.shutdown().await;

        // Verify echoed bytes and both started and terminal tunnel log entries
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"pong");
        assert_eq!(origin_task.await.unwrap(), b"ping");
        server_task.await.unwrap().unwrap();

        let entries: Vec<Entry> = log_rx.try_iter().collect();
        assert_eq!(entries.len(), 2);
        assert!(!entries[0].is_terminal);
        assert_eq!(entries[0].outcome, "started");

        assert!(entries[1].is_terminal);
        assert_eq!(entries[1].protocol, "TLS");
        assert_eq!(entries[1].method, "CONNECT");
        assert_eq!(entries[1].status, 0);
        assert_eq!(entries[1].outcome, "ok");
        assert!(entries[1].bytes_in >= 4);
        assert_eq!(entries[1].bytes_out, 4);
    }

    #[tokio::test]
    async fn handle_client_logs_terminal_entries_for_400_502_and_504_failures() {
        // Verify terminal log entry for 400 Bad Request
        {
            let (mut client, server_task, _sd_tx, log_rx, _stats) =
                spawn_proxy_client_pair(Timeouts::default()).await;
            client.write_all(b"BAD\r\n\r\n").await.unwrap();
            let mut raw = Vec::new();
            client.read_to_end(&mut raw).await.unwrap();
            server_task.await.unwrap().unwrap();

            let entries: Vec<Entry> = log_rx.try_iter().collect();
            assert_eq!(entries.len(), 1);
            assert!(entries[0].is_terminal);
            assert_eq!(entries[0].status, 400);
            assert_eq!(entries[0].outcome, "bad_request");
            assert_eq!(entries[0].host, "-");
            assert_eq!(entries[0].bytes_out, raw.len() as u64);
        }

        // Verify terminal log entry for 502 Bad Gateway when target port is closed
        {
            let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let closed_port = closed.local_addr().unwrap().port();
            drop(closed);

            let (mut client, server_task, _sd_tx, log_rx, _stats) =
                spawn_proxy_client_pair(Timeouts::default()).await;
            let req = format!(
                "GET http://127.0.0.1:{closed_port}/fail HTTP/1.1\r\nHost: 127.0.0.1:{closed_port}\r\n\r\n"
            );
            client.write_all(req.as_bytes()).await.unwrap();
            let mut raw = Vec::new();
            client.read_to_end(&mut raw).await.unwrap();
            server_task.await.unwrap().unwrap();

            let entries: Vec<Entry> = log_rx.try_iter().collect();
            assert_eq!(entries.len(), 1);
            assert!(entries[0].is_terminal);
            assert_eq!(entries[0].status, 502);
            assert_eq!(entries[0].outcome, "connect_failed");
            assert_eq!(entries[0].host, "127.0.0.1");
            assert_eq!(entries[0].port, closed_port);
            assert!(entries[0].bytes_in > 0);
            assert_eq!(entries[0].bytes_out, raw.len() as u64);
        }

        // Verify terminal log entry for 504 Gateway Timeout on request read timeout
        {
            let timeouts = Timeouts {
                request_read: std::time::Duration::from_millis(40),
                ..Timeouts::default()
            };
            let (mut client, server_task, _sd_tx, log_rx, _stats) =
                spawn_proxy_client_pair(timeouts).await;
            client.write_all(b"GET http://example.com/").await.unwrap();
            let mut raw = Vec::new();
            client.read_to_end(&mut raw).await.unwrap();
            server_task.await.unwrap().unwrap();

            let entries: Vec<Entry> = log_rx.try_iter().collect();
            assert_eq!(entries.len(), 1);
            assert!(entries[0].is_terminal);
            assert_eq!(entries[0].status, 504);
            assert_eq!(entries[0].outcome, "timeout");
            assert_eq!(entries[0].bytes_out, raw.len() as u64);
        }
    }

    #[tokio::test]
    async fn connection_stats_tracks_concurrent_peak_across_handlers() {
        // Bind listener and clone shared handles for two concurrent connections
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (log_tx, _log_rx) = std::sync::mpsc::channel();
        let (sd_tx, sd_rx) = watch::channel(false);
        let stats = Arc::new(ConnectionStats::new());

        let s1 = stats.clone();
        let tx1 = log_tx.clone();
        let rx1 = sd_rx.clone();
        let s2 = stats.clone();
        let tx2 = log_tx.clone();
        let rx2 = sd_rx.clone();

        // Accept two simultaneous client connections into handle_client tasks
        let accept_task = tokio::spawn(async move {
            let filter = Arc::new(FilterConfig::allow_all());
            let (stream1, _) = listener.accept().await.unwrap();
            let h1 = tokio::spawn(handle_client(
                stream1,
                tx1,
                rx1,
                Timeouts::default(),
                s1,
                filter.clone(),
            ));
            let (stream2, _) = listener.accept().await.unwrap();
            let h2 = tokio::spawn(handle_client(
                stream2,
                tx2,
                rx2,
                Timeouts::default(),
                s2,
                filter,
            ));
            (h1, h2)
        });

        // Connect both clients and verify active and peak counters reach two
        let c1 = TcpStream::connect(addr).await.unwrap();
        let c2 = TcpStream::connect(addr).await.unwrap();
        let (h1, h2) = accept_task.await.unwrap();

        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        assert_eq!(stats.active(), 2);
        assert_eq!(stats.peak(), 2);

        // Shut down both handlers and verify active returns to zero while peak stays two
        drop(c1);
        drop(c2);
        let _ = sd_tx.send(true);
        h1.await.unwrap().unwrap();
        h2.await.unwrap().unwrap();

        assert_eq!(stats.active(), 0);
        assert_eq!(stats.peak(), 2);
    }

    #[test]
    fn filter_resolved_addrs_rejects_when_any_ip_is_private_or_rule_blocked() {
        // Build a filter config with both CIDR blocking and private IP blocking
        let rules = crate::filter::FilterRules::parse("203.0.113.0/24\n").unwrap();
        let cfg = crate::filter::FilterConfig {
            rules,
            block_private_ips: true,
            connect_ports: crate::filter::ConnectPorts::Any,
        };

        // Verify mixed public and private IP results are rejected
        let mixed: Vec<std::net::SocketAddr> = vec![
            "93.184.216.34:443".parse().unwrap(),
            "127.0.0.1:443".parse().unwrap(),
        ];
        assert!(matches!(
            filter_resolved_addrs(mixed, &cfg),
            Err(ProxyError::Forbidden(_))
        ));

        // Verify rule blocked public IP results are rejected
        let rule_blocked: Vec<std::net::SocketAddr> = vec!["203.0.113.42:80".parse().unwrap()];
        assert!(matches!(
            filter_resolved_addrs(rule_blocked, &cfg),
            Err(ProxyError::Forbidden(_))
        ));

        // Verify clean public IP results pass through unchanged
        let public: Vec<std::net::SocketAddr> = vec!["93.184.216.34:443".parse().unwrap()];
        let allowed = filter_resolved_addrs(public.clone(), &cfg).unwrap();
        assert_eq!(allowed, public);
    }

    #[tokio::test]
    async fn handle_client_blocks_disallowed_connect_port_with_403_and_logs_blocked() {
        // Send a CONNECT request for port 22 under the default port allowlist
        let (mut client, server_task, _sd_tx, log_rx, _stats) =
            spawn_proxy_client_pair_with_filter(
                Timeouts::default(),
                Arc::new(crate::filter::FilterConfig::default()),
            )
            .await;

        client
            .write_all(b"CONNECT example.com:22 HTTP/1.1\r\nHost: example.com:22\r\n\r\n")
            .await
            .unwrap();

        // Read the reply and wait for the handler task to finish
        let mut raw = Vec::new();
        client.read_to_end(&mut raw).await.unwrap();
        server_task.await.unwrap().unwrap();

        // Verify 403 Forbidden response and blocked terminal log entry
        let text = String::from_utf8(raw).unwrap();
        assert!(
            text.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "unexpected response: {text}"
        );
        assert!(text.contains("Connection: close\r\n"));

        let entries: Vec<Entry> = log_rx.try_iter().collect();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].is_terminal);
        assert_eq!(entries[0].status, 403);
        assert_eq!(entries[0].outcome, "blocked");
        assert_eq!(entries[0].protocol, "TLS");
        assert_eq!(entries[0].port, 22);
    }

    #[tokio::test]
    async fn handle_client_allows_configured_connect_port() {
        // Start a mock origin listener and allow only its port in CONNECT policy
        let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            let (mut sock, _) = origin.accept().await.unwrap();
            let _ = sock.shutdown().await;
        });

        let filter = Arc::new(crate::filter::FilterConfig {
            rules: crate::filter::FilterRules::default(),
            block_private_ips: false,
            connect_ports: crate::filter::ConnectPorts::parse(&origin_addr.port().to_string())
                .unwrap(),
        });
        let (mut client, server_task, _sd_tx, log_rx, _stats) =
            spawn_proxy_client_pair_with_filter(Timeouts::default(), filter).await;

        // Send a CONNECT request for the allowed port and verify tunnel establishment
        let req = format!(
            "CONNECT 127.0.0.1:{0} HTTP/1.1\r\nHost: 127.0.0.1:{0}\r\n\r\n",
            origin_addr.port()
        );
        client.write_all(req.as_bytes()).await.unwrap();

        let mut ack = [0u8; CONNECT_OK.len()];
        client.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, CONNECT_OK);
        let _ = client.shutdown().await;

        origin_task.await.unwrap();
        server_task.await.unwrap().unwrap();

        let entries: Vec<Entry> = log_rx.try_iter().collect();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].outcome, "ok");
    }

    #[tokio::test]
    async fn handle_client_blocks_rule_matched_http_and_connect_with_403() {
        // Parse blocklist rules covering exact host and wildcard domain patterns
        let rules = crate::filter::FilterRules::parse("blocked.test\n*.ads.example\n").unwrap();
        let filter = Arc::new(crate::filter::FilterConfig {
            rules,
            block_private_ips: false,
            connect_ports: crate::filter::ConnectPorts::default(),
        });

        // Verify direct HTTP request matching an exact host rule returns 403
        {
            let (mut client, server_task, _sd_tx, log_rx, _stats) =
                spawn_proxy_client_pair_with_filter(Timeouts::default(), filter.clone()).await;
            client
                .write_all(b"GET http://blocked.test/secret HTTP/1.1\r\nHost: blocked.test\r\n\r\n")
                .await
                .unwrap();

            let mut raw = Vec::new();
            client.read_to_end(&mut raw).await.unwrap();
            server_task.await.unwrap().unwrap();

            let text = String::from_utf8(raw).unwrap();
            assert!(text.starts_with("HTTP/1.1 403 Forbidden\r\n"));

            let entries: Vec<Entry> = log_rx.try_iter().collect();
            assert_eq!(entries.len(), 1);
            assert!(entries[0].is_terminal);
            assert_eq!(entries[0].protocol, "HTTP");
            assert_eq!(entries[0].status, 403);
            assert_eq!(entries[0].outcome, "blocked");
            assert_eq!(entries[0].host, "blocked.test");
        }

        // Verify CONNECT request matching a wildcard domain rule returns 403
        {
            let (mut client, server_task, _sd_tx, log_rx, _stats) =
                spawn_proxy_client_pair_with_filter(Timeouts::default(), filter).await;
            client
                .write_all(
                    b"CONNECT sub.ads.example:443 HTTP/1.1\r\nHost: sub.ads.example:443\r\n\r\n",
                )
                .await
                .unwrap();

            let mut raw = Vec::new();
            client.read_to_end(&mut raw).await.unwrap();
            server_task.await.unwrap().unwrap();

            let text = String::from_utf8(raw).unwrap();
            assert!(text.starts_with("HTTP/1.1 403 Forbidden\r\n"));

            let entries: Vec<Entry> = log_rx.try_iter().collect();
            assert_eq!(entries.len(), 1);
            assert!(entries[0].is_terminal);
            assert_eq!(entries[0].protocol, "TLS");
            assert_eq!(entries[0].status, 403);
            assert_eq!(entries[0].outcome, "blocked");
            assert_eq!(entries[0].host, "sub.ads.example");
        }
    }

    #[tokio::test]
    async fn handle_client_ssrf_blocks_private_ip_and_localhost_dns_resolution() {
        // Bind a local target socket and enable private IP blocking
        let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin.local_addr().unwrap().port();
        let filter = Arc::new(crate::filter::FilterConfig {
            rules: crate::filter::FilterRules::default(),
            block_private_ips: true,
            connect_ports: crate::filter::ConnectPorts::Any,
        });

        // Verify literal loopback IP target is blocked with 403 Forbidden
        {
            let (mut client, server_task, _sd_tx, log_rx, _stats) =
                spawn_proxy_client_pair_with_filter(Timeouts::default(), filter.clone()).await;
            let req = format!(
                "GET http://127.0.0.1:{origin_port}/admin HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
            );
            client.write_all(req.as_bytes()).await.unwrap();

            let mut raw = Vec::new();
            client.read_to_end(&mut raw).await.unwrap();
            server_task.await.unwrap().unwrap();

            let text = String::from_utf8(raw).unwrap();
            assert!(text.starts_with("HTTP/1.1 403 Forbidden\r\n"));

            let entries: Vec<Entry> = log_rx.try_iter().collect();
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].status, 403);
            assert_eq!(entries[0].outcome, "blocked");
        }

        // Verify hostname resolving to loopback via DNS is blocked with 403 Forbidden
        {
            let (mut client, server_task, _sd_tx, log_rx, _stats) =
                spawn_proxy_client_pair_with_filter(Timeouts::default(), filter).await;
            let req = format!(
                "GET http://localhost:{origin_port}/admin HTTP/1.1\r\nHost: localhost:{origin_port}\r\n\r\n"
            );
            client.write_all(req.as_bytes()).await.unwrap();

            let mut raw = Vec::new();
            client.read_to_end(&mut raw).await.unwrap();
            server_task.await.unwrap().unwrap();

            let text = String::from_utf8(raw).unwrap();
            assert!(
                text.starts_with("HTTP/1.1 403 Forbidden\r\n"),
                "unexpected response for localhost SSRF: {text}"
            );

            let entries: Vec<Entry> = log_rx.try_iter().collect();
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].status, 403);
            assert_eq!(entries[0].outcome, "blocked");
        }

        // Keep the origin socket alive until both SSRF checks complete
        drop(origin);
    }

    #[tokio::test]
    async fn handle_client_forwards_chunked_post_request_end_to_end() {
        // Spawn a mock origin server that captures the decoded request bytes
        let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin.local_addr().unwrap().port();
        let origin_task = tokio::spawn(async move {
            let (mut sock, _) = origin.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 512];
            loop {
                let n = sock.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if let Some(hdr_end) = crate::http::find_subsequence(&buf, b"\r\n\r\n") {
                    let body_len = buf.len() - (hdr_end + 4);
                    if body_len >= 11 {
                        break;
                    }
                }
            }
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
            let _ = sock.shutdown().await;
            buf
        });

        // Send a chunked POST request through the proxy
        let (mut client, server_task, _sd_tx, log_rx, _stats) =
            spawn_proxy_client_pair(Timeouts::default()).await;

        let req = format!(
            "POST http://127.0.0.1:{origin_port}/chunked HTTP/1.1\r\n\
             Host: 127.0.0.1:{origin_port}\r\n\
             Transfer-Encoding: chunked\r\n\r\n\
             5\r\nhello\r\n\
             6\r\n world\r\n\
             0\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();

        // Read the response and wait for origin and proxy tasks
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        let origin_received = origin_task.await.unwrap();
        server_task.await.unwrap().unwrap();

        // Verify origin received content length framing and client received 200 OK
        let origin_text = String::from_utf8(origin_received).unwrap();
        assert!(origin_text.starts_with("POST /chunked HTTP/1.1\r\n"));
        assert!(origin_text.contains("Content-Length: 11\r\n"));
        assert!(!origin_text.to_ascii_lowercase().contains("transfer-encoding"));
        assert!(origin_text.ends_with("\r\n\r\nhello world"));
        assert!(String::from_utf8(resp).unwrap().ends_with("ok"));

        let entries: Vec<Entry> = log_rx.try_iter().collect();
        assert_eq!(entries.len(), 2);
        assert!(entries[1].is_terminal);
        assert_eq!(entries[1].status, 200);
        assert_eq!(entries[1].outcome, "ok");
    }
}
