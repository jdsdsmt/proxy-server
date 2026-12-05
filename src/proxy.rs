//! Per-connection handling and the bidirectional relay.
//!
//! [`handle_client`] reads a request using [`http::Http::parse`], connects to
//! the target server, forwards the request or opens a CONNECT tunnel, relays
//! bytes until the connection closes or shutdown triggers, and logs the result.

use crate::http::{Http, Target};
use crate::logger::{Entry, LogSender, local_time, now_ms};
use std::future::Future;
use std::time::Duration;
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
        Self {
            request_read: REQUEST_READ_TIMEOUT,
            connect: CONNECT_TIMEOUT,
            idle_relay: IDLE_RELAY_TIMEOUT,
        }
    }
}

/// Bytes held in the request read-buffer before we give up.
///
/// HTTP request headers and moderate bodies fit comfortably inside 1 MiB.
const MAX_REQUEST_BUFFER: usize = 1 << 20;

/// Typed proxy failure modes mapped to client-facing HTTP error responses.
#[derive(Debug)]
enum ProxyError {
    /// Request was malformed or exceeded `MAX_REQUEST_BUFFER` (`400 Bad Request`).
    BadRequest(&'static str),
    /// Upstream connection or write failed (`502 Bad Gateway`).
    BadGateway(String),
    /// Reading client request or connecting upstream timed out (`504 Gateway Timeout`).
    GatewayTimeout(&'static str),
    /// Client socket I/O failed before a response could be sent.
    ClientIo(std::io::Error),
}

/// Send a plain-text HTTP error response and shut down the client write half.
async fn send_error_response<W>(
    stream: &mut W,
    status: u16,
    reason: &str,
    msg: &str,
) -> std::io::Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: text/plain\r\n\
         Content-Length: {len}\r\n\
         Connection: close\r\n\
         \r\n\
         {msg}",
        len = msg.len(),
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    stream.shutdown().await
}

/// Map a [`ProxyError`] to an HTTP error response when applicable.
async fn handle_proxy_error(stream: &mut TcpStream, err: ProxyError) -> std::io::Result<()> {
    match err {
        ProxyError::BadRequest(msg) => {
            let _ = send_error_response(stream, 400, "Bad Request", msg).await;
            Ok(())
        }
        ProxyError::BadGateway(msg) => {
            let _ = send_error_response(stream, 502, "Bad Gateway", &msg).await;
            Ok(())
        }
        ProxyError::GatewayTimeout(msg) => {
            let _ = send_error_response(stream, 504, "Gateway Timeout", msg).await;
            Ok(())
        }
        ProxyError::ClientIo(e) => Err(e),
    }
}

/// Wait until the shutdown watch channel signals true or closes.
async fn wait_for_shutdown(shutdown: &mut watch::Receiver<bool>) {
    // Return right away if shutdown already fired, otherwise wait for an update.
    if *shutdown.borrow() {
        return;
    }
    while shutdown.changed().await.is_ok() {
        if *shutdown.borrow() {
            return;
        }
    }
}

/// Per-connection async handler.
///
/// Runs inside its own Tokio task so a slow client or origin never stalls other
/// connections.
pub async fn handle_client(
    stream: TcpStream,
    log_tx: LogSender,
    shutdown: watch::Receiver<bool>,
    timeouts: Timeouts,
) -> std::io::Result<()> {
    handle_client_inner(stream, log_tx, shutdown, timeouts, connect_to).await
}

/// Core client handler parameterized over the upstream connector for testing.
async fn handle_client_inner<F, Fut>(
    mut stream: TcpStream,
    log_tx: LogSender,
    mut shutdown: watch::Receiver<bool>,
    timeouts: Timeouts,
    connect_fn: F,
) -> std::io::Result<()>
where
    F: FnOnce(Target, u16) -> Fut,
    Fut: Future<Output = std::io::Result<TcpStream>>,
{
    let client = peer_label(&stream)?;

    // Read and parse the inbound request, stopping early on shutdown.
    let request = tokio::select! {
        res = read_request(&mut stream, timeouts.request_read) => match res {
            Ok(Some(req)) => req,
            Ok(None) => return Ok(()), // Client connected but sent nothing usable.
            Err(err) => return handle_proxy_error(&mut stream, err).await,
        },
        () = wait_for_shutdown(&mut shutdown) => return Ok(()),
    };

    let is_connect = request.method.eq_ignore_ascii_case("CONNECT");

    // Count inbound bytes from the request line, headers, body, and line break.
    let bytes_in = request.request_line.len() + request.headers.len() + request.body.len() + 2;

    // Connect to the target server within connect timeout, stopping early on shutdown.
    let target = request.target.clone();
    let port = target.effective_port(is_connect);
    let mut outbound = tokio::select! {
        res = tokio::time::timeout(timeouts.connect, connect_fn(target, port)) => match res {
            Ok(Ok(conn)) => conn,
            Ok(Err(e)) => {
                return handle_proxy_error(
                    &mut stream,
                    ProxyError::BadGateway(format!("upstream connection failed: {e}")),
                )
                .await;
            }
            Err(_) => {
                return handle_proxy_error(
                    &mut stream,
                    ProxyError::GatewayTimeout("upstream connect timed out"),
                )
                .await;
            }
        },
        () = wait_for_shutdown(&mut shutdown) => return Ok(()),
    };

    // Send the rewritten request immediately for direct HTTP connections.
    if !is_connect {
        let req_bytes = build_inbound_request(&request);
        if let Err(e) = outbound.write_all(&req_bytes).await {
            return handle_proxy_error(
                &mut stream,
                ProxyError::BadGateway(format!("upstream write failed: {e}")),
            )
            .await;
        }
    }

    // Capture the destination port for logging before we split the sockets.
    let destination_port = outbound.peer_addr().ok().map(|a| a.port()).unwrap_or(port);
    let path = request_path(&request);

    // Log the request right away so long-lived CONNECT tunnels show up immediately.
    let request_entry = Entry {
        timestamp_ms: now_ms(),
        local_time: local_time(),
        client: client.clone(),
        host: request.target.host.clone(),
        port: destination_port,
        protocol: if is_connect { "TLS" } else { "HTTP" },
        method: request.method.clone(),
        path: path.clone(),
        bytes_in: bytes_in as u64,
        bytes_out: 0,
        status: 0,
    };
    let _ = log_tx.send(request_entry);

    // Split both sockets, relay traffic in both directions, and log completion.
    let relay_result = relay_streams(
        stream,
        outbound,
        is_connect,
        shutdown,
        timeouts.idle_relay,
    )
    .await;

    // Log the completed request with final byte counts and HTTP status.
    let response_entry = Entry {
        timestamp_ms: now_ms(),
        local_time: local_time(),
        client,
        host: request.target.host,
        port: destination_port,
        protocol: if is_connect { "TLS" } else { "HTTP" },
        method: request.method,
        path,
        bytes_in: relay_result.bytes_in,
        bytes_out: relay_result.bytes_out,
        status: relay_result.status,
    };
    let _ = log_tx.send(response_entry);
    Ok(())
}

/// Summary of a finished relay, captured for logging.
struct RelayResult {
    bytes_in: u64,
    bytes_out: u64,
    status: u16,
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
    // Split both streams so read and write directions can run concurrently.
    let (origin_read, origin_write) = origin.into_split();
    let (client_read, client_write) = client.into_split();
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

/// Core bidirectional relay operating on already-split read and write halves so
/// it can be tested with real TcpStreams or in-memory duplex pipes.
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
    // For CONNECT, tell the client the tunnel is open before starting the
    // relay task so the client begins its TLS handshake.
    if is_connect {
        if let Err(e) = client_write.write_all(CONNECT_OK).await {
            eprintln!("failed to send CONNECT_OK: {e}");
            return RelayResult {
                bytes_in: 0,
                bytes_out: 0,
                status: 0,
            };
        }
        let _ = client_write.flush().await;
    }

    // Relay origin to client on its own task.
    let mut origin_task =
        tokio::spawn(async move { relay_b_to_a(origin_read, client_write, idle_timeout).await });

    if is_connect {
        // Relay client to origin for CONNECT tunnels.
        let mut client_task =
            tokio::spawn(async move { relay_a_to_b(client_read, origin_write, idle_timeout).await });

        // Wait for both tunnel directions to finish, or abort them on shutdown.
        tokio::select! {
            () = wait_for_shutdown(&mut shutdown) => {
                origin_task.abort();
                client_task.abort();
                let (bytes_out, status) = origin_task.await.unwrap_or((0, 0));
                let bytes_in = client_task.await.unwrap_or(0);
                RelayResult { bytes_in, bytes_out, status }
            }
            (origin_res, client_res) = async { tokio::join!(&mut origin_task, &mut client_task) } => {
                let (bytes_out, status) = origin_res.unwrap_or((0, 0));
                let bytes_in = client_res.unwrap_or(0);
                RelayResult { bytes_in, bytes_out, status }
            }
        }
    } else {
        // For direct HTTP the request was already sent, so drop the unused upload halves.
        drop(client_read);
        drop(origin_write);

        // Wait for the origin response to finish, or abort on shutdown.
        tokio::select! {
            () = wait_for_shutdown(&mut shutdown) => {
                origin_task.abort();
                let (bytes_out, status) = origin_task.await.unwrap_or((0, 0));
                RelayResult { bytes_in: 0, bytes_out, status }
            }
            origin_res = &mut origin_task => {
                let (bytes_out, status) = origin_res.unwrap_or((0, 0));
                RelayResult { bytes_in: 0, bytes_out, status }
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
    let mut buf = [0u8; 8192];
    let mut bytes_out: u64 = 0;
    let mut status_out: u16 = 0;
    let mut saw_first = false;

    // Copy response chunks and inspect the first chunk for an HTTP status code.
    loop {
        match tokio::time::timeout(idle_timeout, from.read(&mut buf)).await {
            Ok(Ok(0)) | Err(_) => {
                let _ = to.shutdown().await;
                break;
            }
            Ok(Ok(n)) => {
                if !saw_first {
                    if let Some(code) = try_parse_status(&buf[..n]) {
                        status_out = code;
                    }
                    saw_first = true;
                }
                bytes_out += n as u64;
                if to.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
            Ok(Err(_)) => break,
        }
    }
    (bytes_out, status_out)
}

/// Copy bytes from `a` to `b` until EOF or idle timeout, shut down the write half,
/// and return the byte count.
async fn relay_a_to_b<R, W>(mut a: R, mut b: W, idle_timeout: Duration) -> u64
where
    R: tokio::io::AsyncRead + std::marker::Unpin,
    W: tokio::io::AsyncWrite + std::marker::Unpin,
{
    let mut buf = [0u8; 8192];
    let mut sent: u64 = 0;

    // Forward client chunks until EOF, idle timeout, or write failure.
    loop {
        match tokio::time::timeout(idle_timeout, a.read(&mut buf)).await {
            Ok(Ok(0)) | Err(_) => {
                let _ = b.shutdown().await;
                return sent;
            }
            Ok(Ok(n)) => {
                sent += n as u64;
                if b.write_all(&buf[..n]).await.is_err() {
                    return sent;
                }
            }
            Ok(Err(_)) => return sent,
        }
    }
}

/// Read from the client within `timeout` until a complete request is available.
async fn read_request(
    stream: &mut TcpStream,
    timeout: Duration,
) -> Result<Option<Http>, ProxyError> {
    tokio::time::timeout(timeout, read_request_loop(stream))
        .await
        .unwrap_or(Err(ProxyError::GatewayTimeout("request read timed out")))
}

/// Inner read loop buffered until `Http::parse` succeeds or rejects the input.
async fn read_request_loop(stream: &mut TcpStream) -> Result<Option<Http>, ProxyError> {
    let mut buffer = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];

    // Buffer incoming chunks until a complete HTTP request can be parsed.
    loop {
        match stream.read(&mut chunk).await {
            Ok(0) => {
                if buffer.is_empty() {
                    return Ok(None); // Clean EOF before any request bytes arrived.
                }
                return Err(ProxyError::BadRequest("incomplete HTTP request"));
            }
            Ok(n) => {
                buffer.extend_from_slice(&chunk[..n]);
                if buffer.len() > MAX_REQUEST_BUFFER {
                    return Err(ProxyError::BadRequest("request exceeds buffer limit"));
                }
                match crate::http::Http::parse(&buffer) {
                    Ok(http) => return Ok(Some(http)),
                    Err(crate::http::ParseError::TryAgain) => continue,
                    Err(crate::http::ParseError::Malformed) => {
                        return Err(ProxyError::BadRequest("malformed HTTP request"));
                    }
                }
            }
            Err(e) => return Err(ProxyError::ClientIo(e)),
        }
    }
}

/// Connect to the resolved host and port.
async fn connect_to(target: Target, port: u16) -> std::io::Result<TcpStream> {
    let addr = format!("{}:{}", target.host, port);
    TcpStream::connect(addr).await
}

/// Combine the request line, headers, and body for the origin server.
fn build_inbound_request(req: &Http) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&req.request_line);
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&req.headers);
    out.extend_from_slice(&req.body);
    out
}

/// Best-effort parse of an HTTP status code from the start of a response.
fn try_parse_status(bytes: &[u8]) -> Option<u16> {
    // Check that the first line begins with an HTTP version prefix.
    let line = match crate::http::find_subsequence(bytes, b"\r\n") {
        Some(i) => &bytes[..i],
        None => bytes,
    };
    if !line.starts_with(b"HTTP/") {
        return None;
    }

    // Skip whitespace after the version and read the 3-digit status code.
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
    let digits = &trimmed_start[..end];
    if digits.len() != 3 || !digits.iter().all(|c| c.is_ascii_digit()) {
        return None;
    }
    std::str::from_utf8(digits).ok().and_then(|s| s.parse().ok())
}

/// Extract the path and query portion of the request target for logging.
fn request_path(req: &Http) -> String {
    // Split the request line into method, target, and version.
    let request_line = String::from_utf8_lossy(&req.request_line);
    let parts: Vec<&str> = request_line.splitn(3, ' ').collect();
    if parts.len() < 3 {
        return request_line.to_string();
    }
    let target = parts[1];
    if target.starts_with('/') {
        return target.to_string();
    }

    // Strip the scheme and host from full URLs, or drop the port on CONNECT targets.
    if let Some(after_scheme) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
    {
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
        // Keep just the bracketed IPv6 host for CONNECT logs.
        if let Some(end) = target.find(']') {
            target[..=end].to_string()
        } else {
            target.to_string()
        }
    } else if let Some(colon) = target.find(':') {
        // Drop the port from CONNECT targets for brevity.
        target[..colon].to_string()
    } else {
        target.to_string()
    }
}

/// Format the peer address and port as a string.
fn peer_label(stream: &TcpStream) -> std::io::Result<String> {
    stream.peer_addr().map(|a| a.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{Http, Target};

    fn req_line(url: &str) -> Http {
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
        let r = req_line("/xyz:123?a=1");
        assert_eq!(request_path(&r), "/xyz:123?a=1");
    }

    #[test]
    fn strips_scheme_and_host_from_absolute_form() {
        let r = req_line("http://example.com/xyz?a=1");
        assert_eq!(request_path(&r), "/xyz?a=1");
    }

    #[test]
    fn absolute_form_without_path_defaults_to_root() {
        let r = req_line("http://example.com/");
        assert_eq!(request_path(&r), "/");
    }

    #[test]
    fn connect_authority_form_drops_port() {
        let r = req_line("jdools.com:443");
        assert_eq!(request_path(&r), "jdools.com");
    }

    #[test]
    fn try_parse_status_handles_short_or_malformed_lines_without_panicking() {
        assert_eq!(try_parse_status(b"HTTP/1"), None);
        assert_eq!(try_parse_status(b"HTTP/1.1"), None);
        assert_eq!(try_parse_status(b"HTTP/1.0 404 Not Found\r\n"), Some(404));
        assert_eq!(try_parse_status(b"HTTP/1.1 200\r\n"), Some(200));
    }

    #[test]
    fn build_inbound_request_keeps_origin_form_and_strips_request_line_from_headers() {
        let raw = b"GET http://example.com/hello?a=1 HTTP/1.1\r\n\
                    Host: example.com\r\n\
                    Proxy-Connection: keep-alive\r\n\
                    X-Test: 1\r\n\r\n";
        let req = Http::parse(raw).expect("parsed");
        let built = String::from_utf8(build_inbound_request(&req)).expect("utf8");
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
        let (a_in, mut a_out) = tokio::io::duplex(4096);
        let (mut b_in, b_out) = tokio::io::duplex(4096);
        let data = b"hello from the relay";

        a_out.write_all(data).await.unwrap();
        drop(a_out);
        let handle =
            tokio::spawn(async move { relay_a_to_b(a_in, b_out, IDLE_RELAY_TIMEOUT).await });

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
        let (client_proxy_side, mut client_peer) = tokio::io::duplex(4096);
        let (origin_proxy_side, mut origin_peer) = tokio::io::duplex(4096);
        let (client_read, client_write) = tokio::io::split(client_proxy_side);
        let (origin_read, origin_write) = tokio::io::split(origin_proxy_side);
        let (_sd_tx, sd_rx) = watch::channel(false);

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

    /// Verify `relay_halves` aborts an idle CONNECT relay promptly when
    /// shutdown is signaled.
    #[tokio::test]
    async fn relay_halves_unblocks_on_shutdown_signal() {
        let (client_proxy_side, mut client_peer) = tokio::io::duplex(4096);
        let (origin_proxy_side, _origin_peer) = tokio::io::duplex(4096);
        let (client_read, client_write) = tokio::io::split(client_proxy_side);
        let (origin_read, origin_write) = tokio::io::split(origin_proxy_side);
        let (sd_tx, sd_rx) = watch::channel(false);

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

        // Client receives CONNECT_OK first, then both peers stay idle.
        let mut ack = [0u8; CONNECT_OK.len()];
        client_peer.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, CONNECT_OK);

        let _ = sd_tx.send(true);

        let res = tokio::time::timeout(std::time::Duration::from_secs(1), relay_fut)
            .await
            .expect("relay_halves hung after shutdown")
            .expect("relay task panicked");
        assert_eq!(res.bytes_out, 0);
    }

    /// Verify `relay_halves` in CONNECT mode relays traffic in both directions,
    /// propagates half-closes, and reports both `bytes_in` and `bytes_out`.
    #[tokio::test]
    async fn relay_halves_connect_tunnel_tracks_both_directions() {
        let (client_proxy_side, mut client_peer) = tokio::io::duplex(4096);
        let (origin_proxy_side, mut origin_peer) = tokio::io::duplex(4096);
        let (client_read, client_write) = tokio::io::split(client_proxy_side);
        let (origin_read, origin_write) = tokio::io::split(origin_proxy_side);
        let (_sd_tx, sd_rx) = watch::channel(false);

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

        let origin_task = tokio::spawn(async move {
            let mut req = Vec::new();
            origin_peer.read_to_end(&mut req).await.unwrap();
            origin_peer.write_all(b"server-hello").await.unwrap();
            let _ = origin_peer.shutdown().await;
            req
        });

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
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (log_tx, log_rx) = std::sync::mpsc::channel();
        let (sd_tx, sd_rx) = watch::channel(false);

        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_client(stream, log_tx, sd_rx, timeouts).await
        });

        let client = TcpStream::connect(addr).await.unwrap();
        (client, server_task, sd_tx, log_rx)
    }

    #[test]
    fn timeout_constants_match_plan_defaults() {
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
        let (mut client, mut server_side) = tokio::io::duplex(4096);
        send_error_response(&mut server_side, 502, "Bad Gateway", "upstream failed")
            .await
            .unwrap();

        let mut raw = Vec::new();
        client.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8(raw).unwrap();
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
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (log_tx, _log_rx) = std::sync::mpsc::channel();
        let (_sd_tx, sd_rx) = watch::channel(false);

        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_client(stream, log_tx, sd_rx, Timeouts::default()).await
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(b"GARBAGE REQUEST\r\n\r\n").await.unwrap();

        let mut raw = Vec::new();
        client.read_to_end(&mut raw).await.unwrap();
        server_task.await.unwrap().unwrap();

        let text = String::from_utf8(raw).unwrap();
        assert!(
            text.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "unexpected response: {text}"
        );
        assert!(text.contains("Connection: close\r\n"));
    }

    #[tokio::test]
    async fn handle_client_returns_400_when_request_exceeds_max_buffer() {
        let (mut client, server_task, _sd_tx, _log_rx) =
            spawn_proxy_client_pair(Timeouts::default()).await;

        let oversized = vec![b'A'; MAX_REQUEST_BUFFER + 16];
        let _ = client.write_all(&oversized).await;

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
        // Bind and immediately drop a listener so the port is closed.
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);

        let (mut client, server_task, _sd_tx, _log_rx) =
            spawn_proxy_client_pair(Timeouts::default()).await;

        let req = format!(
            "GET http://127.0.0.1:{closed_port}/test HTTP/1.1\r\n\
             Host: 127.0.0.1:{closed_port}\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();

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
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);

        let (mut client, server_task, _sd_tx, _log_rx) =
            spawn_proxy_client_pair(Timeouts::default()).await;

        let req = format!(
            "CONNECT 127.0.0.1:{closed_port} HTTP/1.1\r\n\
             Host: 127.0.0.1:{closed_port}\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();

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
        let timeouts = Timeouts {
            request_read: std::time::Duration::from_millis(50),
            ..Timeouts::default()
        };
        let (mut client, server_task, _sd_tx, _log_rx) = spawn_proxy_client_pair(timeouts).await;

        // Send an incomplete request header and stall.
        client.write_all(b"GET http://example.com/").await.unwrap();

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
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (log_tx, _log_rx) = std::sync::mpsc::channel();
        let (_sd_tx, sd_rx) = watch::channel(false);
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
                |_target, _port| std::future::pending::<std::io::Result<TcpStream>>(),
            )
            .await
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .await
            .unwrap();

        let mut raw = Vec::new();
        client.read_to_end(&mut raw).await.unwrap();
        server_task.await.unwrap().unwrap();

        let text = String::from_utf8(raw).unwrap();
        assert!(
            text.starts_with("HTTP/1.1 504 Gateway Timeout\r\n"),
            "unexpected response: {text}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn relay_a_to_b_breaks_and_shuts_down_on_idle_timeout() {
        let (a_in, mut a_out) = tokio::io::duplex(4096);
        let (mut b_in, b_out) = tokio::io::duplex(4096);

        a_out.write_all(b"partial").await.unwrap();
        // Keep `a_out` open so `a_in` stalls after delivering "partial".
        let handle =
            tokio::spawn(async move { relay_a_to_b(a_in, b_out, IDLE_RELAY_TIMEOUT).await });

        let mut out_buf = Vec::new();
        b_in.read_to_end(&mut out_buf).await.unwrap();
        let sent = handle.await.unwrap();
        assert_eq!(sent, 7);
        assert_eq!(out_buf, b"partial");
    }

    #[tokio::test(start_paused = true)]
    async fn relay_b_to_a_breaks_and_shuts_down_on_idle_timeout() {
        let (input_read, mut input_write) = tokio::io::duplex(4096);
        let (mut output_read, output_write) = tokio::io::duplex(4096);

        input_write
            .write_all(b"HTTP/1.1 200 OK\r\n\r\nchunk")
            .await
            .unwrap();
        // Keep `input_write` open so `input_read` stalls.
        let handle = tokio::spawn(async move {
            relay_b_to_a(input_read, output_write, IDLE_RELAY_TIMEOUT).await
        });

        let mut out_buf = Vec::new();
        output_read.read_to_end(&mut out_buf).await.unwrap();
        let (bytes_out, status) = handle.await.unwrap();
        assert_eq!(status, 200);
        assert_eq!(bytes_out, out_buf.len() as u64);
        assert_eq!(out_buf, b"HTTP/1.1 200 OK\r\n\r\nchunk");
    }

    #[tokio::test(start_paused = true)]
    async fn relay_halves_connect_exits_on_idle_timeout_without_hanging() {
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
}
