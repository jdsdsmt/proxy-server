//! Per-connection handling and the bidirectional relay.
//!
//! [`handle_client`] is the entry point for one accepted client connection.
//! Its job, in order:
//!
//! 1. Read the client request, buffering until a complete, parseable request is
//!    available (see [`http::Http::parse`]).
//! 2. Connect to the target host:port — or, for `CONNECT`, dial the TLS port and
//!    just open a raw tunnel after acknowledging the client.
//! 3. Forward the request to the origin (direct requests) and relay bytes in
//!    both directions until the connection closes.
//! 4. Emit one telemetry [`Entry`] so a log line captures the whole request.

use crate::http::{Http, Target};
use crate::logger::{Entry, LogSender, local_time, now_ms};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Status line sent back to a client after a successful CONNECT.
pub use crate::http::CONNECT_OK;

/// Bytes held in the request read-buffer before we give up.
///
/// HTTP requests are tiny; anything past ~1 MiB almost certainly means the
/// client isn't speaking plaintext HTTP to us.
const MAX_REQUEST_BUFFER: usize = 1 << 20;

/// Per-connection handler.
///
/// The one important design choice: **one OS thread per client connection**.
/// Each thread blocks on `read`/`write` for its own socket, so a slow client
/// can never stall another. (Milestone 2 swaps this for a non-blocking event
/// loop, but keeps the same per-connection mental model.)
pub async fn handle_client(
    mut stream: TcpStream,
    log_tx: LogSender,
) -> std::io::Result<()> {
    let client = peer_label(&stream)?;

    // 1. Read + parse the inbound request.
    let request = match read_request(&mut stream).await? {
        Some(req) => req,
        None => return Ok(()), // client connected but sent nothing usable
    };

    let is_connect = request.method.eq_ignore_ascii_case("CONNECT");

    // Measure client -> proxy bytes: the request line + headers + body, plus the
    // CRLF that terminates the header block.
    let bytes_in = request.request_line.len()
        + request.headers.len()
        + request.body.len()
        + 2;

    // 2. Establish the outbound connection.
    let outbound = if is_connect {
        // CONNECT: dial the TLS port. Everything after we ACK is opaque TLS.
        let target = request.target.clone();
        let port = target.effective_port(true);
        connect_to(&target, port).await?
    } else {
        // Direct: send the rebuilt request to the origin.
        let target = request.target.clone();
        let port = target.effective_port(false);
        let mut origin = connect_to(&target, port).await?;
        let req_bytes = build_inbound_request(&request);
        origin.write_all(&req_bytes).await?;
        origin
    };

    // Capture the destination port for telemetry before we split the sockets.
    let destination_port = outbound.peer_addr().ok().map(|a| a.port()).unwrap_or(0);
    let path = request_path(&request);

    // 3 + 4. Split each socket into read/write halves, relay both directions on
    //    their own async tasks, then build telemetry and tear down.
    let relay_status = relay_streams(stream, outbound, is_connect).await;

    let entry = Entry {
        timestamp_ms: now_ms(),
        local_time: local_time(),
        client,
        host: request.target.host,
        port: destination_port,
        protocol: if is_connect { "TLS" } else { "HTTP" },
        method: request.method,
        path,
        bytes_in: bytes_in as u64,
        bytes_out: relay_status.bytes_out,
        status: relay_status.status,
    };
    let _ = log_tx.send(entry);
    Ok(())
}

/// A result of the relay, captured for telemetry.
struct RelayResult {
    bytes_out: u64,
    status: u16,
}

/// Split both sockets and relay: origin→client and client→origin.
///
/// origin→client runs on an async task; for a CONNECT tunnel we also spawn
/// client→origin on a second async task (so a slow client can't stall the TLS
/// stream). For a direct request we only relay origin→client (the request was
/// already sent before this call). Returns a [`RelayResult`] summarizing the run
/// for telemetry.
async fn relay_streams(
    client: TcpStream,
    origin: TcpStream,
    is_connect: bool,
) -> RelayResult {
    // Split each socket into owned read/write halves so each direction can own
    // its own handle without a borrow escaping into a task. A single TCP socket
    // allows simultaneous read and write on those halves.
    let (origin_read, origin_write) = origin.into_split();
    let (client_read, mut client_write) = client.into_split();
    // We keep these half-handles alive until the relay tasks finish, then drop
    // them so the socket closes cleanly once the last relay handle is gone
    // (this is the graceful teardown).

    // For CONNECT, tell the client the tunnel is open *before* we hand the
    // client write-half to the relay task. Without this ACK the client will
    // never begin the TLS handshake.
    if is_connect {
        if let Err(e) = client_write.write_all(CONNECT_OK).await {
            eprintln!("failed to send CONNECT_OK: {e}");
            return RelayResult { bytes_out: 0, status: 0 };
        }
        let _ = client_write.flush().await;
    }

    // origin → client, on a dedicated async task.
    let origin_task = tokio::spawn(async move { relay_b_to_a(origin_read, client_write).await });

    // client → origin, only for CONNECT tunnels (the full request was already
    // sent to the origin for direct requests).
    let client_task = if is_connect {
        Some(tokio::spawn(async move { relay_a_to_b(client_read, origin_write).await }))
    } else {
        None
    };

    // Wait for both relay directions. `join!` is used via `.await` on the joined
    // tasks; once both finish, every local half-handle falls out of scope here,
    // closing the sockets — the graceful teardown.
    let origin_result = origin_task.await;
    if let Some(client_task) = client_task {
        let _ = client_task.await;
    }

    // Propagate any relay panic as an error; otherwise summarize the run.
    let (bytes_out, status) = match origin_result {
        Ok(result) => result,
        Err(_) => (0, 0),
    };

    RelayResult { bytes_out, status }
}

/// Read from `from` and write to `to` until `from` closes.
///
/// Returns `(bytes_out, status)` where `status` is only meaningful for plaintext
/// HTTP responses (0 for TLS).
async fn relay_b_to_a<R, W>(
    mut from: R,
    mut to: W,
) -> (u64, u16)
where
    R: tokio::io::AsyncRead + std::marker::Unpin,
    W: tokio::io::AsyncWrite + std::marker::Unpin,
{
    let mut buf = [0u8; 8192];
    let mut bytes_out: u64 = 0;
    let mut status_out: u16 = 0;
    let mut saw_first = false;

    loop {
        match from.read(&mut buf).await {
            Ok(0) => break, // the source closed; done
            Ok(n) => {
                if !saw_first {
                    if let Some(code) = try_parse_status(&buf[..n]) {
                        status_out = code;
                    }
                    saw_first = true;
                }
                bytes_out += n as u64;
                if to.write_all(&buf[..n]).await.is_err() {
                    break; // destination closed or errored; stop
                }
            }
            Err(_) => break,
        }
    }
    (bytes_out, status_out)
}

/// Stream `a -> b` bytes from `a` into `b` until `a` closes, returning the total
/// number of bytes written. Both sockets are owned for their entire lifetime.
async fn relay_a_to_b<R, W>(mut a: R, mut b: W) -> u64
where
    R: tokio::io::AsyncRead + std::marker::Unpin,
    W: tokio::io::AsyncWrite + std::marker::Unpin,
{
    let mut buf = [0u8; 8192];
    let mut sent: u64 = 0;
    loop {
        match a.read(&mut buf).await {
            Ok(0) => return sent,
            Ok(n) => {
                sent += n as u64;
                if b.write_all(&buf[..n]).await.is_err() {
                    return sent; // b closed or errored
                }
            }
            Err(_) => return sent,
        }
    }
}

/// Read from the client until a complete request is available.
async fn read_request(stream: &mut TcpStream) -> std::io::Result<Option<Http>> {
    let mut buffer = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];

    loop {
        match stream.read(&mut chunk).await {
            Ok(0) => return Ok(None), // EOF before a usable request
            Ok(n) => {
                buffer.extend_from_slice(&chunk[..n]);
                if buffer.len() > MAX_REQUEST_BUFFER {
                    return Err(io_err("request exceeds buffer limit"));
                }
                match crate::http::Http::parse(&buffer) {
                    Ok(http) => return Ok(Some(http)),
                    Err(crate::http::ParseError::TryAgain) => continue,
                    Err(crate::http::ParseError::Malformed) => {
                        return Err(io_err("malformed HTTP request"))
                    }
                }
            }
            Err(e) => return Err(e),
        }
    }
}

/// Connect to a resolved `host:port`.
async fn connect_to(target: &Target, port: u16) -> std::io::Result<TcpStream> {
    let addr = format!("{}:{}", target.host, port);
    TcpStream::connect(addr).await
}

/// Build the bytes to send to the origin: request line + headers + body.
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
    // Expect "HTTP/1.1 <code> ...".
    let line = match crate::http::find_subsequence(bytes, b"\r\n") {
        Some(i) => &bytes[..i],
        None => bytes,
    };
    if !line.starts_with(b"HTTP/") {
        return None;
    }
    let code_slice = &line[9..];
    let end = code_slice
        .iter()
        .position(|&c| c == b' ' || c == b'\t' || c == 0)
        .unwrap_or(code_slice.len());
    let digits = &code_slice[..end];
    if digits.is_empty() || !digits.iter().all(|c| c.is_ascii_digit()) {
        return None;
    }
    std::str::from_utf8(digits).ok().and_then(|s| s.parse().ok())
}

/// Extract the path/query portion of the request target for logging.
fn request_path(req: &Http) -> String {
    // request_line is "METHOD <absolute-url> HTTP/1.1" (or "CONNECT host:port ...").
    let request_line = String::from_utf8_lossy(&req.request_line);
    let parts: Vec<&str> = request_line.splitn(3, ' ').collect();
    if parts.len() < 3 {
        return request_line.to_string();
    }
    let target = parts[1];
    // Absolute-form: the URL is "scheme://<host>[:port]/path". Strip the
    // scheme and the (already parsed) host so we log the real path, e.g.
    // "http://jdools.com/xyz?a=1" -> "/xyz?a=1". Cutting at the first "/"
    // (as a naive version does) would leave the leading "//" of "://".
    if target.starts_with("http://") || target.starts_with("https://") {
        let after_scheme = &target[7..]; // everything past "http(s)://"
        let after_host = match after_scheme.find(&req.target.host) {
            Some(i) => &after_scheme[i + req.target.host.len()..],
            // Host not found for some reason; fall back to what we have.
            None => after_scheme,
        };
        if after_host.is_empty() {
            "/".to_string()
        } else {
            after_host.to_string()
        }
    } else {
        // CONNECT authority-form: log host:port, dropping the port for brevity.
        if let Some(colon) = target.find(':') {
            target[..colon].to_string()
        } else {
            target.to_string()
        }
    }
}

/// A human-readable `ip:port` label for a connected stream's peer.
fn peer_label(stream: &TcpStream) -> std::io::Result<String> {
    stream.peer_addr().map(|a| a.to_string())
}

/// Construct an I/O error with a message.
fn io_err(msg: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{Http, Target};

    fn req_line(url: &str) -> Http {
        let target = Target { host: "example.com".to_string(), port: None };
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
    fn strips_scheme_and_host_from_absolute_form() {
        // Regression: cutting at the first "/" leaves "//" of the "://" scheme.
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

    // --- Milestone 2: async relay unit tests -----------------------------
    // These use an in-memory duplex pipe so they exercise the async relay
    // logic without opening any real sockets.

    /// Drive `relay_a_to_b` on its own task while feeding the given bytes in,
    /// then return everything that came out the other end.
    #[tokio::test]
    async fn relay_a_to_b_streams_bytes() {
        let (a_in, mut a_out) = tokio::io::duplex(4096);
        let (mut b_in, mut b_out) = tokio::io::duplex(4096);
        let data = b"hello from the relay";

        // `relay_a_to_b` reads from `a_in` and writes to `b_out`. Feed data
        // into the far end (`a_out`), then pass `a_in` to the relay.
        a_out.write_all(data).await.unwrap();
        drop(a_out);
        let handle = tokio::spawn(async move { relay_a_to_b(a_in, b_out).await });

        let mut out_buf = Vec::new();
        b_in.read_to_end(&mut out_buf).await.unwrap();
        let _sent = handle.await.expect("relay task panicked");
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

        // `relay_b_to_a` reads from `input_read` and writes to `output_write`.
        // Feed data into the far end (`input_write`), then pass `input_read`
        // to the relay and read output from `output_read`.
        input_write.write_all(&combined).await.unwrap();
        drop(input_write);
        let handle = tokio::spawn(async move { relay_b_to_a(input_read, output_write).await });

        let mut out_buf = Vec::new();
        output_read.read_to_end(&mut out_buf).await.unwrap();
        let (bytes_out, status) = handle.await.expect("relay task panicked");
        assert_eq!(status, 200);
        assert_eq!(bytes_out, combined.len() as u64);
        assert_eq!(out_buf, combined);
    }
}
