//! Minimal, explicit HTTP/1.1 request parsing.
//!
//! The proxy speaks plaintext HTTP, so it must understand the two shapes an
//! inbound client request can take. This module extracts just enough of the
//! protocol to (a) find the destination host and (b) rebuild the request for
//! the origin server without corruption.
//!
//! ### Two request forms
//!
//! * **Direct (absolute-form) GET**, used for `http://` traffic:
//!   ```http
//!   GET http://example.com/index.html HTTP/1.1
//!   Host: example.com
//!   ...
//!   ```
//!   The client sends the full URL on the request line.
//!
//! * **CONNECT**, used to establish a TLS tunnel (the first byte of the TLS
//!   ClientHello):
//!   ```http
//!   CONNECT example.com:443 HTTP/1.1
//!   Host: example.com:443
//!   ```
//!   After we dial the target and send `HTTP/1.1 200 Connection Established`
//!   (see [`crate::proxy::CONNECT_OK`]), everything after it is opaque TLS.
//!
//! We intentionally do *not* parse the header body into a structured map — we
//! keep headers verbatim so nothing is accidentally altered, and we treat the
//! entity body as opaque bytes. That keeps this faithful to "from scratch"
//! socket programming while remaining correct.

/// Status line the proxy sends to the client to acknowledge a CONNECT.
pub const CONNECT_OK: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";

/// The target of a request: a host string plus an optional explicit port.
///
/// `port` is `None` when the request didn't name a port (clients default to
/// `80` for plain HTTP and `443` for TLS).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: Option<u16>,
}

impl Target {
    /// The effective connect port: the request's explicit port, or the protocol
    /// default (`80` for plain HTTP, `443` for TLS).
    pub fn effective_port(&self, is_tls: bool) -> u16 {
        self.port.unwrap_or(if is_tls { 443 } else { 80 })
    }
}

/// A parsed HTTP request, ready to be re-emitted to the origin server.
///
/// The request line and headers are reconstructed exactly as received (minus
/// hop-by-hop headers the proxy owns), so the origin sees a well-formed
/// request even though we rewrote the target address.
#[derive(Debug, Clone)]
pub struct Http {
    pub method: String,
    pub target: Target,
    /// Rebuilt request line: `METHOD <absolute-url> HTTP/1.1`.
    pub request_line: Vec<u8>,
    /// All request headers, rebuilt verbatim with the `Host` rewritten.
    /// Includes the trailing blank line (`\r\n\r\n`) that ends headers.
    pub headers: Vec<u8>,
    /// The optional request body (present for POST/PUT), passed through as-is.
    pub body: Vec<u8>,
}

impl Http {
    /// Parse raw client bytes into an [`Http`].
    ///
    /// The client may send the headers and body in separate TCP segments, so we
    /// keep buffering until we have either (a) the end of the header block
    /// (`\r\n\r\n`) or (b) a body whose length we can infer from `Content-Length`.
    /// Returns `TryAgain` when more bytes are needed.
    pub fn parse(buffer: &[u8]) -> Result<Http, ParseError> {
        // Split off the header block, which is always terminated by CRLFCRLF.
        let header_end = find_subsequence(buffer, b"\r\n\r\n")
            .ok_or(ParseError::TryAgain)?;
        let header_block = &buffer[..header_end + 4];

        // The request line is the first line of the header block.
        let first_line = take_until(header_block, b"\r\n")
            .ok_or(ParseError::Malformed)?;
        // A request line is exactly three space-separated tokens:
        // `METHOD REQUEST-TARGET HTTP-VERSION`. The target is the second token
        // (it never contains spaces), so split off the method and then the
        // target separately, leaving the version for the last remaining bytes.
        let (method, rest) = split_whitespace(&first_line)
            .ok_or(ParseError::Malformed)?;
        let (request_target, _version) = split_whitespace(rest)
            .ok_or(ParseError::Malformed)?;
        let (target, request_line) = build_request_line(method, request_target)?;
        let method = std::str::from_utf8(method)
            .map(|s| s.to_string())
            .unwrap_or_else(|_| "<invalid utf8>".to_string());

        // Parse headers: find any explicit Content-Length (0 when absent).
        let header_body = &header_block[4..]; // drop the blank line's CRLF...
        let header_body = &header_body[2..]; // ...and the preceding line's CRLF
        let content_length = parse_content_length(header_body);

        // Rebuild headers verbatim, rewriting the Host header to match the
        // (possibly portless) target and dropping hop-by-hop headers.
        let headers = rebuild_headers(header_body, &target)?;

        // The body starts right after the header block.
        let body_start = header_end + 4;
        let provided = &buffer[body_start..];
        let body = match content_length {
            0 => Vec::new(),
            n if provided.len() >= n => provided[..n].to_vec(),
            // We know a body is expected but it hasn't arrived yet.
            _ => return Err(ParseError::TryAgain),
        };

        Ok(Http {
            method,
            target,
            request_line,
            headers,
            body,
        })
    }
}

/// Something went wrong while parsing, or we need more bytes.
#[derive(Debug)]
pub enum ParseError {
    /// The client sent fewer bytes than needed; read more and retry.
    TryAgain,
    /// The request is structurally invalid and the connection must end.
    Malformed,
}

/// Locate `needle` inside `haystack`, returning its start index or `None`.
pub fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Take bytes up to the first occurrence of `delim` (exclusive).
fn take_until<'a>(bytes: &'a [u8], delim: &[u8]) -> Option<&'a [u8]> {
    find_subsequence(bytes, delim).map(|i| &bytes[..i])
}

/// Split a slice at the first run of ASCII whitespace.
///
/// Returns `None` when there is no whitespace at all, which the caller uses as
/// a "this line has too few tokens" signal.
fn split_whitespace(line: &[u8]) -> Option<(&[u8], &[u8])> {
    find_subsequence(line, b" ").map(|i| (&line[..i], &line[i + 1..]))
}

/// Build the [`Target`] and request line from the second token of the request
/// line. Understands both absolute-form URLs (`http://host/path`) and the
/// authority-form used by `CONNECT` (`host:port`).
fn build_request_line(method: &[u8], second_token: &[u8]) -> Result<(Target, Vec<u8>), ParseError> {
    // absolute-form: "http://example.com/path"
    // Split on "://" so the scheme is the tokens before the colon
    // (e.g. "http"/"https"), not "http:" with the colon attached.
    if let Some(idx) = find_subsequence(second_token, b"://") {
        let scheme = &second_token[..idx];
        let after = &second_token[idx + 3..];

        // scheme must be a valid token (no control chars / spaces).
        if scheme.is_empty() || !scheme.iter().all(|c| is_token_byte(*c)) {
            return Err(ParseError::Malformed);
        }

        // The authority runs up to the next `/` (the path separator).
        let authority = match take_until(after, b"/") {
            Some(a) => a,
            None => after,
        };
        let (host, port) = split_host_port(authority)?;
        let port_u16 = parse_port(port)?;

        let absolute_url = format!(
            "{}://{}{}",
            as_text(scheme),
            host,
            as_text(&after[authority.len()..])
        );
        let request_line = format!("{} {} HTTP/1.1", as_text(method), absolute_url);
        let target = Target {
            host,
            port: port_u16,
        };
        return Ok((target, request_line.into_bytes()));
    }

    // authority-form: "example.com:443" (CONNECT).
    if method.eq_ignore_ascii_case(b"CONNECT") {
        let (host, port) = split_host_port(second_token)?;
        let port_u16 = parse_port(port)?;
        let request_line = format!("CONNECT {} HTTP/1.1", as_text(second_token));
        let target = Target {
            host,
            port: port_u16,
        };
        return Ok((target, request_line.into_bytes()));
    }

    Err(ParseError::Malformed)
}

/// Parse a `Option<Vec<u8>>` port into `Option<u16>` (a valid port or `None`).
fn parse_port(port: Option<Vec<u8>>) -> Result<Option<u16>, ParseError> {
    let Some(bytes) = port else { return Ok(None) };
    if !bytes.iter().all(|c| c.is_ascii_digit()) {
        return Err(ParseError::Malformed);
    }
    // A u16 port is at most 5 ASCII digits; parse safely.
    let s = as_text(&bytes);
    s.parse::<u16>().map_err(|_| ParseError::Malformed).map(Some)
}

/// Split `authority` ("host" or "host:port") into host and optional port.
fn split_host_port(authority: &[u8]) -> Result<(String, Option<Vec<u8>>), ParseError> {
    match take_until(authority, b":") {
        Some(h) if !h.is_empty() => Ok((
            as_text(h).to_string(),
            Some(authority[h.len() + 1..].to_vec()),
        )),
        _ => Ok((as_text(authority).to_string(), None)),
    }
}

/// Parse the `Content-Length` header value, or 0 when absent/invalid.
fn parse_content_length(header_body: &[u8]) -> usize {
    for line in split_header_lines(header_body) {
        if let Some(colon) = find_subsequence(line, b":") {
            let key = &line[..colon];
            if key.eq_ignore_ascii_case(b"content-length") {
                let value = as_text(&line[colon + 1..]).trim();
                return if value.chars().all(|c| c.is_ascii_digit())
                    && value.len() <= 5
                {
                    value.parse().unwrap_or(0)
                } else {
                    0
                };
            }
        }
    }
    0
}

/// Split a header block into individual "key: value" lines (CRLF-terminated).
fn split_header_lines(block: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    let mut start = 0;
    while let Some(i) = find_subsequence(&block[start..], b"\r\n") {
        lines.push(&block[start..start + i]);
        start += i + 2;
    }
    lines.push(&block[start..]);
    lines
}

/// Rebuild the header block verbatim, dropping hop-by-hop headers and rewriting
/// the `Host` header to match the parsed target.
fn rebuild_headers(header_body: &[u8], target: &Target) -> Result<Vec<u8>, ParseError> {
    // `Host` should carry the *explicit* port if the client sent one.
    let host_header = match &target.port {
        Some(p) => format!("Host: {}:{}\r\n", target.host, p),
        None => format!("Host: {}\r\n", target.host),
    };

    let mut out = Vec::new();
    let mut saw_host = false;
    for line in split_header_lines(header_body) {
        let lowered = to_ascii_lowercase(line);
        if let Some(colon) = find_subsequence(&lowered, b":") {
            let key = &line[..colon];
            let is_hop_by_hop = ["connection", "keep-alive", "proxy-authenticate",
                                 "proxy-authorization", "te", "trailers",
                                 "transfer-encoding", "upgrade"]
                .iter()
                .any(|h| key.eq_ignore_ascii_case(h.as_bytes()));

            if is_hop_by_hop {
                continue; // proxy owns these; never forward them.
            }
            if key.eq_ignore_ascii_case(b"host") {
                if !saw_host {
                    out.extend_from_slice(host_header.as_bytes());
                    saw_host = true;
                }
                // Skip the original Host header (we emit exactly one).
                continue;
            }
        }
        out.extend_from_slice(line);
        out.extend_from_slice(b"\r\n");
    }

    if !saw_host {
        out.extend_from_slice(host_header.as_bytes());
    }

    out.extend_from_slice(b"\r\n"); // blank line terminating the headers.
    Ok(out)
}

/// Lowercase an ASCII byte slice.
fn to_ascii_lowercase(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().map(|c| c.to_ascii_lowercase()).collect()
}

/// Convert a valid UTF-8 byte slice to a `&str`, or a placeholder otherwise.
fn as_text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap_or("<invalid utf8>")
}

/// A byte is a valid HTTP token character per RFC 7230 §3.2.
fn is_token_byte(c: u8) -> bool {
    matches!(
        c,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'^'
            | b'_' | b'`' | b'|' | b'~'
        | b'0'..=b'9'
        | b'A'..=b'Z'
        | b'a'..=b'z'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn http_get() -> &'static [u8] {
        b"GET http://example.com/path?q=1 HTTP/1.1\r\n\
          Host: example.com\r\n\
          User-Agent: curl/8.0\r\n\
          Accept: */*\r\n\r\n"
    }

    fn http_post() -> &'static [u8] {
        b"POST https://api.example.com/submit HTTP/1.1\r\n\
          Host: api.example.com\r\n\
          Content-Type: application/json\r\n\
          Content-Length: 9\r\n\r\n\
          {\"a\":123}"
    }

    fn http_connect() -> &'static [u8] {
        b"CONNECT example.com:443 HTTP/1.1\r\n\
          Host: example.com:443\r\n\
          Proxy-Connection: keep-alive\r\n\r\n"
    }

    #[test]
    fn parses_direct_absolute_get() {
        let http = Http::parse(http_get()).expect("parsed");
        assert_eq!(http.method, "GET");
        assert_eq!(http.target, Target { host: "example.com".into(), port: None });
        assert_eq!(
            http.request_line,
            b"GET http://example.com/path?q=1 HTTP/1.1".as_slice()
        );
        // No hop-by-hop headers to drop, but the original Host is preserved.
        assert!(find_subsequence(&http.headers, b"Host: example.com\r\n").is_some());
    }

    #[test]
    fn rewrites_host_for_portless_connect() {
        let http = Http::parse(http_connect()).expect("parsed");
        assert_eq!(http.method, "CONNECT");
        assert_eq!(
            http.target,
            Target { host: "example.com".into(), port: Some(443) }
        );
        // Proxy-Connection is a hop-by-hop header and must not be forwarded.
        assert!(
            find_subsequence(&http.headers, b"proxy-connection: keep-alive\r\n")
                .is_none()
        );
        assert!(find_subsequence(&http.headers, b"Host: example.com:443\r\n").is_some());
    }

    #[test]
    fn parses_post_with_body() {
        let http = Http::parse(http_post()).expect("parsed");
        assert_eq!(http.method, "POST");
        // The https:// URL names no explicit port, so we record `None`; the
        // default 443 is inferred later by `effective_port` at dial time.
        assert_eq!(http.target, Target { host: "api.example.com".into(), port: None });
        assert_eq!(http.body, b"{\"a\":123}".as_slice());
        assert_eq!(http.target.effective_port(true), 443);
    }

    #[test]
    fn reports_try_again_when_nothing_yet() {
        assert!(matches!(Http::parse(b""), Err(ParseError::TryAgain)));
    }

    #[test]
    fn reports_try_again_for_incomplete_body() {
        let partial = b"POST http://x/y HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n";
        assert!(matches!(Http::parse(partial), Err(ParseError::TryAgain)));
    }
}
