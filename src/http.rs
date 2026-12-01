//! Minimal HTTP/1.1 request parsing.
//!
//! The proxy speaks plaintext HTTP, so it handles two inbound request shapes.
//! Direct requests send a full URL on the request line, which gets rewritten
//! to an origin-form path for the origin server. CONNECT requests open a raw
//! TLS tunnel after the proxy replies with 200 Connection Established.

/// Status line the proxy sends to the client to acknowledge a CONNECT.
pub const CONNECT_OK: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";

/// The target of a request, holding a host string and an optional port.
///
/// When no port is given, `port` is `None` and defaults to 80 for plain HTTP
/// or 443 for TLS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: Option<u16>,
}

impl Target {
    /// Return the request port if given, or 80 for HTTP and 443 for TLS.
    pub fn effective_port(&self, is_tls: bool) -> u16 {
        self.port.unwrap_or(if is_tls { 443 } else { 80 })
    }
}

/// A parsed HTTP request, ready to be re-emitted to the origin server.
///
/// Direct HTTP requests are rewritten from absolute-form to origin-form, and
/// hop-by-hop headers are stripped so the origin receives a clean HTTP/1.1
/// request.
#[derive(Debug, Clone)]
pub struct Http {
    pub method: String,
    pub target: Target,
    /// Rebuilt request line in origin-form or CONNECT form.
    pub request_line: Vec<u8>,
    /// Rebuilt request headers with Host normalized, hop-by-hop headers removed,
    /// and Connection set to close for direct requests, ending with a blank line.
    pub headers: Vec<u8>,
    /// Optional request body, passed through as-is.
    pub body: Vec<u8>,
}

impl Http {
    /// Parse raw client bytes into an [`Http`].
    ///
    /// Keeps waiting until both the header block and any Content-Length body
    /// have arrived, returning `TryAgain` when more bytes are needed.
    pub fn parse(buffer: &[u8]) -> Result<Http, ParseError> {
        // Split off the header block, which is always terminated by CRLFCRLF.
        let header_end =
            find_subsequence(buffer, b"\r\n\r\n").ok_or(ParseError::TryAgain)?;
        let header_block = &buffer[..header_end + 4];

        // The request line is the first line of the header block.
        let first_line =
            take_until(header_block, b"\r\n").ok_or(ParseError::Malformed)?;
        // A request line has three space-separated tokens for method, target, and version.
        let (method, rest) =
            split_whitespace(first_line).ok_or(ParseError::Malformed)?;
        let (request_target, version) =
            split_whitespace(rest).ok_or(ParseError::Malformed)?;
        if method.is_empty()
            || !method.iter().all(|c| is_token_byte(*c))
            || request_target.is_empty()
            || !version.starts_with(b"HTTP/1.")
        {
            return Err(ParseError::Malformed);
        }

        // Parse the target host and rebuild the request line for the origin.
        let is_connect = method.eq_ignore_ascii_case(b"CONNECT");
        let (target, request_line) = build_request_line(method, request_target)?;
        let method = std::str::from_utf8(method)
            .map(|s| s.to_string())
            .unwrap_or_else(|_| "<invalid utf8>".to_string());

        // Slice strictly the header lines between `first_line\r\n` and the
        // terminating `\r\n\r\n`.
        let header_body_start = first_line.len() + 2;
        let header_body = if header_body_start <= header_end {
            &buffer[header_body_start..header_end]
        } else {
            &[]
        };
        let content_length = parse_content_length(header_body)?;

        // Rebuild headers with Host normalized, hop-by-hop headers dropped, and Connection closed.
        let headers = rebuild_headers(header_body, &target, !is_connect)?;

        // The body starts right after the header block.
        let body_start = header_end + 4;
        let provided = &buffer[body_start..];
        let body = match content_length {
            0 => Vec::new(),
            n if provided.len() >= n => provided[..n].to_vec(),
            // We know a body is expected, but it has not arrived yet.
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
    /// Not enough bytes yet, read more and retry.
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

/// Take bytes before the first match of `delim`.
fn take_until<'a>(bytes: &'a [u8], delim: &[u8]) -> Option<&'a [u8]> {
    find_subsequence(bytes, delim).map(|i| &bytes[..i])
}

/// Split a slice at the first space character.
fn split_whitespace(line: &[u8]) -> Option<(&[u8], &[u8])> {
    find_subsequence(line, b" ").map(|i| (&line[..i], &line[i + 1..]))
}

/// Build the [`Target`] and request line from the second request-line token.
/// Handles both full URLs and CONNECT host targets.
fn build_request_line(
    method: &[u8],
    second_token: &[u8],
) -> Result<(Target, Vec<u8>), ParseError> {
    // Rewrite a full URL into an origin-form path.
    if let Some(idx) = find_subsequence(second_token, b"://") {
        let scheme = &second_token[..idx];
        let after = &second_token[idx + 3..];

        // Scheme must be a valid HTTP token.
        if scheme.is_empty() || !scheme.iter().all(|c| is_token_byte(*c)) {
            return Err(ParseError::Malformed);
        }

        // The authority ends at the next slash, question mark, or end of string.
        let authority_end = after
            .iter()
            .position(|&b| b == b'/' || b == b'?')
            .unwrap_or(after.len());
        let authority = &after[..authority_end];
        let (host, port) = split_host_port(authority)?;
        let port_u16 = parse_port(port)?;

        // Build the origin-form path, adding a leading slash if omitted.
        let raw_path = &after[authority_end..];
        let origin_form = if raw_path.is_empty() {
            "/".to_string()
        } else if raw_path.starts_with(b"?") {
            format!("/{}", as_text(raw_path))
        } else {
            as_text(raw_path).to_string()
        };

        // Reassemble the request line in origin-form for the target server.
        let request_line = format!("{} {} HTTP/1.1", as_text(method), origin_form);
        let target = Target {
            host,
            port: port_u16,
        };
        return Ok((target, request_line.into_bytes()));
    }

    // Authority-form used by CONNECT requests.
    if method.eq_ignore_ascii_case(b"CONNECT") {
        let (host, port) = split_host_port(second_token)?;
        let port_u16 = parse_port(port)?;
        if port_u16 == Some(0) {
            return Err(ParseError::Malformed);
        }
        let request_line = format!("CONNECT {} HTTP/1.1", as_text(second_token));
        let target = Target {
            host,
            port: port_u16,
        };
        return Ok((target, request_line.into_bytes()));
    }

    Err(ParseError::Malformed)
}

/// Parse an optional port byte slice into a port number.
fn parse_port(port: Option<Vec<u8>>) -> Result<Option<u16>, ParseError> {
    let Some(bytes) = port else { return Ok(None) };
    // Reject empty or non-numeric port values.
    if bytes.is_empty() || !bytes.iter().all(|c| c.is_ascii_digit()) {
        return Err(ParseError::Malformed);
    }
    let s = as_text(&bytes);
    let parsed = s.parse::<u16>().map_err(|_| ParseError::Malformed)?;
    if parsed == 0 {
        return Err(ParseError::Malformed);
    }
    Ok(Some(parsed))
}

/// Split an authority string into a host and optional port, supporting IPv4,
/// hostnames, and IPv6.
fn split_host_port(authority: &[u8]) -> Result<(String, Option<Vec<u8>>), ParseError> {
    if authority.is_empty() {
        return Err(ParseError::Malformed);
    }

    // Handle bracketed IPv6 addresses, which may be followed by a port.
    if authority.starts_with(b"[") {
        let close = authority
            .iter()
            .position(|&b| b == b']')
            .ok_or(ParseError::Malformed)?;
        if close <= 1 {
            return Err(ParseError::Malformed);
        }
        let host = as_text(&authority[..=close]).to_string();
        let rest = &authority[close + 1..];
        if rest.is_empty() {
            return Ok((host, None));
        }
        if let Some(port) = rest.strip_prefix(b":") {
            if port.is_empty() {
                return Err(ParseError::Malformed);
            }
            return Ok((host, Some(port.to_vec())));
        }
        return Err(ParseError::Malformed);
    }

    // Handle standard hostnames and IPv4 addresses, with or without a port.
    match take_until(authority, b":") {
        Some(h) if !h.is_empty() => {
            let port = &authority[h.len() + 1..];
            if port.is_empty() || port.contains(&b':') {
                return Err(ParseError::Malformed);
            }
            Ok((as_text(h).to_string(), Some(port.to_vec())))
        }
        Some(_) => Err(ParseError::Malformed),
        None => Ok((as_text(authority).to_string(), None)),
    }
}

/// Parse the `Content-Length` header value, or 0 when absent.
fn parse_content_length(header_body: &[u8]) -> Result<usize, ParseError> {
    // Scan header lines for Content-Length and verify the digits parse cleanly.
    for line in split_header_lines(header_body) {
        if let Some(colon) = find_subsequence(line, b":") {
            let key = &line[..colon];
            if key.eq_ignore_ascii_case(b"content-length") {
                let value = as_text(&line[colon + 1..]).trim();
                if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(ParseError::Malformed);
                }
                return value.parse::<usize>().map_err(|_| ParseError::Malformed);
            }
        }
    }
    Ok(0)
}

/// Split a header block into individual header lines.
fn split_header_lines(block: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    if block.is_empty() {
        return lines;
    }
    // Split on CRLF and keep any trailing slice if the block has no final newline.
    let mut start = 0;
    while let Some(i) = find_subsequence(&block[start..], b"\r\n") {
        lines.push(&block[start..start + i]);
        start += i + 2;
    }
    if start < block.len() {
        lines.push(&block[start..]);
    }
    lines
}

/// Rebuild the header block, removing hop-by-hop headers, normalizing Host,
/// and optionally forcing Connection closed for direct HTTP requests.
fn rebuild_headers(
    header_body: &[u8],
    target: &Target,
    force_connection_close: bool,
) -> Result<Vec<u8>, ParseError> {
    // Keep the explicit port in Host if the client sent one.
    let host_header = match &target.port {
        Some(p) => format!("Host: {}:{}\r\n", target.host, p),
        None => format!("Host: {}\r\n", target.host),
    };

    // Copy safe headers while dropping hop-by-hop headers and normalizing Host.
    let mut out = Vec::new();
    let mut saw_host = false;
    for line in split_header_lines(header_body) {
        if line.is_empty() {
            continue;
        }
        if let Some(colon) = find_subsequence(line, b":") {
            let key = line[..colon].trim_ascii();
            let is_hop_by_hop = [
                "connection",
                "keep-alive",
                "proxy-authenticate",
                "proxy-authorization",
                "proxy-connection",
                "te",
                "trailers",
                "transfer-encoding",
                "upgrade",
            ]
            .iter()
            .any(|h| key.eq_ignore_ascii_case(h.as_bytes()));

            if is_hop_by_hop {
                continue; // Proxy handles these and never forwards them.
            }
            if key.eq_ignore_ascii_case(b"host") {
                if !saw_host {
                    out.extend_from_slice(host_header.as_bytes());
                    saw_host = true;
                }
                // Skip duplicate Host headers so only one is emitted.
                continue;
            }
        }
        out.extend_from_slice(line);
        out.extend_from_slice(b"\r\n");
    }

    // Add Host if the client omitted it, then append Connection close for direct HTTP.
    if !saw_host {
        out.extend_from_slice(host_header.as_bytes());
    }

    if force_connection_close {
        out.extend_from_slice(b"Connection: close\r\n");
    }

    out.extend_from_slice(b"\r\n"); // Blank line terminating the headers.
    Ok(out)
}

/// Convert a valid UTF-8 byte slice to a `&str`, or a placeholder otherwise.
fn as_text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap_or("<invalid utf8>")
}

/// Return true if the byte is a valid HTTP token character.
fn is_token_byte(c: u8) -> bool {
    matches!(
        c,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^'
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
        assert_eq!(
            http.target,
            Target {
                host: "example.com".into(),
                port: None
            }
        );
        // Absolute-form URI is rewritten to origin-form for the origin server.
        assert_eq!(http.request_line, b"GET /path?q=1 HTTP/1.1".as_slice());
        // Request line must NOT leak into the rebuilt headers.
        assert!(find_subsequence(&http.headers, b"http://example.com").is_none());
        assert!(find_subsequence(&http.headers, b"Host: example.com\r\n").is_some());
        assert!(find_subsequence(&http.headers, b"User-Agent: curl/8.0\r\n").is_some());
        assert!(find_subsequence(&http.headers, b"Connection: close\r\n").is_some());
    }

    #[test]
    fn rewrites_host_and_strips_proxy_connection() {
        let http = Http::parse(http_connect()).expect("parsed");
        assert_eq!(http.method, "CONNECT");
        assert_eq!(
            http.target,
            Target {
                host: "example.com".into(),
                port: Some(443)
            }
        );
        // Proxy-Connection is a hop-by-hop header and must not be forwarded.
        let lowered: Vec<u8> = http.headers.iter().map(|b| b.to_ascii_lowercase()).collect();
        assert!(find_subsequence(&lowered, b"proxy-connection").is_none());
        assert!(find_subsequence(&http.headers, b"Host: example.com:443\r\n").is_some());
    }

    #[test]
    fn parses_post_with_body() {
        let http = Http::parse(http_post()).expect("parsed");
        assert_eq!(http.method, "POST");
        assert_eq!(http.request_line, b"POST /submit HTTP/1.1".as_slice());
        // No explicit port is in the URL, so port is None and defaults to 443 at dial time.
        assert_eq!(
            http.target,
            Target {
                host: "api.example.com".into(),
                port: None
            }
        );
        assert_eq!(http.body, b"{\"a\":123}".as_slice());
        assert_eq!(http.target.effective_port(true), 443);
    }

    #[test]
    fn handles_headerless_get_and_query_without_slash() {
        let raw = b"GET http://example.com:8080?x=1 HTTP/1.1\r\n\r\n";
        let http = Http::parse(raw).expect("parsed");
        assert_eq!(http.request_line, b"GET /?x=1 HTTP/1.1".as_slice());
        assert_eq!(
            http.target,
            Target {
                host: "example.com".into(),
                port: Some(8080)
            }
        );
        assert!(find_subsequence(&http.headers, b"Host: example.com:8080\r\n").is_some());
        assert!(find_subsequence(&http.headers, b"Connection: close\r\n").is_some());
    }

    #[test]
    fn parses_large_content_length_beyond_five_digits() {
        let body = vec![b'a'; 100_000];
        let mut raw =
            b"POST http://example.com/upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 100000\r\n\r\n"
                .to_vec();
        raw.extend_from_slice(&body);
        let http = Http::parse(&raw).expect("parsed 100KB body");
        assert_eq!(http.body.len(), 100_000);
    }

    #[test]
    fn parses_ipv6_authority() {
        let raw = b"CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n\r\n";
        let http = Http::parse(raw).expect("parsed IPv6");
        assert_eq!(
            http.target,
            Target {
                host: "[::1]".into(),
                port: Some(443)
            }
        );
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
