//! Minimal HTTP request parsing.
//!
//! The proxy speaks plaintext HTTP, so it handles two inbound request shapes.
//! Direct requests send a full URL on the request line, which gets rewritten
//! to an origin form path for the origin server. CONNECT requests open a raw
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
        // Use the explicit port or fall back to the default protocol port
        self.port.unwrap_or(if is_tls { 443 } else { 80 })
    }
}

/// A parsed HTTP request, ready to be sent to the origin server.
///
/// Direct HTTP requests are rewritten from absolute form to origin form, and
/// hop by hop headers are stripped so the origin receives a clean HTTP
/// request.
#[derive(Debug, Clone)]
pub struct Http {
    pub method: String,
    pub target: Target,
    /// Rebuilt request line in origin form or CONNECT form.
    pub request_line: Vec<u8>,
    /// Rebuilt request headers with Host normalized, hop headers removed,
    /// and Connection set to close for direct requests, ending with a blank line.
    pub headers: Vec<u8>,
    /// Optional request body, passed through directly.
    pub body: Vec<u8>,
}

impl Http {
    /// Parse raw client bytes into an [`Http`].
    ///
    /// Keeps waiting until both the header block and any request body
    /// have arrived, returning `TryAgain` when more bytes are needed.
    pub fn parse(buffer: &[u8]) -> Result<Http, ParseError> {
        // Split off the header block terminated by a blank line
        let header_end =
            find_subsequence(buffer, b"\r\n\r\n").ok_or(ParseError::TryAgain)?;
        let header_block = &buffer[..header_end + 4];

        // Extract the request line from the start of the header block
        let first_line =
            take_until(header_block, b"\r\n").ok_or(ParseError::Malformed)?;
        // Split the request line into method, target, and version tokens
        let (method, rest) =
            split_whitespace(first_line).ok_or(ParseError::Malformed)?;
        let (request_target, version) =
            split_whitespace(rest).ok_or(ParseError::Malformed)?;
        // Validate the HTTP method token, target, and version prefix
        if method.is_empty()
            || !method.iter().all(|c| is_token_byte(*c))
            || request_target.is_empty()
            || !version.starts_with(b"HTTP/1.")
        {
            return Err(ParseError::Malformed);
        }

        // Parse the target host and rebuild the request line for the origin
        let is_connect = method.eq_ignore_ascii_case(b"CONNECT");
        let (target, request_line) = build_request_line(method, request_target)?;
        let method = std::str::from_utf8(method)
            .map(|s| s.to_string())
            .unwrap_or_else(|_| "<invalid utf8>".to_string());

        // Slice the raw header lines and determine body framing rules
        let header_body_start = first_line.len() + 2;
        let header_body = if header_body_start <= header_end {
            &buffer[header_body_start..header_end]
        } else {
            &[]
        };
        let framing = parse_body_framing(header_body, is_connect)?;

        // Slice the trailing body bytes and decode fixed or chunked payloads
        let body_start = header_end + 4;
        let provided = &buffer[body_start..];
        let (body, chunked_len) = match framing {
            // Return an empty body when content length is zero
            BodyFraming::ContentLength(0) => (Vec::new(), None),
            // Copy the exact number of body bytes once enough data arrives
            BodyFraming::ContentLength(n) if provided.len() >= n => {
                (provided[..n].to_vec(), None)
            }
            // Wait for more bytes when the fixed length body is incomplete
            BodyFraming::ContentLength(_) => return Err(ParseError::TryAgain),
            BodyFraming::Chunked => {
                // Decode chunked transfer encoding and record the total length
                let decoded = parse_chunked_body(provided)?;
                let len = decoded.len();
                (decoded, Some(len))
            }
        };

        // Rebuild headers with Host normalized, hop headers dropped, and Connection closed
        let headers = rebuild_headers(header_body, &target, !is_connect, chunked_len)?;

        // Return the parsed request components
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
    // Return early if the needle cannot fit in the haystack
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    // Scan sliding windows to find the first matching subsequence
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Take bytes before the first match of `delim`.
fn take_until<'a>(bytes: &'a [u8], delim: &[u8]) -> Option<&'a [u8]> {
    // Find the delimiter position and return the prefix slice
    find_subsequence(bytes, delim).map(|i| &bytes[..i])
}

/// Split a slice at the first space character.
fn split_whitespace(line: &[u8]) -> Option<(&[u8], &[u8])> {
    // Split the slice around the first ASCII space byte
    find_subsequence(line, b" ").map(|i| (&line[..i], &line[i + 1..]))
}

/// Build the [`Target`] and request line from the second request line token.
/// Handles both full URLs and CONNECT host targets.
fn build_request_line(
    method: &[u8],
    second_token: &[u8],
) -> Result<(Target, Vec<u8>), ParseError> {
    // Rewrite a full URL into an origin form path
    if let Some(idx) = find_subsequence(second_token, b"://") {
        // Split the URL at the scheme separator
        let scheme = &second_token[..idx];
        let after = &second_token[idx + 3..];

        // Verify the URL scheme contains valid token characters
        if scheme.is_empty() || !scheme.iter().all(|c| is_token_byte(*c)) {
            return Err(ParseError::Malformed);
        }

        // Extract the authority portion and parse its host and optional port
        let authority_end = after
            .iter()
            .position(|&b| b == b'/' || b == b'?')
            .unwrap_or(after.len());
        let authority = &after[..authority_end];
        let (host, port) = split_host_port(authority)?;
        let port_u16 = parse_port(port)?;

        // Build the origin form path and prepend a slash if missing
        let raw_path = &after[authority_end..];
        let origin_form = if raw_path.is_empty() {
            "/".to_string()
        } else if raw_path.starts_with(b"?") {
            format!("/{}", as_text(raw_path))
        } else {
            as_text(raw_path).to_string()
        };

        // Reassemble the request line in origin form for the target server
        let request_line = format!("{} {} HTTP/1.1", as_text(method), origin_form);
        let target = Target {
            host,
            port: port_u16,
        };
        return Ok((target, request_line.into_bytes()));
    }

    // Handle authority form targets used by CONNECT requests
    if method.eq_ignore_ascii_case(b"CONNECT") {
        // Parse the host and port and reject port zero
        let (host, port) = split_host_port(second_token)?;
        let port_u16 = parse_port(port)?;
        if port_u16 == Some(0) {
            return Err(ParseError::Malformed);
        }
        // Build the CONNECT request line and target struct
        let request_line = format!("CONNECT {} HTTP/1.1", as_text(second_token));
        let target = Target {
            host,
            port: port_u16,
        };
        return Ok((target, request_line.into_bytes()));
    }

    // Reject requests that lack both a scheme and CONNECT authority form
    Err(ParseError::Malformed)
}

/// Parse an optional port byte slice into a port number.
fn parse_port(port: Option<Vec<u8>>) -> Result<Option<u16>, ParseError> {
    // Return early when no port was supplied
    let Some(bytes) = port else { return Ok(None) };
    // Reject empty or nonnumeric port strings
    if bytes.is_empty() || !bytes.iter().all(|c| c.is_ascii_digit()) {
        return Err(ParseError::Malformed);
    }
    // Parse the digits into a nonzero port number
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
    // Reject empty authority strings
    if authority.is_empty() {
        return Err(ParseError::Malformed);
    }

    // Handle bracketed IPv6 addresses, which may be followed by a port
    if authority.starts_with(b"[") {
        // Locate the closing bracket and validate the IPv6 literal
        let close = authority
            .iter()
            .position(|&b| b == b']')
            .ok_or(ParseError::Malformed)?;
        if close <= 1 {
            return Err(ParseError::Malformed);
        }
        // Separate the bracketed host from any trailing port suffix
        let host = as_text(&authority[..=close]).to_string();
        let rest = &authority[close + 1..];
        if rest.is_empty() {
            return Ok((host, None));
        }
        // Extract the port digits after the colon separator
        if let Some(port) = rest.strip_prefix(b":") {
            if port.is_empty() {
                return Err(ParseError::Malformed);
            }
            return Ok((host, Some(port.to_vec())));
        }
        return Err(ParseError::Malformed);
    }

    // Handle standard hostnames and IPv4 addresses, with or without a port
    match take_until(authority, b":") {
        Some(h) if !h.is_empty() => {
            // Validate that the trailing port contains no extra colons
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

/// Inbound request body framing discovered from headers.
enum BodyFraming {
    ContentLength(usize),
    Chunked,
}

/// Determine how the inbound request body is framed.
///
/// Rejects conflicting length and transfer encoding headers, unsupported
/// transfer codings, and transfer encoding on `CONNECT` requests.
fn parse_body_framing(header_body: &[u8], is_connect: bool) -> Result<BodyFraming, ParseError> {
    // Track parsed content length and whether chunked encoding is enabled
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;

    // Inspect each header line for body framing headers
    for line in split_header_lines(header_body) {
        // Split the header line on the first colon
        let Some(colon) = find_subsequence(line, b":") else {
            continue;
        };
        let key = line[..colon].trim_ascii();
        if key.eq_ignore_ascii_case(b"content-length") {
            // Validate and store the numeric content length header
            let value = as_text(&line[colon + 1..]).trim();
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ParseError::Malformed);
            }
            let parsed = value.parse::<usize>().map_err(|_| ParseError::Malformed)?;
            if content_length.is_some_and(|prev| prev != parsed) {
                return Err(ParseError::Malformed);
            }
            content_length = Some(parsed);
        } else if key.eq_ignore_ascii_case(b"transfer-encoding") {
            // Validate chunked transfer encoding and forbid it on CONNECT requests
            if is_connect {
                return Err(ParseError::Malformed);
            }
            let value = as_text(&line[colon + 1..]).trim();
            if !value.eq_ignore_ascii_case("chunked") {
                return Err(ParseError::Malformed);
            }
            is_chunked = true;
        }
    }

    // Reject requests that specify both framing headers to prevent smuggling
    if is_chunked && content_length.is_some() {
        return Err(ParseError::Malformed);
    }

    // Return the resolved framing mode or default to zero length
    if is_chunked {
        Ok(BodyFraming::Chunked)
    } else {
        Ok(BodyFraming::ContentLength(content_length.unwrap_or(0)))
    }
}

/// Decode an HTTP chunked transfer body up to the terminating zero chunk
/// and optional trailer section.
fn parse_chunked_body(input: &[u8]) -> Result<Vec<u8>, ParseError> {
    // Initialize the output buffer and current read offset
    let mut out = Vec::new();
    let mut pos = 0;

    // Read chunk size lines and payload slices until the terminating zero chunk
    loop {
        // Locate the next chunk size line
        let rest = &input[pos..];
        let line_end = find_subsequence(rest, b"\r\n").ok_or(ParseError::TryAgain)?;
        let size_line = &rest[..line_end];

        // Strip optional chunk extensions and spaces around the hex chunk size
        let size_part = take_until(size_line, b";").unwrap_or(size_line);
        let size_str = std::str::from_utf8(size_part)
            .map_err(|_| ParseError::Malformed)?
            .trim_matches(|c| c == ' ' || c == '\t');
        if size_str.is_empty() || !size_str.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ParseError::Malformed);
        }
        let chunk_size = usize::from_str_radix(size_str, 16).map_err(|_| ParseError::Malformed)?;

        // Advance past the chunk size line ending
        pos += line_end + 2;

        // Finish decoding when the zero size terminating chunk and trailer end arrive
        if chunk_size == 0 {
            let after_zero = &input[pos..];
            if after_zero.starts_with(b"\r\n") || find_subsequence(after_zero, b"\r\n\r\n").is_some()
            {
                return Ok(out);
            }
            return Err(ParseError::TryAgain);
        }

        // Verify the chunk payload and trailing newline are completely buffered
        let needed = chunk_size.checked_add(2).ok_or(ParseError::Malformed)?;
        let data_and_crlf = input.get(pos..).ok_or(ParseError::TryAgain)?;
        if data_and_crlf.len() < needed {
            return Err(ParseError::TryAgain);
        }
        if &data_and_crlf[chunk_size..needed] != b"\r\n" {
            return Err(ParseError::Malformed);
        }

        // Append the chunk payload to the decoded body buffer
        out.extend_from_slice(&data_and_crlf[..chunk_size]);
        pos += needed;
    }
}

/// Split a header block into individual header lines.
fn split_header_lines(block: &[u8]) -> Vec<&[u8]> {
    // Return an empty list when there are no header bytes
    let mut lines = Vec::new();
    if block.is_empty() {
        return lines;
    }
    // Split on CRLF and keep any trailing slice if the block has no final newline
    let mut start = 0;
    while let Some(i) = find_subsequence(&block[start..], b"\r\n") {
        lines.push(&block[start..start + i]);
        start += i + 2;
    }
    // Append any final header line without a trailing newline
    if start < block.len() {
        lines.push(&block[start..]);
    }
    lines
}

/// Rebuild the header block, removing hop headers, normalizing Host,
/// optionally emitting content length for decoded chunked bodies, and
/// optionally forcing Connection closed for direct HTTP requests.
fn rebuild_headers(
    header_body: &[u8],
    target: &Target,
    force_connection_close: bool,
    chunked_content_length: Option<usize>,
) -> Result<Vec<u8>, ParseError> {
    // Keep the explicit port in Host if the client sent one
    let host_header = match &target.port {
        Some(p) => format!("Host: {}:{}\r\n", target.host, p),
        None => format!("Host: {}\r\n", target.host),
    };

    // Copy safe headers while dropping hop headers and normalizing Host
    let mut out = Vec::new();
    let mut saw_host = false;
    for line in split_header_lines(header_body) {
        // Skip blank lines inside the header block
        if line.is_empty() {
            continue;
        }
        if let Some(colon) = find_subsequence(line, b":") {
            // Check whether the header is a hop header or Host header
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
                // Drop proxy hop headers so they are never forwarded
                continue;
            }
            if key.eq_ignore_ascii_case(b"host") {
                // Emit the normalized Host header once and skip duplicates
                if !saw_host {
                    out.extend_from_slice(host_header.as_bytes());
                    saw_host = true;
                }
                continue;
            }
        }
        // Forward the preserved header line
        out.extend_from_slice(line);
        out.extend_from_slice(b"\r\n");
    }

    // Add Host if the client omitted it
    if !saw_host {
        out.extend_from_slice(host_header.as_bytes());
    }

    // Emit content length when a chunked body was decoded
    if let Some(len) = chunked_content_length {
        out.extend_from_slice(format!("Content-Length: {len}\r\n").as_bytes());
    }

    // Force connection close on direct HTTP requests
    if force_connection_close {
        out.extend_from_slice(b"Connection: close\r\n");
    }

    // Append the blank line terminating the header block
    out.extend_from_slice(b"\r\n");
    Ok(out)
}

/// Convert a valid UTF8 byte slice to a string slice or a placeholder.
fn as_text(bytes: &[u8]) -> &str {
    // Decode UTF8 bytes or fall back to an error placeholder
    std::str::from_utf8(bytes).unwrap_or("<invalid utf8>")
}

/// Return true if the byte is a valid HTTP token character.
fn is_token_byte(c: u8) -> bool {
    // Match against RFC token byte characters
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
        // Return a sample absolute form GET request
        b"GET http://example.com/path?q=1 HTTP/1.1\r\n\
          Host: example.com\r\n\
          User-Agent: curl/8.0\r\n\
          Accept: */*\r\n\r\n"
    }

    fn http_post() -> &'static [u8] {
        // Return a sample HTTPS POST request with a JSON body
        b"POST https://api.example.com/submit HTTP/1.1\r\n\
          Host: api.example.com\r\n\
          Content-Type: application/json\r\n\
          Content-Length: 9\r\n\r\n\
          {\"a\":123}"
    }

    fn http_connect() -> &'static [u8] {
        // Return a sample CONNECT tunnel request with proxy headers
        b"CONNECT example.com:443 HTTP/1.1\r\n\
          Host: example.com:443\r\n\
          Proxy-Connection: keep-alive\r\n\r\n"
    }

    #[test]
    fn parses_direct_absolute_get() {
        // Parse the sample GET request and verify target extraction
        let http = Http::parse(http_get()).expect("parsed");
        assert_eq!(http.method, "GET");
        assert_eq!(
            http.target,
            Target {
                host: "example.com".into(),
                port: None
            }
        );
        // Verify absolute URI is rewritten to origin form and headers are rebuilt
        assert_eq!(http.request_line, b"GET /path?q=1 HTTP/1.1".as_slice());
        assert!(find_subsequence(&http.headers, b"http://example.com").is_none());
        assert!(find_subsequence(&http.headers, b"Host: example.com\r\n").is_some());
        assert!(find_subsequence(&http.headers, b"User-Agent: curl/8.0\r\n").is_some());
        assert!(find_subsequence(&http.headers, b"Connection: close\r\n").is_some());
    }

    #[test]
    fn rewrites_host_and_strips_proxy_connection() {
        // Parse the sample CONNECT request and check host and port
        let http = Http::parse(http_connect()).expect("parsed");
        assert_eq!(http.method, "CONNECT");
        assert_eq!(
            http.target,
            Target {
                host: "example.com".into(),
                port: Some(443)
            }
        );
        // Verify hop headers are stripped while Host is kept
        let lowered: Vec<u8> = http.headers.iter().map(|b| b.to_ascii_lowercase()).collect();
        assert!(find_subsequence(&lowered, b"proxy-connection").is_none());
        assert!(find_subsequence(&http.headers, b"Host: example.com:443\r\n").is_some());
    }

    #[test]
    fn parses_post_with_body() {
        // Parse the sample POST request and verify body and default TLS port
        let http = Http::parse(http_post()).expect("parsed");
        assert_eq!(http.method, "POST");
        assert_eq!(http.request_line, b"POST /submit HTTP/1.1".as_slice());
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
        // Parse a headerless GET request whose query starts without a slash
        let raw = b"GET http://example.com:8080?x=1 HTTP/1.1\r\n\r\n";
        let http = Http::parse(raw).expect("parsed");
        // Verify root slash insertion, Host synthesis, and Connection close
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
        // Build and parse a POST request with a 100 KB body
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
        // Parse a CONNECT request targeting a bracketed IPv6 literal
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
        // Verify an empty buffer requests more data
        assert!(matches!(Http::parse(b""), Err(ParseError::TryAgain)));
    }

    #[test]
    fn reports_try_again_for_incomplete_body() {
        // Verify a request missing its declared body returns TryAgain
        let partial = b"POST http://x/y HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n";
        assert!(matches!(Http::parse(partial), Err(ParseError::TryAgain)));
    }

    #[test]
    fn parses_chunked_post_body_and_rewrites_framing_to_content_length() {
        // Parse a chunked POST request and decode its body chunks
        let raw = b"POST http://example.com/upload HTTP/1.1\r\n\
                    Host: example.com\r\n\
                    Transfer-Encoding: Chunked\r\n\
                    Content-Type: text/plain\r\n\r\n\
                    5\r\n\
                    hello\r\n\
                    6\r\n\
                    \x20world\r\n\
                    0\r\n\r\n";
        let http = Http::parse(raw).expect("parsed chunked request");
        assert_eq!(http.method, "POST");
        assert_eq!(http.request_line, b"POST /upload HTTP/1.1".as_slice());
        assert_eq!(http.body, b"hello world".as_slice());

        // Verify transfer encoding is stripped and content length is added
        let lowered: Vec<u8> = http.headers.iter().map(|b| b.to_ascii_lowercase()).collect();
        assert!(find_subsequence(&lowered, b"transfer-encoding").is_none());
        assert!(find_subsequence(&http.headers, b"Content-Length: 11\r\n").is_some());
        assert!(find_subsequence(&http.headers, b"Connection: close\r\n").is_some());
    }

    #[test]
    fn parses_empty_chunked_body_and_chunk_extensions_and_trailers() {
        // Verify an empty chunked request decodes to zero content length
        let empty = b"POST http://example.com/empty HTTP/1.1\r\n\
                      Host: example.com\r\n\
                      Transfer-Encoding: chunked\r\n\r\n\
                      0\r\n\r\n";
        let http_empty = Http::parse(empty).expect("parsed empty chunked");
        assert!(http_empty.body.is_empty());
        assert!(find_subsequence(&http_empty.headers, b"Content-Length: 0\r\n").is_some());

        // Verify chunk extensions and trailer headers are handled cleanly
        let with_ext_and_trailer = b"POST http://example.com/ext HTTP/1.1\r\n\
                                     Host: example.com\r\n\
                                     Transfer-Encoding: chunked\r\n\r\n\
                                     3;ext=1\r\n\
                                     abc\r\n\
                                     0\r\n\
                                     X-Trailer: done\r\n\r\n";
        let http_ext = Http::parse(with_ext_and_trailer).expect("parsed chunked with ext+trailer");
        assert_eq!(http_ext.body, b"abc".as_slice());
        assert!(find_subsequence(&http_ext.headers, b"Content-Length: 3\r\n").is_some());
    }

    #[test]
    fn reports_try_again_for_incomplete_chunked_bodies() {
        // Verify truncated chunked bodies at various stages return TryAgain
        for partial in [
            b"POST http://x/y HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice(),
            b"POST http://x/y HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel".as_slice(),
            b"POST http://x/y HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n".as_slice(),
            b"POST http://x/y HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n".as_slice(),
            b"POST http://x/y HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Trailer: 1\r\n".as_slice(),
        ] {
            assert!(
                matches!(Http::parse(partial), Err(ParseError::TryAgain)),
                "expected TryAgain for {:?}",
                String::from_utf8_lossy(partial)
            );
        }
    }

    #[test]
    fn rejects_malformed_chunked_bodies_and_conflicting_framing_headers() {
        // Verify invalid chunk sizes, missing newlines, and conflicting framing fail
        for bad in [
            // Invalid hexadecimal chunk size
            b"POST http://x/y HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\n\r\n".as_slice(),
            // Missing CRLF after chunk payload
            b"POST http://x/y HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcXX0\r\n\r\n".as_slice(),
            // Conflicting framing headers for request smuggling protection
            b"POST http://x/y HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n".as_slice(),
            // Unsupported transfer coding
            b"POST http://x/y HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\n\r\n".as_slice(),
            // CONNECT request with transfer encoding header
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".as_slice(),
        ] {
            assert!(
                matches!(Http::parse(bad), Err(ParseError::Malformed)),
                "expected Malformed for {:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }
}
