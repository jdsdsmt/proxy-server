# Encrypted Forward Proxy Server (`proxy-server`)

**Author:** Jordan Dooley  
**Course:** Networking and Data Communications (Dr. Francis Akowuah)  
**Target Submission:** December 11, 2026  

A concurrent HTTP/1.1 and HTTPS (`CONNECT`) forward proxy written from scratch in Rust with raw TCP sockets and Tokio (`v1.54.1`), using zero third party runtime dependencies beyond `tokio`.

## Features

* **Concurrent Async I/O**: One Tokio task per client tracked in a `JoinSet` with continuous reaping and graceful `Ctrl+C` drain (`5s` timeout).
* **HTTP/1.1 Forwarding and Chunked Bodies**: Rewrites absolute form URLs to origin form, strips hop by hop headers, decodes `Transfer-Encoding: chunked` requests into `Content-Length`, and blocks conflicting framing headers (`400 Bad Request`).
* **HTTPS `CONNECT` Tunneling (Option B)**: Opens transparent bidirectional TCP tunnels (`200 Connection Established`) with half close propagation so TLS stays encrypted end to end between browser and origin.
* **Filtering and SSRF Defense**: Enforces `CONNECT` port allowlists (`443,8443` default), domain, wildcard, suffix, IP, and CIDR blocklists (`--rules`), optional private IP SSRF blocking (`--block-private-ips`), and DNS pinning.
* **Timeouts and Error Responses**: Bounds request reads (`15s`), DNS and connect (`10s`), and idle relay reads (`60s`), returning explicit `400`, `403`, `502`, or `504` responses.
* **Async Telemetry and Analytics**: Pushes log records over `std::sync::mpsc` to a dedicated writer thread and outputs periodic (`60s`) and shutdown Traffic Analytics summaries.

## Architecture

### System Overview

```mermaid
flowchart LR
    Client["Client or Browser"] --> Listener["TcpListener and JoinSet\n(src/main.rs)"]
    Listener -->|"1 task per client"| Proxy["handle_client\n(src/proxy.rs)"]
    Proxy --> Parse["Http::parse\n(src/http.rs)"]
    Proxy --> Filter["FilterConfig and DNS Pin\n(src/filter.rs)"]
    Proxy <-->|"HTTP and TLS Relay"| Origin["Origin Server"]
    Proxy -.->|"mpsc Entry"| Logger["Logger Thread\n(src/logger.rs)"]
    Logger --> Out["proxy.log and Analytics"]
```

### Request and Tunnel Flow

```mermaid
flowchart TD
    Req["Read Request (15s timeout, 1 MiB max)"] -->|Invalid| E400["400 Bad Request"]
    Req --> Chk["Check CONNECT Port, Rules, and SSRF"]
    Chk -->|Blocked| E403["403 Forbidden"]
    Chk -->|Allowed| DNS["DNS Lookup and Validate All Resolved IPs (10s)"]
    DNS -->|Private or Blocked IP| E403
    DNS -->|Connect Error or Timeout| E502["502 or 504 Error"]
    DNS -->|Dialed SocketAddr| Mode{"Method is CONNECT"}
    Mode -->|No, Direct HTTP| HTTP["Send origin form and body\nRelay response (60s idle)"]
    Mode -->|Yes, HTTPS Tunnel| TLS["Send 200 Connection Established\nBidirectional relay (60s idle)"]
```

### Modules

| File | Role |
| --- | --- |
| [src/main.rs](src/main.rs) | CLI parsing, `TcpListener::bind`, `JoinSet` task loop, `Ctrl+C` `watch` broadcast, and 5s connection drain |
| [src/http.rs](src/http.rs) | HTTP/1.1 request parsing, URL rewriting, header cleanup, `Content-Length` and chunked body decoding |
| [src/filter.rs](src/filter.rs) | `CONNECT` port allowlist, line based domain, IP, and CIDR rules, and `is_private_or_loopback` SSRF check |
| [src/proxy.rs](src/proxy.rs) | Timeouts, DNS pinned dialing, bidirectional split socket relay, and `400`, `403`, `502`, or `504` error responses |
| [src/logger.rs](src/logger.rs) | Lock free `mpsc` writer thread, atomic `ConnectionStats` (`active` and `peak`), and `Analytics` summaries |
| [bench_proxy.py](bench_proxy.py) | Concurrency stress benchmark (`10` to `250` concurrent mixed `GET`, `POST`, and `CONNECT` clients) |

## Key Behavior and Design Notes

* **Encryption Model (Option B)**: Client to proxy uses plain TCP, while HTTPS requests use `CONNECT` so TLS handshakes and payloads remain encrypted end to end without MITM certificates.
* **Windows `SO_REUSEADDR` Omission**: Uses `tokio::net::TcpListener::bind` without `SO_REUSEADDR`, preventing local socket hijacking on Windows.
* **DNS Pinning and Smuggling Defense**: Resolves DNS once, rejects the connection if *any* returned IP matches `--rules` or `--block-private-ips` (including IPv4 mapped IPv6), and dials the validated `SocketAddr` directly. Rejects requests containing both `Transfer-Encoding` and `Content-Length`.
* **Telemetry Line Format**:
  `{timestamp_ms} | {local_time} | {client} -> {host}:{port} [{protocol}] {method} {path} {bytes_in}i/{bytes_out}o -> {status} | {duration_ms}ms | {outcome}`
  Pending `"started"` lines provide live visibility for open tunnels and are excluded from `Analytics` totals so requests are never counted twice.

## How to Build and Run

### Build and Launch

```powershell
# Build and run tests
cargo build --release
cargo test

# Run with defaults on localhost port 8080 and log to proxy.log
cargo run --release

# Run with blocklist and SSRF protection
.\target\release\proxy-server.exe --rules rules.example --block-private-ips
```

Configure Firefox or Chrome HTTP and HTTPS proxy to `127.0.0.1:8080`, or test via `curl.exe -x http://127.0.0.1:8080 ...`. Press `Ctrl+C` once to drain connections and print the final Traffic Analytics Summary.

### CLI Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--host ADDR` | `127.0.0.1` | Bind IP address |
| `--port N` | `8080` | Listening port |
| `--log FILE` | `proxy.log` | Log file path (also printed to stdout) |
| `--connect-timeout SECS` | `10` | DNS and upstream connect timeout |
| `--idle-timeout SECS` | `60` | Idle relay read timeout |
| `--rules FILE` (`--blocklist`) | *(none)* | Domain, wildcard, IP, and CIDR blocklist file |
| `--block-private-ips` | `false` | Block private, loopback, and link local IPs (SSRF) |
| `--connect-ports PORTS\|any` | `443,8443` | Allowed `CONNECT` ports or `any` |

### Blocklist Format (`--rules`)

Ignores blank lines and `#` comments (see [rules.example](rules.example)):
* Exact host (`example.org`), wildcard subdomain (`*.doubleclick.net`), or apex and subdomain suffix (`.ads.example.net`)
* Exact IPv4 or IPv6 (`9.9.9.9`, `2001:db8::42`) or CIDR (`8.8.8.0/24`, `fc00::/7`)

## Testing and Benchmark Results

* **Unit and Integration Suite (`cargo test`)**: **69 passed, 0 failed** (HTTP and chunked parsing, rules, SSRF, and DNS pinning, `400`, `403`, `502`, and `504` responses, `CONNECT` tunnels, timeouts, and analytics).
* **Logging Audit**: Controlled `curl.exe -x` (`GET`, `POST`, `403`, `502`) and `CONNECT` requests matched all 6 terminal log entries with exact status codes, byte counts, and outcomes.
* **Stress Benchmark (`python bench_proxy.py`, release build)**: Mixed `GET`, `POST`, and `CONNECT` workload against local `127.0.0.1` servers (warmed baseline: `6.38 MB`, `105` handles):

| Concurrency | Requests | Error Rate | Throughput (req/s) | Avg (ms) | P95 (ms) | P99 (ms) | Mem (MB) | Handles |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 10 | 100 | 0.00% | 1248.3 | 7.12 | 15.82 | 20.19 | 6.66 | 109 |
| 50 | 200 | 0.00% | 1489.7 | 26.69 | 37.10 | 41.90 | 7.68 | 119 |
| 100 | 400 | 0.00% | 1624.6 | 51.71 | 72.38 | 76.15 | 8.48 | 137 |
| 250 | 1000 | 0.00% | 1548.5 | 137.43 | 180.83 | 193.65 | 10.16 | 138 |

## Limitations and Future Work

* **No Direct HTTP Keep Alive**: `Connection: close` is forced on plain HTTP requests (does not affect `CONNECT` tunnels, which support HTTP/1.1 keep alive and HTTP/2 end to end).
* **1 MiB Direct HTTP Request Cap**: Direct HTTP headers and `Content-Length` or chunked request bodies buffer up to `1 MiB` (`CONNECT` tunnels stream unbounded data).
* **Plain TCP Client Leg (Option B)**: `CONNECT host:port` metadata and plain `http://` traffic are unencrypted between client and proxy (Option A `tokio-rustls` client to proxy TLS deferred).
* **No Caching, MITM, or Unix `SIGTERM`**: Intentionally omitted for simplicity and stability (`Ctrl+C` handles graceful shutdown).
