//! A forward HTTP proxy built from raw TCP sockets.
//!
//! Modules
//! -------
//! * [`http`]  — parse the inbound request (absolute-form target, headers, body)
//!               and reconstruct it for the origin server.
//! * [`proxy`] — one function per client connection: forward the request, relay
//!               the response (one thread per direction), and emit telemetry.
//! * [`logger`]— a dedicated logger thread fed over a channel so proxy threads
//!               never block on file I/O.

mod http;
mod logger;
mod proxy;

/// Runtime configuration for the proxy server.
struct Config {
    host: String,
    port: u16,
    log: String,
}

const USAGE: &str = "\
proxy-server — a forward HTTP proxy built from raw TCP sockets

Usage:
  proxy-server [--host ADDR] [--port N] [--log FILE]

Defaults:
  --host  127.0.0.1
  --port  8080
  --log   proxy.log

To use it from a browser, set the HTTP proxy to:
  <this host> : <this port>
and then load an http:// web page.";

/// Parse the command-line arguments into a [`Config`].
fn parse_args() -> Result<Config, String> {
    let mut host = "127.0.0.1".to_string();
    let mut port: u16 = 8080;
    let mut log = "proxy.log".to_string();

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                print!("{USAGE}");
                std::process::exit(0);
            }
            "--host" => host = args.next().ok_or("missing value for --host")?.clone(),
            "--port" => {
                port = args
                    .next()
                    .and_then(|s| s.parse().ok())
                    .ok_or("--port must be a number")?
            }
            "--log" => log = args.next().ok_or("missing value for --log")?.clone(),
            other => return Err(format!("unknown argument: {other}\n\n{USAGE}")),
        }
    }

    Ok(Config { host, port, log })
}

#[tokio::main]
async fn main() {
    let cfg = match parse_args() {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };

    // Start the logger thread once; hand a sender to every connection.
    let log_tx = logger::spawn_logger(&cfg.log);
    println!(
        "proxy-server listening on {}:{}  (telemetry -> {})",
        cfg.host, cfg.port, cfg.log
    );
    println!("Point your browser's HTTP proxy at it and load a http:// site.\n");

    let listener = match tokio::net::TcpListener::bind((cfg.host.as_str(), cfg.port)).await {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!("failed to bind {}:{}: {e}", cfg.host, cfg.port);
            std::process::exit(1);
        }
    };

    // Milestone 2: a single tokio event loop accepts each connection and spawns
    // an async task for it, so any number of connections run concurrently on a
    // handful of OS threads (no per-connection OS thread).
    loop {
        match listener.accept().await {
            Ok((stream, _remote)) => {
                let tx = log_tx.clone();
                tokio::spawn(async move {
                    if let Err(e) = proxy::handle_client(stream, tx).await {
                        eprintln!("connection error: {e}");
                    }
                });
            }
            Err(e) => eprintln!("accept failed: {e}"),
        }
    }
}
