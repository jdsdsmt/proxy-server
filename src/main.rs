//! A forward HTTP proxy built from raw TCP sockets.
//!
//! The [`http`] module parses inbound requests and rebuilds them for the origin server.
//! The [`proxy`] module runs one async task per client, relays bytes both ways, and logs results.
//! The [`logger`] module writes log entries on a dedicated thread so proxy tasks never block on disk I/O.

mod http;
mod logger;
mod proxy;

use crate::logger::LogSender;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinSet;

/// Runtime configuration for the proxy server.
struct Config {
    host: String,
    port: u16,
    log: String,
    timeouts: proxy::Timeouts,
}

const USAGE: &str = "\
proxy-server — a forward HTTP proxy built from raw TCP sockets

Usage:
  proxy-server [--host ADDR] [--port N] [--log FILE]
               [--connect-timeout SECS] [--idle-timeout SECS]

Defaults:
  --host             127.0.0.1
  --port             8080
  --log              proxy.log
  --connect-timeout  10
  --idle-timeout     60

To use it from a browser, set the HTTP proxy to:
  <this host> : <this port>
and then load an http:// or https:// web page.";

/// Parse a positive integer seconds flag into a [`Duration`].
fn parse_positive_secs(flag: &str, value: Option<String>) -> Result<Duration, String> {
    let raw = value.ok_or_else(|| format!("missing value for {flag}"))?;
    let secs: u64 = raw
        .parse()
        .map_err(|_| format!("{flag} must be a positive number of seconds"))?;
    if secs == 0 {
        return Err(format!("{flag} must be greater than 0"));
    }
    Ok(Duration::from_secs(secs))
}

/// Parse the command-line arguments into a [`Config`].
fn parse_args() -> Result<Config, String> {
    parse_args_from(std::env::args().skip(1))
}

/// Parse an iterator of CLI arguments into a [`Config`].
fn parse_args_from<I>(args: I) -> Result<Config, String>
where
    I: IntoIterator<Item = String>,
{
    let mut host = "127.0.0.1".to_string();
    let mut port: u16 = 8080;
    let mut log = "proxy.log".to_string();
    let mut timeouts = proxy::Timeouts::default();

    // Walk through CLI flags and override the default values.
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                print!("{USAGE}");
                std::process::exit(0);
            }
            "--host" => host = args.next().ok_or("missing value for --host")?,
            "--port" => {
                port = args
                    .next()
                    .and_then(|s| s.parse().ok())
                    .ok_or("--port must be a number")?
            }
            "--log" => log = args.next().ok_or("missing value for --log")?,
            "--connect-timeout" => {
                timeouts.connect = parse_positive_secs("--connect-timeout", args.next())?;
            }
            "--idle-timeout" => {
                timeouts.idle_relay = parse_positive_secs("--idle-timeout", args.next())?;
            }
            other => return Err(format!("unknown argument: {other}\n\n{USAGE}")),
        }
    }

    Ok(Config {
        host,
        port,
        log,
        timeouts,
    })
}

#[tokio::main]
async fn main() {
    // Parse CLI options before starting any threads or sockets.
    let cfg = match parse_args() {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };

    // Start the logger thread once and hand a sender to every connection.
    // Joining the thread on shutdown flushes the log file cleanly.
    let (log_tx, log_handle) = logger::spawn_logger(&cfg.log);
    let log_tx = Arc::new(log_tx);

    println!(
        "proxy-server listening on {}:{}  (telemetry -> {})",
        cfg.host, cfg.port, cfg.log
    );
    println!(
        "Point your browser's HTTP proxy at it and load a web page.\n\
         Press Ctrl+C once to shut down gracefully — the log is flushed on exit."
    );

    // Broadcast channel for graceful shutdown, so even a task spawned right as
    // Ctrl+C fires sees true without missing a wakeup.
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut tasks = run(&cfg, log_tx.clone(), shutdown_rx).await;

    // Signal active tasks to stop, drop our log sender, and drain connections.
    let _ = shutdown_tx.send(true);
    drop(log_tx);
    drain_active_requests(&mut tasks).await;

    // Wait for the logger thread so all buffered entries flush to disk.
    match log_handle.join() {
        Ok(Ok(())) => println!("telemetry flushed to {}", cfg.log),
        Ok(Err(e)) => eprintln!("logger failed during shutdown: {e}"),
        Err(_) => eprintln!("logger thread panicked during shutdown"),
    }
}

/// Accept connections until Ctrl+C is pressed, then return the active task set
/// so the caller can drain and tear down gracefully.
async fn run(
    cfg: &Config,
    log_tx: Arc<LogSender>,
    shutdown_rx: watch::Receiver<bool>,
) -> JoinSet<()> {
    // Bind the listening TCP socket before starting the accept loop.
    let listener = match tokio::net::TcpListener::bind((cfg.host.as_str(), cfg.port)).await {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!("failed to bind {}:{}: {e}", cfg.host, cfg.port);
            std::process::exit(1);
        }
    };

    let mut tasks = JoinSet::new();

    // Accept new clients, reap finished tasks, or exit on Ctrl+C.
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _remote)) => {
                        // Spawn a dedicated task for each incoming client.
                        let tx = (*log_tx).clone();
                        let sd = shutdown_rx.clone();
                        let timeouts = cfg.timeouts;
                        tasks.spawn(async move {
                            if let Err(e) =
                                proxy::handle_client(stream, tx, sd, timeouts).await
                            {
                                eprintln!("connection error: {e}");
                            }
                        });
                    }
                    Err(e) => eprintln!("accept failed: {e}"),
                }
            }
            // Reap finished connection tasks continuously so the JoinSet never
            // accumulates completed handles during long runs.
            Some(res) = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(e) = res {
                    if !e.is_cancelled() {
                        eprintln!("connection task panicked: {e}");
                    }
                }
            }
            _ = tokio::signal::ctrl_c() => {
                // Stop accepting so main can drain in-flight connections.
                println!("\nshutting down — finishing in-flight connections…");
                break;
            }
        }
    }

    tasks
}

/// Wait up to 5 seconds for in-flight connection tasks to exit cleanly, then
/// force-abort any stragglers so every `LogSender` clone is dropped.
async fn drain_active_requests(tasks: &mut JoinSet<()>) {
    // Give active connections a brief window to finish cleanly.
    let drain_result = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(res) = tasks.join_next().await {
            if let Err(e) = res {
                if !e.is_cancelled() {
                    eprintln!("connection task panicked during shutdown: {e}");
                }
            }
        }
    })
    .await;

    // Force-abort any leftover tasks so the logger channel can close.
    if drain_result.is_err() && !tasks.is_empty() {
        eprintln!(
            "shutdown drain timed out with {} active connection(s); aborting remaining tasks",
            tasks.len()
        );
        tasks.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_args_uses_default_timeouts() {
        let cfg = parse_args_from(std::iter::empty::<String>()).unwrap();
        assert_eq!(cfg.timeouts.connect, proxy::CONNECT_TIMEOUT);
        assert_eq!(cfg.timeouts.idle_relay, proxy::IDLE_RELAY_TIMEOUT);
        assert_eq!(cfg.timeouts.request_read, proxy::REQUEST_READ_TIMEOUT);
    }

    #[test]
    fn parse_args_accepts_connect_and_idle_timeout_overrides() {
        let args = [
            "--connect-timeout",
            "3",
            "--idle-timeout",
            "15",
            "--port",
            "9090",
        ]
        .into_iter()
        .map(String::from);
        let cfg = parse_args_from(args).unwrap();
        assert_eq!(cfg.port, 9090);
        assert_eq!(cfg.timeouts.connect, Duration::from_secs(3));
        assert_eq!(cfg.timeouts.idle_relay, Duration::from_secs(15));
    }

    #[test]
    fn parse_args_rejects_zero_or_invalid_timeout() {
        for bad in [
            vec!["--connect-timeout", "0"],
            vec!["--idle-timeout", "0"],
            vec!["--connect-timeout", "abc"],
            vec!["--idle-timeout"],
        ] {
            let res = parse_args_from(bad.into_iter().map(String::from));
            assert!(res.is_err());
        }
    }
}
