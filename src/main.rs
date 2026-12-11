//! A forward HTTP proxy built from raw TCP sockets.
//!
//! The [`http`] module parses inbound requests and rebuilds them for the origin server.
//! The [`filter`] module enforces CONNECT port allowlists, domain and IP blocklists, and SSRF protection.
//! The [`proxy`] module runs one async task per client, relays bytes both ways, and logs results.
//! The [`logger`] module writes log entries on a dedicated thread so proxy tasks never block on disk I/O.

mod filter;
mod http;
mod logger;
mod proxy;

use crate::filter::{ConnectPorts, FilterConfig, FilterRules};
use crate::logger::{ConnectionStats, LogSender};
use std::path::Path;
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
    rules_file: Option<String>,
    block_private_ips: bool,
    connect_ports: ConnectPorts,
}

const USAGE: &str = "\
proxy-server — a forward HTTP proxy built from raw TCP sockets

Usage:
  proxy-server [--host ADDR] [--port N] [--log FILE]
               [--connect-timeout SECS] [--idle-timeout SECS]
               [--rules FILE] [--block-private-ips]
               [--connect-ports PORTS|any]

Defaults:
  --host             127.0.0.1
  --port             8080
  --log              proxy.log
  --connect-timeout  10
  --idle-timeout     60
  --connect-ports    443,8443

Flags:
  --rules FILE          Load domain/IP/CIDR blocklist rules (alias: --blocklist)
  --block-private-ips   Block private, loopback, and link-local IPs (SSRF protection)
  --connect-ports       Comma-separated allowed CONNECT ports, or 'any'

To use it from a browser, set the HTTP proxy to:
  <this host> : <this port>
and then load an http:// or https:// web page.";

/// Parse a positive integer seconds flag into a [`Duration`].
fn parse_positive_secs(flag: &str, value: Option<String>) -> Result<Duration, String> {
    // Read the raw flag value and parse it as an integer
    let raw = value.ok_or_else(|| format!("missing value for {flag}"))?;
    let secs: u64 = raw
        .parse()
        .map_err(|_| format!("{flag} must be a positive number of seconds"))?;
    // Reject zero values and return the duration in seconds
    if secs == 0 {
        return Err(format!("{flag} must be greater than 0"));
    }
    Ok(Duration::from_secs(secs))
}

/// Parse the command line arguments into a [`Config`].
fn parse_args() -> Result<Config, String> {
    // Skip the program name and parse the remaining CLI arguments
    parse_args_from(std::env::args().skip(1))
}

/// Parse an iterator of CLI arguments into a [`Config`].
fn parse_args_from<I>(args: I) -> Result<Config, String>
where
    I: IntoIterator<Item = String>,
{
    // Initialize configuration values with their defaults
    let mut host = "127.0.0.1".to_string();
    let mut port: u16 = 8080;
    let mut log = "proxy.log".to_string();
    let mut timeouts = proxy::Timeouts::default();
    let mut rules_file: Option<String> = None;
    let mut block_private_ips = false;
    let mut connect_ports = ConnectPorts::default();

    // Walk through CLI flags and override the default values
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                // Print usage text and exit cleanly
                print!("{USAGE}");
                std::process::exit(0);
            }
            // Override the listening host address
            "--host" => host = args.next().ok_or("missing value for --host")?,
            "--port" => {
                // Parse and override the listening port
                port = args
                    .next()
                    .and_then(|s| s.parse().ok())
                    .ok_or("--port must be a number")?
            }
            // Override the log file path
            "--log" => log = args.next().ok_or("missing value for --log")?,
            "--connect-timeout" => {
                // Parse and override the upstream connect timeout
                timeouts.connect = parse_positive_secs("--connect-timeout", args.next())?;
            }
            "--idle-timeout" => {
                // Parse and override the idle relay timeout
                timeouts.idle_relay = parse_positive_secs("--idle-timeout", args.next())?;
            }
            "--rules" | "--blocklist" => {
                // Store the optional blocklist rules file path
                let path = args
                    .next()
                    .ok_or_else(|| format!("missing value for {arg}"))?;
                rules_file = Some(path);
            }
            // Enable blocking of private and loopback addresses
            "--block-private-ips" => block_private_ips = true,
            "--connect-ports" => {
                // Parse the allowed ports list for CONNECT tunnels
                let spec = args.next().ok_or("missing value for --connect-ports")?;
                connect_ports = ConnectPorts::parse(&spec)?;
            }
            // Return an error with usage help on unknown flags
            other => return Err(format!("unknown argument: {other}\n\n{USAGE}")),
        }
    }

    // Build and return the populated configuration struct
    Ok(Config {
        host,
        port,
        log,
        timeouts,
        rules_file,
        block_private_ips,
        connect_ports,
    })
}

/// Build a [`FilterConfig`] from parsed CLI options, loading any rules file.
fn build_filter_config(cfg: &Config) -> Result<FilterConfig, String> {
    // Load rules from disk when a rules file path is provided
    let rules = match &cfg.rules_file {
        Some(path) => FilterRules::from_file(Path::new(path))?,
        None => FilterRules::default(),
    };
    // Assemble and return the complete filter configuration
    Ok(FilterConfig {
        rules,
        block_private_ips: cfg.block_private_ips,
        connect_ports: cfg.connect_ports.clone(),
    })
}

#[tokio::main]
async fn main() {
    // Parse CLI options before starting any threads or sockets
    let cfg = match parse_args() {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };

    // Load filtering rules and port policies before accepting sockets
    let filter = match build_filter_config(&cfg) {
        Ok(filter) => Arc::new(filter),
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };

    // Track active and peak connections across all tasks and surface them in analytics
    let stats = Arc::new(ConnectionStats::new());

    // Start the logger thread once and share a sender with every connection
    let (log_tx, log_handle) = logger::spawn_logger(&cfg.log, stats.clone());
    let log_tx = Arc::new(log_tx);

    // Print startup banner and shutdown instructions to the console
    println!(
        "proxy-server listening on {}:{}  (telemetry -> {})",
        cfg.host, cfg.port, cfg.log
    );
    println!(
        "Point your browser's HTTP proxy at it and load a web page.\n\
         Press Ctrl+C once to shut down gracefully — the log is flushed on exit."
    );

    // Create the shutdown watch channel and run the accept loop
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut tasks = run(&cfg, log_tx.clone(), stats, filter, shutdown_rx).await;

    // Signal active tasks to stop, drop the log sender, and drain connections
    let _ = shutdown_tx.send(true);
    drop(log_tx);
    drain_active_requests(&mut tasks).await;

    // Wait for the logger thread so all buffered entries flush to disk
    match log_handle.join() {
        Ok(Ok(())) => println!("telemetry flushed to {}", cfg.log),
        Ok(Err(e)) => eprintln!("logger failed during shutdown: {e}"),
        Err(_) => eprintln!("logger thread panicked during shutdown"),
    }
}

/// Accept connections until interrupt is pressed, then return the active task set
/// so the caller can drain and tear down gracefully.
async fn run(
    cfg: &Config,
    log_tx: Arc<LogSender>,
    stats: Arc<ConnectionStats>,
    filter: Arc<FilterConfig>,
    shutdown_rx: watch::Receiver<bool>,
) -> JoinSet<()> {
    // Bind the listening TCP socket before starting the accept loop
    let listener = match tokio::net::TcpListener::bind((cfg.host.as_str(), cfg.port)).await {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!("failed to bind {}:{}: {e}", cfg.host, cfg.port);
            std::process::exit(1);
        }
    };

    // Track spawned client connection tasks in a join set
    let mut tasks = JoinSet::new();

    // Accept new clients, reap finished tasks, or exit on interrupt
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _remote)) => {
                        // Clone shared handles and spawn a dedicated task for each incoming client
                        let tx = (*log_tx).clone();
                        let sd = shutdown_rx.clone();
                        let timeouts = cfg.timeouts;
                        let conn_stats = stats.clone();
                        let conn_filter = filter.clone();
                        tasks.spawn(async move {
                            // Run the client handler and print any connection error
                            if let Err(e) = proxy::handle_client(
                                stream,
                                tx,
                                sd,
                                timeouts,
                                conn_stats,
                                conn_filter,
                            )
                            .await
                            {
                                eprintln!("connection error: {e}");
                            }
                        });
                    }
                    // Report socket accept errors without exiting the loop
                    Err(e) => eprintln!("accept failed: {e}"),
                }
            }
            // Reap finished connection tasks continuously so the JoinSet stays bounded
            Some(res) = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(e) = res {
                    if !e.is_cancelled() {
                        eprintln!("connection task panicked: {e}");
                    }
                }
            }
            _ = tokio::signal::ctrl_c() => {
                // Stop accepting so main can drain active connections
                println!("\nshutting down — finishing in-flight connections…");
                break;
            }
        }
    }

    // Return remaining active tasks for graceful draining
    tasks
}

/// Wait up to 5 seconds for active connection tasks to exit cleanly, then
/// abort any stragglers so every `LogSender` clone is dropped.
async fn drain_active_requests(tasks: &mut JoinSet<()>) {
    // Give active connections a brief window to finish cleanly
    let drain_result = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(res) = tasks.join_next().await {
            // Report any task panic that happened during shutdown
            if let Err(e) = res {
                if !e.is_cancelled() {
                    eprintln!("connection task panicked during shutdown: {e}");
                }
            }
        }
    })
    .await;

    // Abort any leftover tasks so the logger channel can close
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
        // Parse empty arguments and verify the default timeout values
        let cfg = parse_args_from(std::iter::empty::<String>()).unwrap();
        assert_eq!(cfg.timeouts.connect, proxy::CONNECT_TIMEOUT);
        assert_eq!(cfg.timeouts.idle_relay, proxy::IDLE_RELAY_TIMEOUT);
        assert_eq!(cfg.timeouts.request_read, proxy::REQUEST_READ_TIMEOUT);
    }

    #[test]
    fn parse_args_accepts_connect_and_idle_timeout_overrides() {
        // Build sample CLI flags with custom port and timeout values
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
        // Parse the flags and verify the overridden fields
        let cfg = parse_args_from(args).unwrap();
        assert_eq!(cfg.port, 9090);
        assert_eq!(cfg.timeouts.connect, Duration::from_secs(3));
        assert_eq!(cfg.timeouts.idle_relay, Duration::from_secs(15));
    }

    #[test]
    fn parse_args_rejects_zero_or_invalid_timeout() {
        // Verify zero, nonnumeric, and missing timeout flags return errors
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

    #[test]
    fn parse_args_uses_default_filter_settings() {
        // Parse empty arguments and verify default filter configuration
        let cfg = parse_args_from(std::iter::empty::<String>()).unwrap();
        assert_eq!(cfg.rules_file, None);
        assert!(!cfg.block_private_ips);
        assert_eq!(cfg.connect_ports, filter::ConnectPorts::default());
    }

    #[test]
    fn parse_args_accepts_rules_blocklist_ssrf_and_connect_ports() {
        // Parse rules, private IP blocking, and custom connect port list
        let args = [
            "--rules",
            "rules.txt",
            "--block-private-ips",
            "--connect-ports",
            "443,8443,9443",
        ]
        .into_iter()
        .map(String::from);
        let cfg = parse_args_from(args).unwrap();
        assert_eq!(cfg.rules_file.as_deref(), Some("rules.txt"));
        assert!(cfg.block_private_ips);
        assert!(cfg.connect_ports.is_allowed(9443));
        assert!(!cfg.connect_ports.is_allowed(80));

        // Parse the blocklist flag alias with wildcard port access
        let alias_args = ["--blocklist", "block.txt", "--connect-ports", "any"]
            .into_iter()
            .map(String::from);
        let alias_cfg = parse_args_from(alias_args).unwrap();
        assert_eq!(alias_cfg.rules_file.as_deref(), Some("block.txt"));
        assert_eq!(alias_cfg.connect_ports, filter::ConnectPorts::Any);
    }

    #[test]
    fn parse_args_rejects_invalid_filter_flags() {
        // Verify missing or malformed filter arguments return errors
        for bad in [
            vec!["--rules"],
            vec!["--blocklist"],
            vec!["--connect-ports"],
            vec!["--connect-ports", "0"],
            vec!["--connect-ports", "bad"],
        ] {
            let res = parse_args_from(bad.iter().copied().map(String::from));
            assert!(res.is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn build_filter_config_loads_rules_file_and_propagates_flags() {
        // Write a temporary rules file to disk
        let mut path = std::env::temp_dir();
        path.push(format!("proxy_main_test_{}.rules", std::process::id()));
        std::fs::write(&path, "blocked.example\n").unwrap();

        // Parse CLI options pointing to the temporary rules file
        let cfg = parse_args_from([
            "--rules".to_string(),
            path.to_string_lossy().into_owned(),
            "--block-private-ips".to_string(),
            "--connect-ports".to_string(),
            "443".to_string(),
        ])
        .unwrap();

        // Build the filter config and remove the temporary file
        let filter = build_filter_config(&cfg).unwrap();
        let _ = std::fs::remove_file(&path);

        // Verify flags and loaded rules are applied correctly
        assert!(filter.block_private_ips);
        assert!(filter.is_connect_port_allowed(443));
        assert!(!filter.is_connect_port_allowed(8443));
        assert!(filter.check_target_host("blocked.example").is_some());
    }
}
