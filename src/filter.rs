//! Domain, IP, CIDR, SSRF, and CONNECT-port filtering rules.
//!
//! Rules are loaded from an optional line-based configuration file (`#` comments
//! ignored) supporting exact hosts, wildcard/suffix domains, exact IPs, and
//! IPv4/IPv6 CIDRs. Opt-in SSRF protection rejects private, loopback,
//! link-local, multicast, and unspecified IP addresses.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

/// Default ports permitted for `CONNECT` tunnels when `--connect-ports` is omitted.
pub const DEFAULT_CONNECT_PORTS: &[u16] = &[443, 8443];

/// Policy controlling which destination ports are allowed for `CONNECT` requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectPorts {
    /// Allow any non-zero `u16` port.
    Any,
    /// Allow only the specified set of ports.
    Allowed(HashSet<u16>),
}

impl Default for ConnectPorts {
    fn default() -> Self {
        Self::Allowed(DEFAULT_CONNECT_PORTS.iter().copied().collect())
    }
}

impl ConnectPorts {
    /// Parse a `--connect-ports` CLI value (`"any"` or comma-separated ports).
    pub fn parse(spec: &str) -> Result<Self, String> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err("--connect-ports cannot be empty".to_string());
        }
        if trimmed.eq_ignore_ascii_case("any") {
            return Ok(Self::Any);
        }

        let mut ports = HashSet::new();
        for part in trimmed.split(',') {
            let token = part.trim();
            if token.is_empty() {
                return Err(format!("invalid empty port entry in --connect-ports: {spec:?}"));
            }
            let port: u16 = token
                .parse()
                .map_err(|_| format!("invalid port {token:?} in --connect-ports"))?;
            if port == 0 {
                return Err("--connect-ports cannot include port 0".to_string());
            }
            ports.insert(port);
        }
        Ok(Self::Allowed(ports))
    }

    /// Return `true` if `port` is allowed for a `CONNECT` tunnel.
    pub fn is_allowed(&self, port: u16) -> bool {
        if port == 0 {
            return false;
        }
        match self {
            Self::Any => true,
            Self::Allowed(ports) => ports.contains(&port),
        }
    }
}

/// An IPv4 or IPv6 CIDR range stored with its masked network prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cidr {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl Cidr {
    /// Parse a CIDR string like `"10.0.0.0/8"` or `"fc00::/7"`.
    pub fn parse(s: &str) -> Result<Self, String> {
        let (addr_part, prefix_part) = s
            .split_once('/')
            .ok_or_else(|| format!("expected CIDR notation 'ip/prefix', got {s:?}"))?;
        let ip: IpAddr = addr_part
            .parse()
            .map_err(|_| format!("invalid IP address in CIDR {s:?}"))?;
        let prefix: u32 = prefix_part
            .parse()
            .map_err(|_| format!("invalid prefix length in CIDR {s:?}"))?;

        match ip {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err(format!("IPv4 CIDR prefix /{prefix} exceeds 32 in {s:?}"));
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                Ok(Self::V4 {
                    network: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(format!("IPv6 CIDR prefix /{prefix} exceeds 128 in {s:?}"));
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                Ok(Self::V6 {
                    network: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    }

    /// Return `true` if `ip` falls inside this CIDR range.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (Self::V4 { network, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == network,
            (Self::V4 { network, mask }, IpAddr::V6(v6)) => v6
                .to_ipv4_mapped()
                .is_some_and(|v4| (u32::from(v4) & mask) == network),
            (Self::V6 { network, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == network,
            (Self::V6 { .. }, IpAddr::V4(_)) => false,
        }
    }
}

/// Parsed domain, IP, and CIDR blocklist rules.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilterRules {
    exact_hosts: HashSet<String>,
    /// Leading-dot suffixes (e.g., `.doubleclick.net`) matching the apex domain and subdomains.
    dot_suffixes: Vec<String>,
    /// Wildcard suffixes (e.g., `*.ads.example.com` stored as `.ads.example.com`) matching subdomains only.
    wildcard_suffixes: Vec<String>,
    exact_ips: HashSet<IpAddr>,
    cidrs: Vec<Cidr>,
}

/// Validate and normalize a domain label sequence (without wildcard or leading dot).
fn normalize_domain(raw: &str, line_num: usize) -> Result<String, String> {
    let trimmed = raw.trim_end_matches('.');
    if trimmed.is_empty()
        || trimmed.starts_with('.')
        || trimmed.contains("..")
        || trimmed.contains('*')
    {
        return Err(format!("line {line_num}: invalid domain rule {raw:?}"));
    }
    Ok(trimmed.to_ascii_lowercase())
}

impl FilterRules {
    /// Parse line-based blocklist rules (`#` comments and blank lines ignored).
    pub fn parse(input: &str) -> Result<Self, String> {
        let mut rules = Self::default();

        for (idx, raw_line) in input.lines().enumerate() {
            let line_num = idx + 1;
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if line.chars().any(char::is_whitespace) {
                return Err(format!(
                    "line {line_num}: unexpected whitespace in rule {line:?}"
                ));
            }

            if line.contains('/') {
                let cidr = Cidr::parse(line).map_err(|e| format!("line {line_num}: {e}"))?;
                rules.cidrs.push(cidr);
            } else if let Ok(ip) = strip_ipv6_brackets(line).parse::<IpAddr>() {
                rules.exact_ips.insert(ip);
            } else if let Some(rest) = line.strip_prefix("*.") {
                let domain = normalize_domain(rest, line_num)?;
                rules.wildcard_suffixes.push(format!(".{domain}"));
            } else if let Some(rest) = line.strip_prefix('.') {
                let domain = normalize_domain(rest, line_num)?;
                rules.dot_suffixes.push(format!(".{domain}"));
            } else {
                let domain = normalize_domain(line, line_num)?;
                rules.exact_hosts.insert(domain);
            }
        }

        Ok(rules)
    }

    /// Load blocklist rules from a file on disk.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let contents = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read rules file {}: {e}", path.display()))?;
        Self::parse(&contents)
            .map_err(|e| format!("invalid rule in {}: {e}", path.display()))
    }

    /// Return `true` if a target host string (hostname, IPv4, or bracketed IPv6)
    /// matches any host, suffix, IP, or CIDR block rule.
    pub fn is_host_blocked(&self, host: &str) -> bool {
        let bare = strip_ipv6_brackets(host.trim());
        if let Ok(ip) = bare.parse::<IpAddr>() {
            return self.is_ip_blocked(ip);
        }

        let normalized = bare.trim_end_matches('.').to_ascii_lowercase();
        if self.exact_hosts.contains(&normalized) {
            return true;
        }
        if self
            .wildcard_suffixes
            .iter()
            .any(|suffix| normalized.ends_with(suffix))
        {
            return true;
        }
        self.dot_suffixes
            .iter()
            .any(|suffix| normalized == suffix[1..] || normalized.ends_with(suffix))
    }

    /// Return `true` if a resolved IP address matches any exact IP or CIDR rule.
    pub fn is_ip_blocked(&self, ip: IpAddr) -> bool {
        if self.exact_ips.contains(&ip) {
            return true;
        }
        if let IpAddr::V6(v6) = ip
            && let Some(v4) = v6.to_ipv4_mapped()
            && self.exact_ips.contains(&IpAddr::V4(v4))
        {
            return true;
        }
        self.cidrs.iter().any(|cidr| cidr.contains(ip))
    }
}

/// Complete filtering configuration applied to inbound proxy requests.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilterConfig {
    pub rules: FilterRules,
    pub block_private_ips: bool,
    pub connect_ports: ConnectPorts,
}

impl FilterConfig {
    /// Return a permissive configuration that allows all ports, hosts, and private IPs.
    #[cfg(test)]
    pub fn allow_all() -> Self {
        Self {
            rules: FilterRules::default(),
            block_private_ips: false,
            connect_ports: ConnectPorts::Any,
        }
    }

    /// Return `true` if `port` is permitted for a `CONNECT` request.
    pub fn is_connect_port_allowed(&self, port: u16) -> bool {
        self.connect_ports.is_allowed(port)
    }

    /// Check whether a target host string is blocked before DNS resolution.
    ///
    /// Returns `Some(reason)` when blocked by a rule or by `block_private_ips`
    /// on an IP literal, or `None` when allowed to proceed to resolution.
    pub fn check_target_host(&self, host: &str) -> Option<String> {
        if self.rules.is_host_blocked(host) {
            return Some(format!("target host '{host}' is blocked by filter rules"));
        }
        if self.block_private_ips
            && let Ok(ip) = strip_ipv6_brackets(host.trim()).parse::<IpAddr>()
            && is_private_or_loopback(ip)
        {
            return Some(format!(
                "target IP '{ip}' is blocked by private-IP policy"
            ));
        }
        None
    }

    /// Check whether a resolved IP address is blocked by rules or SSRF policy.
    ///
    /// Returns `Some(reason)` if blocked, or `None` if allowed.
    pub fn check_resolved_ip(&self, ip: IpAddr) -> Option<String> {
        if self.block_private_ips && is_private_or_loopback(ip) {
            return Some(format!(
                "resolved IP '{ip}' is blocked by private-IP policy"
            ));
        }
        if self.rules.is_ip_blocked(ip) {
            return Some(format!(
                "resolved IP '{ip}' is blocked by filter rules"
            ));
        }
        None
    }
}

/// Strip surrounding `[` and `]` from bracketed IPv6 host strings.
pub fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

fn is_private_or_loopback_v4(v4: Ipv4Addr) -> bool {
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_multicast()
        || v4.is_broadcast()
        || v4.octets()[0] == 0
}

/// Return `true` if `ip` is loopback, RFC1918 private, link-local, unique-local,
/// multicast, unspecified, or broadcast (including IPv4-mapped IPv6 addresses).
pub fn is_private_or_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_or_loopback_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_or_loopback_v4(v4);
            }
            let first = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn connect_ports_default_allows_443_and_8443_only() {
        let ports = ConnectPorts::default();
        assert!(ports.is_allowed(443));
        assert!(ports.is_allowed(8443));
        assert!(!ports.is_allowed(80));
        assert!(!ports.is_allowed(22));
        assert!(!ports.is_allowed(8080));
    }

    #[test]
    fn connect_ports_parse_supports_any_and_csv_and_rejects_invalid() {
        let any = ConnectPorts::parse("any").unwrap();
        assert!(any.is_allowed(22));
        assert!(any.is_allowed(443));
        assert!(!any.is_allowed(0));

        let any_upper = ConnectPorts::parse("ANY").unwrap();
        assert_eq!(any_upper, ConnectPorts::Any);

        let csv = ConnectPorts::parse("443, 8443, 9443").unwrap();
        assert!(csv.is_allowed(443));
        assert!(csv.is_allowed(8443));
        assert!(csv.is_allowed(9443));
        assert!(!csv.is_allowed(80));

        for bad in ["", "0", "443,0", "443,", ",443", "abc", "70000"] {
            assert!(
                ConnectPorts::parse(bad).is_err(),
                "expected error for {bad:?}"
            );
        }
    }

    #[test]
    fn rules_parse_exact_hosts_case_insensitively_and_ignores_comments() {
        let input = "
            # Full-line comment
            Example.COM
            blocked.org # inline comment
            
        ";
        let rules = FilterRules::parse(input).unwrap();
        assert!(rules.is_host_blocked("example.com"));
        assert!(rules.is_host_blocked("EXAMPLE.COM"));
        assert!(rules.is_host_blocked("blocked.org"));
        assert!(!rules.is_host_blocked("sub.example.com"));
        assert!(!rules.is_host_blocked("notexample.com"));
    }

    #[test]
    fn rules_parse_wildcard_and_dot_suffix_domains() {
        let input = "
            *.ads.example.com
            .doubleclick.net
        ";
        let rules = FilterRules::parse(input).unwrap();

        // Wildcard `*.ads.example.com` matches subdomains at any depth, without partial label matches.
        assert!(rules.is_host_blocked("tracker.ads.example.com"));
        assert!(rules.is_host_blocked("DEEP.tracker.ads.example.com"));
        assert!(!rules.is_host_blocked("ads.example.com"));
        assert!(!rules.is_host_blocked("myads.example.com"));
        assert!(!rules.is_host_blocked("example.com"));

        // Leading-dot `.doubleclick.net` matches both apex and subdomains, without partial label matches.
        assert!(rules.is_host_blocked("doubleclick.net"));
        assert!(rules.is_host_blocked("ad.doubleclick.net"));
        assert!(rules.is_host_blocked("x.y.doubleclick.net"));
        assert!(!rules.is_host_blocked("notdoubleclick.net"));
    }

    #[test]
    fn rules_parse_exact_ipv4_and_ipv6_including_bracketed_targets() {
        let input = "
            1.2.3.4
            ::1
            2001:db8::42
        ";
        let rules = FilterRules::parse(input).unwrap();
        assert!(rules.is_host_blocked("1.2.3.4"));
        assert!(!rules.is_host_blocked("1.2.3.5"));
        assert!(rules.is_host_blocked("::1"));
        assert!(rules.is_host_blocked("[::1]"));
        assert!(rules.is_host_blocked("[2001:db8::42]"));
        assert!(rules.is_ip_blocked(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))));
        assert!(rules.is_ip_blocked(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn rules_parse_ipv4_and_ipv6_cidrs_and_matches_masked_ranges() {
        let input = "
            10.0.0.0/8
            192.168.1.0/24
            fc00::/7
            2001:db8:abcd::/48
        ";
        let rules = FilterRules::parse(input).unwrap();
        assert!(rules.is_ip_blocked("10.123.45.67".parse().unwrap()));
        assert!(rules.is_host_blocked("10.0.0.1"));
        assert!(!rules.is_ip_blocked("11.0.0.1".parse().unwrap()));

        assert!(rules.is_ip_blocked("192.168.1.254".parse().unwrap()));
        assert!(!rules.is_ip_blocked("192.168.2.1".parse().unwrap()));

        assert!(rules.is_ip_blocked("fd12:3456:789a::1".parse().unwrap()));
        assert!(rules.is_host_blocked("[fc00::1]"));
        assert!(!rules.is_ip_blocked("fe00::1".parse().unwrap()));

        assert!(rules.is_ip_blocked("2001:db8:abcd:0001::5".parse().unwrap()));
        assert!(!rules.is_ip_blocked("2001:db8:abce::5".parse().unwrap()));

        // IPv4-mapped IPv6 addresses should also match IPv4 CIDRs.
        assert!(rules.is_ip_blocked("::ffff:10.9.8.7".parse().unwrap()));
    }

    #[test]
    fn rules_parse_rejects_malformed_cidrs_and_empty_wildcards() {
        for bad in ["10.0.0.0/33", "fc00::/129", "10.0.0.0/abc", "*.", ".", "foo bar"] {
            assert!(
                FilterRules::parse(bad).is_err(),
                "expected parse error for {bad:?}"
            );
        }
    }

    #[test]
    fn private_or_loopback_detects_all_special_and_private_ranges() {
        let blocked = [
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "169.254.169.254",
            "224.0.0.1",
            "0.0.0.0",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "fd00::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
        ];
        for ip_str in blocked {
            let ip: IpAddr = ip_str.parse().unwrap();
            assert!(
                is_private_or_loopback(ip),
                "expected {ip_str} to be private/loopback"
            );
        }

        let public = [
            "93.184.216.34",
            "1.1.1.1",
            "8.8.8.8",
            "172.32.0.1",
            "192.169.0.1",
            "2606:4700:4700::1111",
            "::ffff:93.184.216.34",
        ];
        for ip_str in public {
            let ip: IpAddr = ip_str.parse().unwrap();
            assert!(
                !is_private_or_loopback(ip),
                "expected {ip_str} to be public"
            );
        }
    }

    #[test]
    fn filter_config_checks_host_and_resolved_ip_against_rules_and_ssrf() {
        let rules = FilterRules::parse("blocked.example\n203.0.113.0/24\n").unwrap();
        let cfg = FilterConfig {
            rules,
            block_private_ips: true,
            connect_ports: ConnectPorts::default(),
        };

        assert!(cfg.check_target_host("blocked.example").is_some());
        assert!(cfg.check_target_host("127.0.0.1").is_some());
        assert!(cfg.check_target_host("[::1]").is_some());
        assert!(cfg.check_target_host("allowed.example").is_none());

        assert!(cfg.check_resolved_ip("10.1.2.3".parse().unwrap()).is_some());
        assert!(cfg
            .check_resolved_ip("203.0.113.5".parse().unwrap())
            .is_some());
        assert!(cfg
            .check_resolved_ip("93.184.216.34".parse().unwrap())
            .is_none());

        let permissive = FilterConfig::allow_all();
        assert!(permissive.check_target_host("127.0.0.1").is_none());
        assert!(permissive
            .check_resolved_ip("127.0.0.1".parse().unwrap())
            .is_none());
    }

    #[test]
    fn rules_from_file_reads_disk_rules_and_errors_on_missing_file() {
        let mut path = std::env::temp_dir();
        path.push(format!("proxy_filter_test_{}.rules", std::process::id()));
        std::fs::write(&path, "# comment\nblocked.test\n10.0.0.0/8\n").unwrap();

        let rules = FilterRules::from_file(&path).unwrap();
        let _ = std::fs::remove_file(&path);

        assert!(rules.is_host_blocked("blocked.test"));
        assert!(rules.is_ip_blocked("10.1.1.1".parse().unwrap()));

        let missing = std::env::temp_dir().join("nonexistent_proxy_rules_12345.rules");
        assert!(FilterRules::from_file(&missing).is_err());
    }
}
