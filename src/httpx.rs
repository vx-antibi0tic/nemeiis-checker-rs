//! HTTP layer: one benign GET per request, target parsing, safety guard.
//!
//! The tool sends ordinary GETs and never follows redirects or verifies TLS
//! certificates (perimeter hosts often have bad certs). Every path goes
//! through `assert_benign()` before it leaves the machine.

use regex::Regex;
use std::collections::BTreeMap;
use std::sync::LazyLock;

/// User agent sent on every request.
pub const USER_AGENT: &str = "Mozilla/5.0 (compatible; exposure-check/1.0)";

/// Read at most 256 KB of any response body.
pub const MAX_BODY: usize = 262_144;

/// Patterns that must never appear in a request path, because they are the
/// ingredients of the exploit. This is what keeps the tool a detector.
static FORBIDDEN: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    let ci = |p: &str| regex::RegexBuilder::new(p).case_insensitive(true).build().unwrap();
    vec![
        (ci(r"\.\."), "dot run"),
        (ci(r"%2e"), "encoded dot"),
        (ci(r"%e2%80"), "encoded Unicode punctuation"),
        (ci(r"%ef%bc"), "encoded fullwidth character"),
        (ci(r"%u[0-9a-f]{4}"), "%u encoding"),
        (ci(r"%0[ad]"), "encoded line break"),
        (ci(r"%2[27]"), "encoded quote"),
        (
            ci(r"\((?:[a-z]\(|[a-z]%28)"),
            "cookieless-session segment",
        ),
        (ci(r"%28"), "encoded bracket"),
        (
            Regex::new(r#"["'<>#\\\s]"#).unwrap(),
            "quote, bracket, hash, backslash or space",
        ),
        (
            Regex::new(r"[^\x21-\x7e]").unwrap(),
            "non-printable or non-ASCII character",
        ),
    ]
});

/// Refuse any path that resembles the exploit. Every request goes through this.
pub fn assert_benign(path: &str) -> Result<(), String> {
    if !path.starts_with('/') || path.len() > 80 {
        return Err(format!("refused path (shape): {path:?}"));
    }
    for (rx, why) in FORBIDDEN.iter() {
        if rx.is_match(path) {
            return Err(format!("refused path ({why}): {path:?}"));
        }
    }
    Ok(())
}

/// Random lower-case alphanumeric string, used to build paths that cannot
/// exist on the server.
pub fn token(n: usize) -> String {
    use std::hash::{BuildHasher, Hash, Hasher};
    use std::time::{SystemTime, UNIX_EPOCH};
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9e3779b9);
    let mut h = std::hash::BuildHasherDefault::<std::collections::hash_map::DefaultHasher>::default()
        .build_hasher();
    h.write_u64(seed);
    std::thread::current().id().hash(&mut h);
    let alphabet: Vec<char> = (b'a'..=b'z')
        .chain(b'0'..=b'9')
        .map(|b| b as char)
        .collect();
    (0..n)
        .map(|i| {
            h.write_u64((i as u64).wrapping_mul(0x9E3779B97F4A7C15));
            alphabet[(h.finish() % alphabet.len() as u64) as usize]
        })
        .collect()
}

/// One HTTP response, reduced to the parts the fingerprinting needs.
#[derive(Debug, Default)]
pub struct Resp {
    pub status: u16,
    /// Lower-case header name -> joined value.
    pub headers: BTreeMap<String, String>,
    /// Cookie names from Set-Cookie.
    pub cookies: Vec<String>,
    pub body: String,
    pub error: String,
}

/// Send one GET request and return the response. Never fails on network
/// errors; TLS certificates are not verified and redirects are not followed.
pub fn http_get(scheme: &str, host: &str, port: u16, path: &str, timeout_s: f64) -> Resp {
    if let Err(e) = assert_benign(path) {
        return Resp { error: e, ..Default::default() };
    }
    // Bracket bare IPv6 hosts for the URL.
    let host_url = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let mut r = Resp::default();
    let url = format!("{scheme}://{host_url}:{port}{path}");
    let res = reqwest::blocking::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(std::time::Duration::from_secs_f64(timeout_s))
        .build()
        .and_then(|client| {
            client
                .get(&url)
                .header("User-Agent", USER_AGENT)
                .header("Accept", "*/*")
                .header("Connection", "close")
                .send()
        });
    match res {
        Ok(resp) => {
            r.status = resp.status().as_u16();
            for (k, v) in resp.headers() {
                let k = k.as_str().to_ascii_lowercase();
                let v = v.to_str().unwrap_or("").to_string();
                if k == "set-cookie" {
                    let name = v.split('=').next().unwrap_or("").trim().to_string();
                    r.cookies.push(name);
                }
                match r.headers.get_mut(&k) {
                    Some(existing) => *existing += &format!(", {v}"),
                    None => {
                        r.headers.insert(k, v);
                    }
                }
            }
            if let Ok(bytes) = resp.bytes() {
                r.body = String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_BODY)]).into_owned();
            }
        }
        Err(e) => r.error = friendly_err(&e),
    }
    r
}

/// Map a reqwest error to the short labels the upstream tool used
/// ("tls: ...", "timeout", "Name: ...").
fn friendly_err(e: &reqwest::Error) -> String {
    use std::error::Error as _;
    if e.is_timeout() {
        "timeout".to_string()
    } else if let Some(src) = e.source() {
        let s = src.to_string().to_ascii_lowercase();
        if s.contains("tls") || s.contains("certificate") || s.contains("ssl") {
            format!("tls: {src}")
        } else {
            format!("{src}")
        }
    } else if e.is_connect() {
        format!("ConnectionError: {e}")
    } else {
        e.to_string()
    }
}

/// Turn what the user typed into the connections to try.
///
/// Returns `(label, [(scheme, host, port), ...])` in the order to try:
/// - `"host"` -> HTTPS on 443, then HTTP on 80
/// - `"host:port"` -> HTTPS on that port, then HTTP on it
/// - `"https://host:port"` -> exactly that
pub fn parse_target(raw: &str) -> (String, Vec<(String, String, u16)>) {
    let raw = raw.trim();
    if raw.contains("://") {
        let (scheme, rest) = raw
            .split_once("://")
            .map(|(s, r)| (s.to_string(), r.to_string()))
            .unwrap_or_default();
        let hostport = rest.split_once('/').map(|(h, _)| h.to_string()).unwrap_or(rest);
        let (host, port) = hostport
            .rsplit_once(':')
            .and_then(|(h, p)| p.parse::<u16>().ok().map(|p| (h.to_string(), p)))
            .unwrap_or((
                hostport,
                if scheme == "https" { 443 } else { 80 },
            ));
        let scheme = if scheme == "https" { "https" } else { "http" };
        return (raw.to_string(), vec![(scheme.to_string(), host, port)]);
    }
    // Bare IPv6 (two or more colons, no scheme) or host[:port].
    let (host, port_s) = if raw.matches(':').count() > 1 {
        (raw.to_string(), String::new())
    } else {
        let (h, p) = raw.rsplit_once(':').unwrap_or((raw, ""));
        (h.to_string(), p.to_string())
    };
    if let Ok(port) = port_s.parse::<u16>() {
        if !port_s.is_empty() {
            return (
                raw.to_string(),
                vec![
                    ("https".to_string(), host.clone(), port),
                    ("http".to_string(), host, port),
                ],
            );
        }
    }
    (
        raw.to_string(),
        vec![
            ("https".to_string(), host.clone(), 443),
            ("http".to_string(), host, 80),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn benign_paths_pass() {
        assert!(assert_benign("/").is_ok());
        assert!(assert_benign("/cyt1234567890.aspx").is_ok());
        assert!(assert_benign("/WebResource.axd").is_ok());
        assert!(assert_benign("/trace.axd").is_ok());
        assert!(assert_benign("/cyt1234567890:x").is_ok());
    }

    #[test]
    fn exploit_paths_refused() {
        assert!(assert_benign("/..").is_err());
        assert!(assert_benign("/a%2eb.aspx").is_err());
        assert!(assert_benign("/a%2e%2e/x").is_err());
        assert!(assert_benign("/%e2%80%98x").is_err());
        assert!(assert_benign("/a%u0042x").is_err());
        assert!(assert_benign("/a%0dx").is_err());
        assert!(assert_benign("/a%27x").is_err());
        assert!(assert_benign("/(x%28").is_err());
        assert!(assert_benign("/a%28b").is_err());
        assert!(assert_benign("/a b").is_err());
        assert!(assert_benign("/a\\b").is_err());
        assert!(assert_benign("/a'b").is_err());
        assert!(assert_benign("a/b").is_err()); // no leading slash
        assert!(assert_benign(&format!("/{}", "a".repeat(81))).is_err()); // too long
        assert!(assert_benign("/café").is_err()); // non-ASCII
    }

    #[test]
    fn token_shape() {
        let t = token(10);
        assert_eq!(t.len(), 10);
        assert!(t.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()));
        let t2 = token(10);
        assert_ne!(t, t2); // seeded per-call; two calls in a row differ
    }

    #[test]
    fn parse_bare_host() {
        let (label, tries) = parse_target("www.example.com");
        assert_eq!(label, "www.example.com");
        assert_eq!(
            tries,
            vec![
                ("https".to_string(), "www.example.com".to_string(), 443),
                ("http".to_string(), "www.example.com".to_string(), 80)
            ]
        );
    }

    #[test]
    fn parse_host_port() {
        let (_, tries) = parse_target("app.example.com:8443");
        assert_eq!(
            tries,
            vec![
                ("https".to_string(), "app.example.com".to_string(), 8443),
                ("http".to_string(), "app.example.com".to_string(), 8443)
            ]
        );
    }

    #[test]
    fn parse_full_url() {
        let (label, tries) = parse_target("https://legacy.example.com:8443/somepath");
        assert_eq!(label, "https://legacy.example.com:8443/somepath");
        assert_eq!(
            tries,
            vec![("https".to_string(), "legacy.example.com".to_string(), 8443)]
        );
    }

    #[test]
    fn parse_http_url_default_port() {
        let (_, tries) = parse_target("http://legacy.example.com");
        assert_eq!(
            tries,
            vec![("http".to_string(), "legacy.example.com".to_string(), 80)]
        );
    }

    #[test]
    fn parse_bare_ipv6() {
        let (_, tries) = parse_target("::1");
        assert_eq!(
            tries,
            vec![
                ("https".to_string(), "::1".to_string(), 443),
                ("http".to_string(), "::1".to_string(), 80)
            ]
        );
    }
}
