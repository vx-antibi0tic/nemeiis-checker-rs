//! check_nemesiis - remote exposure checker for CVE-2026-142748 ("NemesIIS").
//!
//! Rust port (v1.3) of the upstream Python detector. NemesIIS is a
//! pre-authentication remote code execution flaw in classic ASP.NET
//! (System.Web on .NET Framework, hosted in IIS). This tool tells you, from
//! the outside, which of your internet-facing hosts are exposed to it. It is
//! a DETECTOR, not an exploit: five ordinary benign GET requests per host,
//! every path guarded by `httpx::assert_benign`.

mod build;
mod fingerprint;
mod httpx;

use build::assess_build;
use clap::Parser;
use console::style;
use fingerprint::{BODY_SIGNALS, CLASSIC_COOKIES, RX_CLR, RX_FOOTER, RX_HANDLER_EXT, RX_IIS, iis_os};
use httpx::{http_get, parse_target, token, Resp};
use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{IsTerminal, Write};
use std::sync::{mpsc, Arc, Mutex};

const VERSION: &str = "1.3";
const AUTHOR: &str = "vx_antibi0tic";
const CVE: &str = "CVE-2026-142748";

const ABOUT: &str =
    "Remote exposure check for CVE-2026-142748 (NemesIIS). Detector only. Authorised targets only.";
const LONG_ABOUT: &str = "\
Remote exposure check for CVE-2026-142748 (NemesIIS). Detector only. Authorised targets only.

examples:
  one host:
    check_nemesiis.exe www.example.com

  a list of hosts (one per line in targets.txt), saving CSV and JSON:
    check_nemesiis.exe -f targets.txt -o nemesiis-results

Run only against hosts you are authorised to test.";

const BANNER_PLAIN: &str = "
  C H E C K   N E M E S I I S
";

/// Remote exposure check for CVE-2026-142748 (NemesIIS). Detector only.
/// Authorised targets only.
#[derive(Parser, Debug)]
#[command(version, about = ABOUT, long_about = LONG_ABOUT)]
struct Cli {
    /// host, host:port or full URL
    targets: Vec<String>,

    /// file with one target per line (# comments allowed)
    #[arg(short, long)]
    file: Option<String>,

    /// output prefix; writes <prefix>.csv and <prefix>.json
    #[arg(short, long)]
    out: Option<String>,

    /// hosts in parallel (default 6)
    #[arg(short, long, default_value_t = 6)]
    workers: usize,

    /// per request, seconds
    #[arg(short, long, default_value_t = 10.0)]
    timeout: f64,

    /// pause between requests to the same host, seconds
    #[arg(long, default_value_t = 0.3)]
    delay: f64,

    /// skip the start-up banner
    #[arg(long)]
    no_banner: bool,
}

/// Everything learned about one target. Written as-is to the CSV and JSON.
#[derive(Debug, Serialize)]
struct Result {
    target: String,
    /// Plain-English answer, see RESULTS.
    result: String,
    reason: String,
    base_url: String,
    /// Detailed code behind the result.
    verdict: String,
    /// P1 (act now) to P5 (nothing to do).
    priority: String,
    /// Server header.
    server: String,
    /// Windows release, from the IIS version.
    os_hint: String,
    /// True if that release has no Microsoft fix.
    no_fix_os: bool,
    /// X-AspNet-Version header (runtime, not build).
    clr_header: String,
    /// X-AspNetMvc-Version header.
    mvc_header: String,
    /// Build leaked in the error page footer.
    aspnet_build: String,
    /// Build it was compared against.
    fixed_build: String,
    /// Which .NET line that comparison used.
    build_note: String,
    /// The evidence found.
    signals: Vec<String>,
    /// HTTP status per request.
    statuses: BTreeMap<String, String>,
    note: String,
}

impl Default for Result {
    fn default() -> Self {
        Self {
            target: String::new(),
            result: "UNREACHABLE".into(),
            reason: String::new(),
            base_url: String::new(),
            verdict: "UNREACHABLE".into(),
            priority: String::new(),
            server: String::new(),
            os_hint: String::new(),
            no_fix_os: false,
            clr_header: String::new(),
            mvc_header: String::new(),
            aspnet_build: String::new(),
            fixed_build: String::new(),
            build_note: String::new(),
            signals: Vec::new(),
            statuses: BTreeMap::new(),
            note: String::new(),
        }
    }
}

/// Detailed verdict code -> plain-English result (see `finalize`).

/// Plain-English results in the order they are displayed and sorted.
const RESULT_ORDER: &[&str] = &[
    "VULNERABLE",
    "POTENTIALLY VULNERABLE",
    "UNCONFIRMED",
    "PATCHED",
    "NOT AFFECTED",
    "UNREACHABLE",
];

/// Sort order for the detailed verdict codes, most serious first.
const VERDICT_ORDER: &[&str] = &[
    "CLASSIC_ASPNET_NO_FIX_OS",
    "BUILD_BELOW_FIX",
    "CLASSIC_ASPNET",
    "POSSIBLE_ASPNET",
    "IIS_ONLY",
    "BUILD_AT_OR_ABOVE_FIX",
    "ASPNET_CORE",
    "NOT_DETECTED",
    "UNREACHABLE",
];

fn dedupe_strong(v: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for x in v {
        if !out.contains(x) {
            out.push(x.clone());
        }
    }
    out
}

/// First capture group of a match, via `Regex::captures`.
fn cap1(rx: &regex::Regex, text: &str) -> Option<String> {
    rx.captures(text)
        .and_then(|c| c.get(1).map(|m| m.as_str().to_string()))
}

/// Check one target: send the five requests, collect signals, decide a verdict.
fn check(raw: &str, timeout: f64, delay: f64) -> Result {
    let (label, tries) = parse_target(raw);
    let mut res = Result {
        target: label,
        ..Default::default()
    };

    // Step 1: find a scheme and port that answers (HTTPS first, then HTTP).
    let mut chosen: Option<(String, String, u16, Resp)> = None;
    for (scheme, host, port) in &tries {
        let root = http_get(scheme, host, *port, "/", timeout);
        if root.error.is_empty() {
            chosen = Some((scheme.clone(), host.clone(), *port, root));
            break;
        }
        res.note = root.error.clone();
    }
    let Some((scheme, host, port, root)) = chosen else {
        return res;
    };
    res.note = String::new();
    let default_port = (scheme == "https" && port == 443) || (scheme == "http" && port == 80);
    res.base_url = if default_port {
        format!("{scheme}://{host}")
    } else {
        format!("{scheme}://{host}:{port}")
    };

    // Step 2: the five requests. All are ordinary GETs for harmless paths.
    let t = token(10);
    let probes: Vec<(&str, String, Option<Resp>)> = vec![
        ("root", "/".to_string(), Some(root)),
        ("random_aspx", format!("/cyt{t}.aspx"), None),
        ("webresource", "/WebResource.axd".to_string(), None),
        ("trace", "/trace.axd".to_string(), None),
        ("colon_path", format!("/cyt{t}:x"), None),
    ];

    let (mut strong, mut weak, mut core): (Vec<String>, Vec<String>, Vec<String>) =
        (Vec::new(), Vec::new(), Vec::new());
    let mut builds: Vec<String> = Vec::new();

    // Step 3: read each response for signals.
    for (name, path, resp) in probes {
        let resp = match resp {
            Some(r) => r,
            None => {
                std::thread::sleep(std::time::Duration::from_secs_f64(delay));
                http_get(&scheme, &host, port, &path, timeout)
            }
        };
        if !resp.error.is_empty() {
            res.statuses.insert(name.to_string(), resp.error);
            continue;
        }
        res.statuses
            .insert(name.to_string(), resp.status.to_string());

        let srv = resp.headers.get("server").cloned().unwrap_or_default();
        if !srv.is_empty() && res.server.is_empty() {
            res.server = srv.clone();
        }
        if let Some(v) = resp.headers.get("x-aspnet-version") {
            res.clr_header = v.clone();
            strong.push(format!("X-AspNet-Version: {v}"));
        }
        if let Some(v) = resp.headers.get("x-aspnetmvc-version") {
            res.mvc_header = v.clone();
            strong.push(format!("X-AspNetMvc-Version: {v}"));
        }
        if let Some(v) = resp.headers.get("x-powered-by") {
            if v.to_ascii_lowercase().contains("asp.net") {
                weak.push("X-Powered-By: ASP.NET".to_string());
            }
        }
        if srv.to_ascii_lowercase().contains("kestrel") {
            core.push("Server: Kestrel".to_string());
        }
        for c in &resp.cookies {
            let cl = c.to_ascii_lowercase();
            if CLASSIC_COOKIES.iter().any(|k| cl.starts_with(k)) {
                strong.push(format!("cookie {c}"));
            } else if cl.starts_with(".aspnetcore.") {
                core.push(format!("cookie {c}"));
            }
        }
        if let Some(loc) = resp.headers.get("location") {
            // Path of the redirect target (absolute or relative).
            let path_part = loc
                .split_once("://")
                .map(|(_, rest)| rest.rsplit_once('/').map(|(_, p)| p).unwrap_or(rest))
                .or_else(|| {
                    loc.strip_prefix('/')
                        .map(|p| p.split(['?', '#']).next().unwrap_or(""))
                })
                .unwrap_or("");
            if RX_HANDLER_EXT.is_match(path_part) {
                weak.push(format!("redirect to {}", &path_part[..path_part.len().min(60)]));
            }
        }
        for (rx, what) in BODY_SIGNALS.iter() {
            if rx.is_match(&resp.body) {
                strong.push((*what).to_string());
            }
        }
        if let Some(b) = cap1(&RX_FOOTER, &resp.body) {
            builds.push(b.clone());
            strong.push(format!("error footer ASP.NET Version {b}"));
        }
        if res.clr_header.is_empty() {
            if let Some(b) = cap1(&RX_CLR, &resp.body) {
                res.clr_header = b;
            }
        }
    }

    let strong = dedupe_strong(&strong);
    let weak = dedupe_strong(&weak);
    let core = dedupe_strong(&core);

    // Step 4: work out the Windows release from the IIS version.
    let iis = cap1(&RX_IIS, &res.server).unwrap_or_default();
    if !iis.is_empty() {
        let (name, has_fix) = iis_os(&iis);
        res.os_hint = name;
        res.no_fix_os = !has_fix;
    }

    // Step 5: if a build number leaked, compare it to the fixed build.
    let mut state = "UNKNOWN";
    if let Some(first) = builds.first() {
        res.aspnet_build = first.clone();
        let (s, f, n) = assess_build(first);
        state = s;
        res.fixed_build = f;
        res.build_note = n;
    }

    // Step 6: decide the verdict, most serious case first.
    if !strong.is_empty() {
        res.signals = strong.clone();
        res.signals.extend(weak);
        if res.no_fix_os {
            res.verdict = "CLASSIC_ASPNET_NO_FIX_OS".into();
            res.priority = "P1".into();
            res.note = format!("{}: Microsoft has published no fix for this platform", res.os_hint);
        } else if state == "BELOW" {
            res.verdict = "BUILD_BELOW_FIX".into();
            res.priority = "P1".into();
            res.note = "leaked build is below the fixed build; confirm on host".into();
        } else if state == "AT_OR_ABOVE" {
            res.verdict = "BUILD_AT_OR_ABOVE_FIX".into();
            res.priority = "P4".into();
            res.note = "leaked build meets the fixed build; confirm on host".into();
        } else {
            res.verdict = "CLASSIC_ASPNET".into();
            res.priority = "P2".into();
            res.note = if !builds.is_empty() && !res.build_note.is_empty() {
                res.build_note.clone()
            } else {
                "classic ASP.NET reachable, patch level not visible remotely".into()
            };
        }
    } else if !core.is_empty() {
        res.signals = core.clone();
        res.signals.extend(weak);
        res.verdict = "ASPNET_CORE".into();
        res.priority = "P5".into();
        res.note = "ASP.NET Core is not affected".into();
    } else if !weak.is_empty() {
        res.signals = weak.clone();
        res.verdict = "POSSIBLE_ASPNET".into();
        res.priority = "P3".into();
        res.note = "weak signals only; IIS adds this header by default".into();
        if res.no_fix_os {
            res.note += &format!("; {} has no fix if ASP.NET is in use", res.os_hint);
        }
    } else if !iis.is_empty() || res.server.to_ascii_lowercase().contains("httpapi") {
        res.verdict = "IIS_ONLY".into();
        res.priority = "P3".into();
        res.note = "IIS or HTTP.sys answered, no ASP.NET evidence".into();
        if res.no_fix_os {
            res.note += &format!("; {} has no fix if ASP.NET is in use", res.os_hint);
        }
    } else {
        res.verdict = "NOT_DETECTED".into();
        res.priority = "P5".into();
        res.note = "no IIS or ASP.NET evidence (a proxy or WAF can hide it)".into();
    }
    res
}

/// Fill in the plain-English result and a one-line reason.
fn finalize(r: &mut Result) {
    r.result = match r.verdict.as_str() {
        "CLASSIC_ASPNET_NO_FIX_OS" | "BUILD_BELOW_FIX" => "VULNERABLE".into(),
        "CLASSIC_ASPNET" => "POTENTIALLY VULNERABLE".into(),
        "POSSIBLE_ASPNET" | "IIS_ONLY" => "UNCONFIRMED".into(),
        "BUILD_AT_OR_ABOVE_FIX" => "PATCHED".into(),
        "ASPNET_CORE" | "NOT_DETECTED" => "NOT AFFECTED".into(),
        _ => "UNREACHABLE".into(),
    };
    let v = r.verdict.as_str();
    r.reason = match v {
        "BUILD_BELOW_FIX" => format!(
            "build below fix ({} found, fixed in {})",
            r.aspnet_build, r.fixed_build
        ),
        "CLASSIC_ASPNET_NO_FIX_OS" => format!(
            "classic ASP.NET on {}, Microsoft has no fix for it",
            r.os_hint
        ),
        "CLASSIC_ASPNET" => {
            if !r.aspnet_build.is_empty() && !r.build_note.is_empty() {
                r.build_note.clone()
            } else {
                "classic ASP.NET confirmed, build hidden, check on host".into()
            }
        }
        "POSSIBLE_ASPNET" => "weak signs of ASP.NET only, check on host".into(),
        "IIS_ONLY" => "IIS found, no ASP.NET seen on the paths tested".into(),
        "BUILD_AT_OR_ABOVE_FIX" => format!(
            "build meets fix ({} found, fixed in {})",
            r.aspnet_build, r.fixed_build
        ),
        "ASPNET_CORE" => "ASP.NET Core, which is not affected".into(),
        "NOT_DETECTED" => "no IIS or ASP.NET found (a proxy or WAF can hide it)".into(),
        _ => if r.note.is_empty() {
            "no HTTP answer".into()
        } else {
            r.note.clone()
        },
    };
    if r.no_fix_os && (v == "POSSIBLE_ASPNET" || v == "IIS_ONLY") {
        r.reason += &format!("; {} has no fix", r.os_hint);
    }
}

/// Start-up banner. Goes to stderr so piped output stays clean.
fn banner() {
    let tty = std::io::stderr().is_terminal();
    let mut e = std::io::stderr().lock();
    let out = if tty {
        style(BANNER_PLAIN).green().to_string()
    } else {
        BANNER_PLAIN.to_string()
    };
    let rule = format!("  {}", "-".repeat(62));
    let lines = vec![
        if tty {
            style("NemesIIS exposure checker v{VERSION}  |  {CVE}").bold().to_string()
        } else {
            format!("NemesIIS exposure checker v{VERSION}  |  {CVE}")
        },
        if tty {
            style(format!("vx_antibi0tic")).dim().to_string()
        } else {
            "vx_antibi0tic".to_string()
        },
        if tty {
            style("Detector only, never an exploit. Authorised targets only.")
                .dim()
                .to_string()
        } else {
            "Detector only, never an exploit. Authorised targets only.".to_string()
        },
    ];
    let _ = writeln!(e, "{out}");
    for l in std::iter::once(rule.as_str()).chain(lines.iter().map(String::as_str)) {
        let _ = writeln!(e, "{l}");
    }
    let _ = writeln!(e, "{rule}");
    let _ = writeln!(e);
}

/// Colour a verdict word for the terminal.
fn color_result(result: &str) -> String {
    let s = style(result);
    match result {
        "VULNERABLE" => s.red().bold().to_string(),
        "POTENTIALLY VULNERABLE" | "UNCONFIRMED" => s.yellow().bold().to_string(),
        "PATCHED" | "NOT AFFECTED" => s.green().bold().to_string(),
        _ => s.dim().to_string(),
    }
}

/// CSV-escape one field (RFC 4180: quote when it holds , " or newline).
fn csv_field(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn utc_now() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // days since epoch -> civil date (Howard Hinnant's algorithm)
    let days = (s / 86_400) as i64;
    let (y, m, d) = civil_from_days(days);
    let hh = (s % 86_400) / 3600;
    let mm = (s % 3600) / 60;
    let ss = s % 60;
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    let wants_help = argv.iter().any(|a| a == "-h" || a == "--help") || argv.len() == 1;
    if wants_help && !argv.iter().any(|a| a == "--no-banner") {
        banner();
    }

    let cli = Cli::parse();

    if !cli.no_banner && !wants_help {
        banner();
    }

    // Gather targets from the command line and the file, dropping duplicates.
    let mut targets = cli.targets.clone();
    if let Some(path) = &cli.file {
        match fs::read_to_string(path) {
            Ok(content) => {
                for ln in content.lines() {
                    let t = ln.split('#').next().unwrap_or("").trim().to_string();
                    if !t.is_empty() {
                        targets.push(t);
                    }
                }
            }
            Err(e) => {
                eprintln!("  cannot read target file {path}: {e}");
                std::process::exit(2);
            }
        }
    }
    let mut seen: Vec<String> = Vec::new();
    let targets: Vec<String> = targets
        .into_iter()
        .filter(|t| {
            if seen.contains(t) {
                false
            } else {
                seen.push(t.clone());
                true
            }
        })
        .collect();
    if targets.is_empty() {
        eprintln!("  error: no targets given (see --help)");
        std::process::exit(2);
    }

    eprintln!("  Checking {} target(s), 5 benign GET requests each\n", targets.len());

    // Check hosts in parallel (pool of `workers`), each host's own requests
    // stay sequential and paced.
    let (tx, rx) = mpsc::channel::<Result>();
    let queue: Arc<Mutex<VecDeque<String>>> =
        Arc::new(Mutex::new(targets.iter().map(|t| t.clone()).collect()));
    let workers = cli.workers.max(1);
    let timeout = cli.timeout;
    let delay = cli.delay;
    let mut handles = Vec::new();
    for _ in 0..workers {
        let tx = tx.clone();
        let queue = Arc::clone(&queue);
        handles.push(std::thread::spawn(move || {
            loop {
                let t = queue.lock().unwrap().pop_front();
                let Some(t) = t else { break };
                let t2 = t.clone();
                let r = std::panic::catch_unwind(move || check(&t2, timeout, delay));
                let mut r = match r {
                    Ok(r) => r,
                    Err(_) => Result {
                        target: t,
                        verdict: "UNREACHABLE".into(),
                        note: "error: internal panic".into(),
                        ..Default::default()
                    },
                };
                finalize(&mut r);
                eprintln!("  {:<23} {}", r.result, r.target);
                let _ = tx.send(r);
            }
        }));
    }
    drop(tx);
    let mut results: Vec<Result> = rx.iter().collect();
    for h in handles {
        h.join().ok();
    }

    // Print the results table, vulnerable hosts first, then a count per verdict.
    let ri = |r: &Result| RESULT_ORDER.iter().position(|x| *x == r.result).unwrap_or(usize::MAX);
    let vi = |r: &Result| VERDICT_ORDER.iter().position(|x| *x == r.verdict).unwrap_or(usize::MAX);
    results.sort_by(|a, b| (ri(a), vi(a), &a.target).cmp(&(ri(b), vi(b), &b.target)));

    let tw = (45usize)
        .min(targets_max_len(&results))
        .max(6);
    println!();
    println!(
        "{:<23} {:<tw$} {:<15} {:<15} {:<21} REASON",
        "VERDICT", "TARGET", "BUILD FOUND", "FIXED BUILD", "WINDOWS"
    );
    for r in &results {
        let target = if r.target.chars().count() > tw {
            r.target.chars().take(tw).collect::<String>()
        } else {
            r.target.clone()
        };
        let os_hint = if r.os_hint.is_empty() {
            String::new()
        } else {
            r.os_hint.chars().take(21).collect::<String>()
        };
        let os_hint_disp = if os_hint.is_empty() { "-" } else { os_hint.as_str() };
        println!(
            "{:<23} {:<tw$} {:<15} {:<15} {:<21} {}",
            color_result(&r.result),
            target,
            if r.aspnet_build.is_empty() { "-" } else { r.aspnet_build.as_str() },
            if r.fixed_build.is_empty() { "-" } else { r.fixed_build.as_str() },
            os_hint_disp,
            r.reason
        );
    }
    println!();
    for name in RESULT_ORDER {
        let n = results.iter().filter(|r| r.result == *name).count();
        if n > 0 {
            println!("  {n:>4}  {}", color_result(name));
        }
    }
    if results
        .iter()
        .any(|r| r.result == "VULNERABLE" || r.result == "PATCHED")
    {
        println!("\n  Build verdicts come from the error page footer. Confirm on the host.");
    }

    // Save CSV (for Excel) and JSON (for scripts) if an output prefix was given.
    if let Some(prefix) = &cli.out {
        let cols = [
            "target", "result", "reason", "base_url", "verdict", "priority", "server", "os_hint",
            "no_fix_os", "clr_header", "mvc_header", "aspnet_build", "fixed_build", "build_note",
            "signals", "statuses", "note",
        ];
        let mut csv = String::new();
        let header = cols.join(",");
        csv.push_str(&header);
        csv.push('\n');
        for r in &results {
            let signals = r.signals.join("; ");
            let statuses: Vec<String> = r
                .statuses
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            let row = [
                csv_field(&r.target),
                csv_field(&r.result),
                csv_field(&r.reason),
                csv_field(&r.base_url),
                csv_field(&r.verdict),
                csv_field(&r.priority),
                csv_field(&r.server),
                csv_field(&r.os_hint),
                r.no_fix_os.to_string(),
                csv_field(&r.clr_header),
                csv_field(&r.mvc_header),
                csv_field(&r.aspnet_build),
                csv_field(&r.fixed_build),
                csv_field(&r.build_note),
                csv_field(&signals),
                csv_field(&statuses.join("; ")),
                csv_field(&r.note),
            ];
            let line = row.join(",");
            csv.push_str(&line);
            csv.push('\n');
        }
        if let Err(e) = fs::write(format!("{prefix}.csv"), csv) {
            eprintln!("  cannot write CSV: {e}");
            std::process::exit(1);
        }
        let doc = serde_json::json!({
            "tool": "check_nemesiis",
            "version": VERSION,
            "author": AUTHOR,
            "cve": CVE,
            "generated": utc_now(),
            "results": serde_json::to_value(&results).unwrap(),
        });
        if let Err(e) = fs::write(
            format!("{prefix}.json"),
            serde_json::to_string_pretty(&doc).unwrap(),
        ) {
            eprintln!("  cannot write JSON: {e}");
            std::process::exit(1);
        }
        println!("\nwrote {prefix}.csv and {prefix}.json");
    }
}

fn targets_max_len(results: &[Result]) -> usize {
    results
        .iter()
        .map(|r| r.target.chars().count())
        .max()
        .unwrap_or(0)
}
