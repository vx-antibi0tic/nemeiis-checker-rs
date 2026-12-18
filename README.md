# check_nemesiis (Rust)

Remote exposure checker for **CVE-2026-142748 ("NemesIIS")** — single-binary
Rust port of the [Cytadel Python checker](https://github.com/Cytadel-Cyber/nemesiis-checker).

NemesIIS is a pre-authentication remote code execution flaw in classic
ASP.NET (`System.Web` on .NET Framework, hosted in IIS). This tool tells you,
from the outside, which of your internet-facing hosts are exposed to it.

**It is a detector, not an exploit.** For each host it sends five ordinary
benign GET requests and reads the replies. It never sends an
exploit-shaped request — every path passes `assert_benign()` before it
leaves the machine. No login, no POST, no redirect following, TLS
certificates not verified (perimeter hosts often have bad certs).

## Verdicts

| Result | Meaning |
|---|---|
| `VULNERABLE` | Leaked build is below the fixed build, or classic ASP.NET on a Windows release with no Microsoft fix (Server 2012 / 2012 R2 or older). |
| `POTENTIALLY VULNERABLE` | Classic ASP.NET confirmed, build hidden. Check on the host. |
| `UNCONFIRMED` | IIS found, at most weak signs of ASP.NET. |
| `PATCHED` | Leaked build meets the fixed build. Confirm on the host. |
| `NOT AFFECTED` | ASP.NET Core, or no IIS/ASP.NET evidence. |
| `UNREACHABLE` | No HTTP answer (reason explains why). |

## Build

```
cargo build --release
```

Binary: `target/release/check_nemesiis.exe` — a single self-contained
executable, no runtime dependencies.

## Usage

```
# one host
check_nemesiis.exe www.example.com

# several hosts at once (any mix of forms)
check_nemesiis.exe www.example.com app.example.com:8443 https://portal.example.com

# a list of hosts (one per line, # comments allowed), saving CSV + JSON
check_nemesiis.exe -f targets.txt -o nemesiis-results
```

Target forms:

| Form | What is tried |
|---|---|
| `host` | HTTPS on 443, then HTTP on 80 |
| `host:port` | HTTPS on that port, then HTTP on the same port |
| `https://host:port` or `http://...` | Exactly that |

### Options

| Option | Default | Description |
|---|---|---|
| `-f FILE` | none | Targets from a file (one per line, `#` comments allowed) |
| `-o PREFIX` | none | Write `<prefix>.csv` and `<prefix>.json` |
| `-w N` | 6 | Hosts checked in parallel |
| `-t SECONDS` | 10 | Per-request timeout |
| `--delay SECONDS` | 0.3 | Pause between requests to the same host |
| `--no-banner` | off | Skip the start-up banner |

For a fragile or closely monitored estate, slow it down:

```
check_nemesiis.exe -f targets.txt -o nemesiis -w 2 --delay 1
```

## What the target sees

Five ordinary GET requests per host, user agent
`Mozilla/5.0 (compatible; exposure-check/1.0)`. Two of them use a random
path starting `/cyt`, so a security team can recognise the traffic if told
in advance.

## How it detects exposure

The flaw lives in classic ASP.NET under IIS, so detection is a two-part
question: **(1)** is classic ASP.NET running here, and **(2)** if so, is the
running build older than the one Microsoft fixed it in — or is the host on a
Windows release that has no fix at all?

For every target the tool sends five ordinary GETs:

| # | Request | What it probes |
|---|---|---|
| 1 | `GET /` | Baseline: Server header, IIS version, any error page |
| 2 | `GET /cyt<random>.aspx` | A path that cannot exist, ending in `.aspx`. If classic ASP.NET is the page handler, it answers with its own "Server Error" page — which often leaks the ASP.NET build number in the footer. |
| 3 | `GET /WebResource.axd` | A built-in classic ASP.NET handler. Only classic ASP.NET produces the "Invalid WebResource request" answer. |
| 4 | `GET /trace.axd` | Another built-in classic handler; answers "Trace is disabled" when classic ASP.NET is present. |
| 5 | `GET /cyt<random>:x` | A colon in the path. Classic ASP.NET's request validation rejects this with its own distinctive error; other stacks answer differently. |

Each response is scanned for signals, in three tiers:

* **Strong** — only produced when classic ASP.NET handled the request:
  `X-AspNet-Version` / `X-AspNetMvc-Version` headers, classic-only cookies
  (`ASP.NET_SessionId`, `.aspx*auth`), WebForms markers in the body
  (`__VIEWSTATE`, `__EVENTVALIDATION`), the "Server Error in '...'
  Application" page text, `System.Web.*` exception types, and the
  `ASP.NET Version:x.x.xxxx.0` build number in the error page footer.
* **Weak** — hints only: `X-Powered-By: ASP.NET` (IIS adds this header by
  default, even with no ASP.NET apps), redirects to `.aspx`-style paths.
* **Core** — proof the server is ASP.NET **Core**, which is *not* affected
  (Kestrel server header, `.AspNetCore.*` cookies).

The verdict then falls out of the evidence, most serious case first:

1. **Strong signals + Windows release with no fix** (IIS version in the
   `Server` header maps to Server 2012 / 2012 R2 or older) →
   **VULNERABLE** — Microsoft has published no patch for that platform, so
   classic ASP.NET there is exposed whatever build it shows.
2. **Strong signals + leaked build below the fixed build** →
   **VULNERABLE** (P1). The build comes from the error footer; e.g. a host
   showing `4.8.4797.0` is below the `4.8.4813.0` fixed build for the .NET
   4.8 line. The comparison table (per .NET line: 4.8, 4.8.1, 4.8.1 on
   Windows 11 26H2, 4.6.2–4.7.2, 3.5) lives in `src/build.rs`.
3. **Strong signals, build at or above the fixed build** → **PATCHED**
   (indicative — confirm the `System.Web.dll` version on the host).
4. **Strong signals, build hidden** → **POTENTIALLY VULNERABLE** — the
   common result; classic ASP.NET is confirmed reachable but the patch level
   is not visible remotely.
5. **Weak signals only, or IIS without ASP.NET evidence** → **UNCONFIRMED**.
6. **Core signals** → **NOT AFFECTED**.
7. **Nothing** → **NOT AFFECTED** (a proxy or WAF can hide the server).
8. **No HTTP answer** → **UNREACHABLE**.

### Why it stays a detector (safety guard)

Every request path passes `assert_benign()` before it leaves the machine.
The guard refuses anything that resembles the exploit: dot runs (`..`,
`%2e`), encoded Unicode punctuation, `%u` encoding, encoded line breaks,
encoded quotes/brackets, cookieless-session segments, and any non-printable
or non-ASCII character. Paths are limited to 80 printable ASCII characters.
No POST, no login, no redirect following — so even against a vulnerable
host the traffic is five benign GETs and nothing more.

## Limits (read before quoting a result)

* A build number is only visible when the server shows the ASP.NET error
  page footer. Many sites hide it, so `POTENTIALLY VULNERABLE` is the common
  result — it means "check on the host", not "confirmed vulnerable".
* The fixed builds in `src/build.rs` came from secondary reporting and have
  **not** been verified line by line against the Microsoft advisory.
* Remote results are indicative. Confirm the `System.Web.dll` file version
  on the host before reporting a server as patched or unpatched.

## Source layout

| File | Role |
|---|---|
| `src/main.rs` | CLI, banner, parallel checking, verdict logic, CSV/JSON output |
| `src/build.rs` | Fixed-build table and `assess_build` comparison |
| `src/fingerprint.rs` | Classic ASP.NET signal regexes, IIS/Windows mapping |
| `src/httpx.rs` | HTTP GET, target parsing, `assert_benign` safety guard |

## Verification

`cargo test` runs unit tests for the build comparison, the safety guard
(exploit-shaped paths refused, benign paths pass), target parsing and the
fingerprint regexes.

## Credits

* **Cytadel-Cyber** — original tool: `check_nemesiis.py` v1.3
  (Manit Sahib, Cytadel - Offensive Assurance, MIT) — included unmodified in
  `python/`.
* Rust port: **vx_antibi0tic**.

## License

MIT (same as upstream).
