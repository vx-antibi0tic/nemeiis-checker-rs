#!/usr/bin/env python3
"""
check_nemesiis.py - remote exposure checker for CVE-2026-142748 ("NemesIIS").

Author:   Manit Sahib
Company:  Cytadel Cyber UK (Cytadel - Offensive Assurance)
Website:  https://cytadel.co.uk

NemesIIS is a pre-authentication remote code execution flaw in classic ASP.NET
(System.Web on .NET Framework, hosted in IIS). Microsoft patched it on
8 December 2026. This tool tells you, from the outside, which of your
internet-facing hosts are exposed to it. It is a DETECTOR, not an exploit.

How it works
    For each host it sends five ordinary GET requests and reads the replies:
      1. Is classic ASP.NET running here? (headers, cookies, error pages)
      2. Does an error page show the ASP.NET build number? If so, is that
         build older than the build Microsoft fixed the flaw in?
      3. Is the host on a Windows release that has no fix at all?
         (IIS 8.0 / 8.5 = Server 2012 / 2012 R2, or older)
    It then prints one verdict per host:
      VULNERABLE, POTENTIALLY VULNERABLE, UNCONFIRMED, PATCHED, NOT AFFECTED
      or UNREACHABLE.

What it never does
    It never sends an exploit-shaped request. Every path goes through
    assert_benign() before it leaves the machine. That guard refuses dot runs,
    Unicode quotes, line separators, cookieless-session segments and anything
    else associated with the vulnerability. The tool does not log in, post
    data or follow redirects.

Limits (read these before quoting a result)
    * A build number is only visible when the server shows the ASP.NET error
      page footer. Many sites hide it, so POTENTIALLY VULNERABLE is the common
      result. It means "check on the host", not "confirmed vulnerable".
    * The footer build comes from the ASP.NET engine in the running worker
      process. It normally matches System.Web.dll, but confirm the file
      version on the host before reporting a server as unpatched or patched.
    * The fixed builds (the FIX_* constants below) came from secondary
      reporting and have NOT been verified line by line against the Microsoft
      advisory. Verify them before a verdict is relied on.

Usage
    python3 check_nemesiis.py www.example.com
    python3 check_nemesiis.py -f targets.txt -o nemesiis-results
    python3 check_nemesiis.py --help

Run only against hosts you are authorised to test. Python 3.9+, standard
library only.
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import csv
import http.client
import json
import random
import re
import socket
import ssl
import string
import sys
import time
from dataclasses import dataclass, field, asdict
from urllib.parse import urlsplit

# --------------------------------------------------------------------------
# Identity and start-up banner
# --------------------------------------------------------------------------
__author__ = "Manit Sahib"
__company__ = "Cytadel Cyber UK"
__website__ = "https://cytadel.co.uk"
VERSION = "1.3"

BANNER_ART = """
   ██████╗ ██╗   ██╗ ████████╗  █████╗  ██████╗  ███████╗ ██╗
  ██╔════╝ ╚██╗ ██╔╝ ╚══██╔══╝ ██╔══██╗ ██╔══██╗ ██╔════╝ ██║
  ██║       ╚████╔╝     ██║    ███████║ ██║  ██║ █████╗   ██║
  ██║        ╚██╔╝      ██║    ██╔══██║ ██║  ██║ ██╔══╝   ██║
  ╚██████╗    ██║       ██║    ██║  ██║ ██████╔╝ ███████╗ ███████╗
   ╚═════╝    ╚═╝       ╚═╝    ╚═╝  ╚═╝ ╚═════╝  ╚══════╝ ╚══════╝
"""
BANNER_PLAIN = """
  C Y T A D E L
"""


def banner() -> None:
    """Start-up banner. Goes to stderr so piped output stays clean."""
    tty = sys.stderr.isatty()
    teal, dim, bold, off = (("\033[38;5;37m", "\033[2m", "\033[1m", "\033[0m")
                            if tty else ("", "", "", ""))
    rule = "  " + "-" * 62
    lines = [
        f"  {bold}Cytadel - Offensive Assurance{off} | cytadel.co.uk",
        f"  NemesIIS exposure checker v{VERSION}  |  CVE-2026-142748",
        f"  {dim}Author: {__author__}{off}",
        f"  {dim}Detector only, never an exploit. Authorised targets only.{off}",
    ]
    try:
        sys.stderr.write(teal + BANNER_ART + off)
    except UnicodeEncodeError:
        sys.stderr.write(BANNER_PLAIN)
    sys.stderr.write("\n".join([rule] + lines + [rule]) + "\n\n")


# --------------------------------------------------------------------------
# Settings
# --------------------------------------------------------------------------
USER_AGENT = "Mozilla/5.0 (compatible; exposure-check/1.0)"  # sent on every request
MAX_BODY = 262_144   # read at most 256 KB of any response

# --------------------------------------------------------------------------
# Fixed builds
#
# The ASP.NET build each .NET Framework line was fixed in. A host showing a
# lower build is treated as unpatched. UNVERIFIED against the Microsoft
# advisory, see the module docstring.
# --------------------------------------------------------------------------
FIX_48 = (4, 8, 4813)        # .NET Framework 4.8
FIX_481 = (4, 8, 9366)       # .NET Framework 4.8.1
FIX_481_26H2 = (4, 8, 10011)  # .NET Framework 4.8.1 on Windows 11 26H2
FIX_47 = (4, 7, 4152)        # .NET Framework 4.6.2 to 4.7.2
FIX_35_LOW = 8990            # 2.0.50727.x, Server 2016 / Win10 1607
FIX_35_MID = 9077            # 2.0.50727.x, Server 2019 / Win10 1809
FIX_35_HIGH = 9192           # 2.0.50727.x, newer platforms

# IIS version -> (Windows release, has_fix). The IIS version in the Server
# header identifies the Windows release. has_fix False means Microsoft has
# published no fix for that platform, so classic ASP.NET there is vulnerable
# whatever build it shows.
IIS_OS = {
    "5.0": ("Windows 2000", False),
    "5.1": ("Windows XP", False),
    "6.0": ("Server 2003", False),
    "7.0": ("Server 2008", False),
    "7.5": ("Server 2008 R2", False),
    "8.0": ("Server 2012", False),
    "8.5": ("Server 2012 R2", False),
    "10.0": ("Server 2016 or later", True),
}

# --------------------------------------------------------------------------
# Safety guard
#
# Patterns that must never appear in a request path, because they are the
# ingredients of the exploit. This is what keeps the tool a detector.
# --------------------------------------------------------------------------
_FORBIDDEN = [
    (re.compile(r"\.\."), "dot run"),
    (re.compile(r"%2e", re.I), "encoded dot"),
    (re.compile(r"%e2%80", re.I), "encoded Unicode punctuation"),
    (re.compile(r"%ef%bc", re.I), "encoded fullwidth character"),
    (re.compile(r"%u[0-9a-f]{4}", re.I), "%u encoding"),
    (re.compile(r"%0[ad]", re.I), "encoded line break"),
    (re.compile(r"%2[27]", re.I), "encoded quote"),
    (re.compile(r"\((?:[a-z]\(|[a-z]%28)", re.I), "cookieless-session segment"),
    (re.compile(r"%28", re.I), "encoded bracket"),
    (re.compile(r"[\"'<>#\\\s]"), "quote, bracket, hash, backslash or space"),
    (re.compile(r"[^\x21-\x7e]"), "non-printable or non-ASCII character"),
]


def assert_benign(path: str) -> str:
    """Refuse any path that resembles the exploit. Every request goes through this."""
    if not path.startswith("/") or len(path) > 80:
        raise ValueError(f"refused path (shape): {path!r}")
    for rx, why in _FORBIDDEN:
        if rx.search(path):
            raise ValueError(f"refused path ({why}): {path!r}")
    return path


def token(n: int = 10) -> str:
    """Random lower-case string, used to build paths that cannot exist on the server."""
    return "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))


# --------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------
@dataclass
class Resp:
    """One HTTP response, reduced to the parts the fingerprinting needs."""
    status: int = 0
    headers: dict = field(default_factory=dict)   # lower-case name -> joined value
    cookies: list = field(default_factory=list)   # cookie names
    body: str = ""
    error: str = ""


def http_get(scheme: str, host: str, port: int, path: str, timeout: float) -> Resp:
    """Send one GET request and return the response. Never raises on network errors.

    Redirects are not followed and TLS certificates are not verified.
    """
    assert_benign(path)   # safety guard: refuses anything exploit-shaped
    r = Resp()
    try:
        if scheme == "https":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE   # perimeter hosts often have bad certs
            conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.putrequest("GET", path, skip_accept_encoding=True)
        conn.putheader("User-Agent", USER_AGENT)
        conn.putheader("Accept", "*/*")
        conn.putheader("Connection", "close")
        conn.endheaders()
        resp = conn.getresponse()
        r.status = resp.status
        for k, v in resp.getheaders():
            k = k.lower()
            if k == "set-cookie":
                r.cookies.append(v.split("=", 1)[0].strip())
            r.headers[k] = (r.headers[k] + ", " + v) if k in r.headers else v
        r.body = resp.read(MAX_BODY).decode("utf-8", "replace")
        conn.close()
    except ssl.SSLError as e:
        r.error = f"tls: {e.reason or e}"
    except (socket.timeout, TimeoutError):
        r.error = "timeout"
    except (OSError, http.client.HTTPException) as e:
        r.error = f"{type(e).__name__}: {e}"
    return r


def parse_target(raw: str):
    """Turn what the user typed into the connections to try.

    Returns (label, [(scheme, host, port), ...]) in the order to try:
      "host"              -> HTTPS on 443, then HTTP on 80
      "host:port"         -> HTTPS on that port, then HTTP on it
      "https://host:port" -> exactly that
    """
    raw = raw.strip()
    if "://" in raw:
        u = urlsplit(raw)
        port = u.port or (443 if u.scheme == "https" else 80)
        return raw, [(u.scheme, u.hostname, port)]
    host, _, port = raw.partition(":")
    if raw.count(":") > 1:           # bare IPv6, no port
        host, port = raw, ""
    if port:
        return raw, [("https", host, int(port)), ("http", host, int(port))]
    return raw, [("https", host, 443), ("http", host, 80)]


# --------------------------------------------------------------------------
# Fingerprinting
#
# What classic ASP.NET looks like from outside. "Strong" signals only appear
# when classic ASP.NET handled the request. "Weak" signals (for example the
# X-Powered-By header, which IIS adds by default) only hint at it.
# --------------------------------------------------------------------------
# Error page footer, e.g. "ASP.NET Version:4.8.4797.0". This is the build number.
RX_FOOTER = re.compile(r"ASP\.NET\s+Version:\s*([0-9]+(?:\.[0-9]+){2,3})", re.I)
RX_CLR = re.compile(r"\.NET\s+Framework\s+Version:\s*([0-9]+(?:\.[0-9]+){2,3})", re.I)
RX_IIS = re.compile(r"Microsoft-IIS/([0-9.]+)", re.I)
RX_HANDLER_EXT = re.compile(r"\.(aspx|ashx|asmx|axd|svc)(?:[?/]|$)", re.I)

# Cookies only classic ASP.NET sets (ASP.NET Core uses ".AspNetCore." names).
CLASSIC_COOKIES = ("asp.net_sessionid", ".aspxauth", ".aspxanonymous", ".aspxroles",
                   ".aspxformsauth")
# Text in a response body that proves classic ASP.NET produced it.
BODY_SIGNALS = [
    (re.compile(r"Server Error in '[^']*' Application", re.I), "ASP.NET error page"),
    (re.compile(r'name="__VIEWSTATE"', re.I), "WebForms __VIEWSTATE"),
    (re.compile(r'name="__EVENTVALIDATION"', re.I), "WebForms __EVENTVALIDATION"),
    (re.compile(r"(?:Web|Script)Resource\.axd\?d=", re.I), "WebResource.axd reference"),
    (re.compile(r"potentially dangerous Request\.Path", re.I), "ASP.NET request validation"),
    (re.compile(r"invalid (?:webresource|script resource) request", re.I),
     "WebResource.axd handler answered"),
    (re.compile(r"Trace Error|trace\.axd.{0,80}(?:disabled|not enabled)", re.I | re.S),
     "trace.axd handler answered"),
    (re.compile(r"System\.Web\.Http(?:Exception|Runtime)", re.I), "System.Web type in error"),
]


def assess_build(build: str):
    """Compare a leaked ASP.NET build to the fixed build for its .NET line.

    Returns (state, fixed_build, note). state is BELOW (unpatched),
    AT_OR_ABOVE (patched) or UNKNOWN (cannot tell from the build alone).
    """
    try:
        p = tuple(int(x) for x in build.split("."))
    except ValueError:
        return "UNKNOWN", "", f"unparseable build {build}"
    if len(p) < 3:
        return "UNKNOWN", "", "CLR version only, no build number"
    fmt = lambda t: ".".join(map(str, t)) + ".0"

    # .NET 3.5 (shown as 2.0.50727.x): the fixed revision differs by Windows release.
    if p[:3] == (2, 0, 50727):
        rev = p[3] if len(p) > 3 else 0
        if rev < FIX_35_LOW:
            return "BELOW", f"2.0.50727.{FIX_35_LOW}+", ".NET 3.5 line"
        if rev >= FIX_35_HIGH:
            return "AT_OR_ABOVE", f"2.0.50727.{FIX_35_HIGH}", ".NET 3.5 line"
        return ("UNKNOWN", f"2.0.50727.{FIX_35_LOW}/{FIX_35_MID}/{FIX_35_HIGH}",
                ".NET 3.5 line: fixed build depends on the Windows release, check the host")
    if p[0] < 4:
        return "BELOW", "none", "unsupported framework, no fix"
    # .NET 4.0 to 4.7.2: everything below the 4.7 fixed build is unpatched.
    if p[:3] == (4, 0, 30319) or p[:2] < (4, 7) or (p[:2] == (4, 7) and p[:3] < FIX_47):
        note = ".NET 4.6.2 to 4.7.2 line"
        if p[:3] == (4, 0, 30319) or p[:3] < (4, 6, 1586):
            note = "framework older than 4.6.2, out of support"
        return "BELOW", fmt(FIX_47), note
    if p[:2] == (4, 7):
        return "AT_OR_ABOVE", fmt(FIX_47), ".NET 4.6.2 to 4.7.2 line"
    # .NET 4.8 and 4.8.1 share "4.8" and are told apart by the build range.
    if p[:2] == (4, 8):
        if p[2] >= 10000:
            fix, note = FIX_481_26H2, ".NET 4.8.1 line (Windows 11 26H2)"
        elif p[2] >= 9000:
            fix, note = FIX_481, ".NET 4.8.1 line"
        else:
            fix, note = FIX_48, ".NET 4.8 line"
        return ("AT_OR_ABOVE" if p[:3] >= fix else "BELOW"), fmt(fix), note
    return "UNKNOWN", "", "build newer than any line this script knows"


@dataclass
class Result:
    """Everything learned about one target. Written as-is to the CSV and JSON."""
    target: str
    result: str = "UNREACHABLE"      # plain-English answer, see RESULTS
    reason: str = ""
    base_url: str = ""
    verdict: str = "UNREACHABLE"     # detailed code behind the result
    priority: str = ""               # P1 (act now) to P5 (nothing to do)
    server: str = ""                 # Server header
    os_hint: str = ""                # Windows release, from the IIS version
    no_fix_os: bool = False          # True if that release has no Microsoft fix
    clr_header: str = ""             # X-AspNet-Version header (runtime, not build)
    mvc_header: str = ""             # X-AspNetMvc-Version header
    aspnet_build: str = ""           # build leaked in the error page footer
    fixed_build: str = ""            # build it was compared against
    build_note: str = ""             # which .NET line that comparison used
    signals: list = field(default_factory=list)    # the evidence found
    statuses: dict = field(default_factory=dict)   # HTTP status per request
    note: str = ""


def check(raw: str, timeout: float, delay: float) -> Result:
    """Check one target: send the five requests, collect signals, decide a verdict."""
    label, tries = parse_target(raw)
    res = Result(target=label)

    # Step 1: find a scheme and port that answers (HTTPS first, then HTTP).
    root = None
    for scheme, host, port in tries:
        root = http_get(scheme, host, port, "/", timeout)
        if not root.error:
            break
        res.note = root.error
    if root is None or root.error:
        return res
    res.note = ""
    default = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    res.base_url = f"{scheme}://{host}" + ("" if default else f":{port}")

    # Step 2: the five requests. All are ordinary GETs for harmless paths.
    t = token()
    probes = [
        ("root", "/", root),
        ("random_aspx", f"/cyt{t}.aspx", None),      # hits the ASP.NET page handler
        ("webresource", "/WebResource.axd", None),   # built-in classic handler
        ("trace", "/trace.axd", None),               # built-in classic handler
        ("colon_path", f"/cyt{t}:x", None),          # request validation, classic only
    ]
    strong, weak, core = [], [], []   # classic ASP.NET proof, hints, ASP.NET Core proof
    builds = []                       # build numbers seen in error page footers

    # Step 3: read each response for signals.

    for name, path, resp in probes:
        if resp is None:
            time.sleep(delay)
            resp = http_get(scheme, host, port, path, timeout)
        if resp.error:
            res.statuses[name] = resp.error
            continue
        res.statuses[name] = resp.status
        h = resp.headers

        srv = h.get("server", "")
        if srv and not res.server:
            res.server = srv
        if "x-aspnet-version" in h:
            res.clr_header = h["x-aspnet-version"]
            strong.append(f"X-AspNet-Version: {res.clr_header}")
        if "x-aspnetmvc-version" in h:
            res.mvc_header = h["x-aspnetmvc-version"]
            strong.append(f"X-AspNetMvc-Version: {res.mvc_header}")
        if "asp.net" in h.get("x-powered-by", "").lower():
            weak.append("X-Powered-By: ASP.NET")
        if "kestrel" in srv.lower():
            core.append("Server: Kestrel")
        for c in resp.cookies:
            cl = c.lower()
            if cl.startswith(CLASSIC_COOKIES):
                strong.append(f"cookie {c}")
            elif cl.startswith(".aspnetcore."):
                core.append(f"cookie {c}")
        loc = h.get("location", "")
        if loc and RX_HANDLER_EXT.search(urlsplit(loc).path):
            weak.append(f"redirect to {urlsplit(loc).path[:60]}")
        for rx, what in BODY_SIGNALS:
            if rx.search(resp.body):
                strong.append(what)
        m = RX_FOOTER.search(resp.body)
        if m:
            builds.append(m.group(1))
            strong.append(f"error footer ASP.NET Version {m.group(1)}")
        m = RX_CLR.search(resp.body)
        if m and not res.clr_header:
            res.clr_header = m.group(1)

    dedupe = lambda xs: list(dict.fromkeys(xs))
    strong, weak, core = dedupe(strong), dedupe(weak), dedupe(core)

    # Step 4: work out the Windows release from the IIS version.
    m = RX_IIS.search(res.server)
    iis = m.group(1) if m else ""
    if iis:
        name, has_fix = IIS_OS.get(iis, (f"IIS {iis}", True))
        res.os_hint = name
        res.no_fix_os = not has_fix

    # Step 5: if a build number leaked, compare it to the fixed build.
    state = "UNKNOWN"
    if builds:
        res.aspnet_build = builds[0]
        state, res.fixed_build, res.build_note = assess_build(builds[0])

    # Step 6: decide the verdict, most serious case first.
    if strong:
        res.signals = strong + weak
        if res.no_fix_os:
            res.verdict, res.priority = "CLASSIC_ASPNET_NO_FIX_OS", "P1"
            res.note = f"{res.os_hint}: Microsoft has published no fix for this platform"
        elif state == "BELOW":
            res.verdict, res.priority = "BUILD_BELOW_FIX", "P1"
            res.note = "leaked build is below the fixed build; confirm on host"
        elif state == "AT_OR_ABOVE":
            res.verdict, res.priority = "BUILD_AT_OR_ABOVE_FIX", "P4"
            res.note = "leaked build meets the fixed build; confirm on host"
        else:
            res.verdict, res.priority = "CLASSIC_ASPNET", "P2"
            res.note = (res.build_note if builds and res.build_note else
                        "classic ASP.NET reachable, patch level not visible remotely")
    elif core:
        res.signals = core + weak
        res.verdict, res.priority = "ASPNET_CORE", "P5"
        res.note = "ASP.NET Core is not affected"
    elif weak:
        res.signals = weak
        res.verdict, res.priority = "POSSIBLE_ASPNET", "P3"
        res.note = "weak signals only; IIS adds this header by default"
        if res.no_fix_os:
            res.note += f"; {res.os_hint} has no fix if ASP.NET is in use"
    elif iis or "httpapi" in res.server.lower():
        res.verdict, res.priority = "IIS_ONLY", "P3"
        res.note = "IIS or HTTP.sys answered, no ASP.NET evidence"
        if res.no_fix_os:
            res.note += f"; {res.os_hint} has no fix if ASP.NET is in use"
    else:
        res.verdict, res.priority = "NOT_DETECTED", "P5"
        res.note = "no IIS or ASP.NET evidence (a proxy or WAF can hide it)"
    return res


# --------------------------------------------------------------------------
# Plain-English result
# --------------------------------------------------------------------------
# Detailed verdict code -> (result shown to the user, colour).
# The result is the plain answer to "is it vulnerable?".
RESULTS = {
    "CLASSIC_ASPNET_NO_FIX_OS": ("VULNERABLE", "red"),
    "BUILD_BELOW_FIX": ("VULNERABLE", "red"),
    "CLASSIC_ASPNET": ("POTENTIALLY VULNERABLE", "amber"),
    "POSSIBLE_ASPNET": ("UNCONFIRMED", "amber"),
    "IIS_ONLY": ("UNCONFIRMED", "amber"),
    "BUILD_AT_OR_ABOVE_FIX": ("PATCHED", "green"),
    "ASPNET_CORE": ("NOT AFFECTED", "green"),
    "NOT_DETECTED": ("NOT AFFECTED", "green"),
    "UNREACHABLE": ("UNREACHABLE", "grey"),
}
RESULT_ORDER = ["VULNERABLE", "POTENTIALLY VULNERABLE", "UNCONFIRMED", "PATCHED",
                "NOT AFFECTED", "UNREACHABLE"]
ANSI = {"red": "\033[1;31m", "amber": "\033[1;33m", "green": "\033[1;32m",
        "grey": "\033[2m", "off": "\033[0m"}


def finalize(r: Result) -> Result:
    """Fill in the plain-English result and a one-line reason."""
    r.result = RESULTS[r.verdict][0]
    v = r.verdict
    if v == "BUILD_BELOW_FIX":
        r.reason = f"build below fix ({r.aspnet_build} found, fixed in {r.fixed_build})"
    elif v == "CLASSIC_ASPNET_NO_FIX_OS":
        r.reason = f"classic ASP.NET on {r.os_hint}, Microsoft has no fix for it"
    elif v == "CLASSIC_ASPNET":
        r.reason = (r.build_note if r.aspnet_build and r.build_note else
                    "classic ASP.NET confirmed, build hidden, check on host")
    elif v == "POSSIBLE_ASPNET":
        r.reason = "weak signs of ASP.NET only, check on host"
    elif v == "IIS_ONLY":
        r.reason = "IIS found, no ASP.NET seen on the paths tested"
    elif v == "BUILD_AT_OR_ABOVE_FIX":
        r.reason = f"build meets fix ({r.aspnet_build} found, fixed in {r.fixed_build})"
    elif v == "ASPNET_CORE":
        r.reason = "ASP.NET Core, which is not affected"
    elif v == "NOT_DETECTED":
        r.reason = "no IIS or ASP.NET found (a proxy or WAF can hide it)"
    else:
        r.reason = r.note or "no HTTP answer"
    if r.no_fix_os and v in ("POSSIBLE_ASPNET", "IIS_ONLY"):
        r.reason += f"; {r.os_hint} has no fix"
    return r


def paint(text: str, result: str, width: int = 0) -> str:
    """Pad text to width and colour it for the given result (terminals only)."""
    padded = f"{text:<{width}}"
    if not sys.stdout.isatty():
        return padded
    return ANSI[dict(RESULTS.values())[result]] + padded + ANSI["off"]


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
# Sort order for the detailed verdict codes, most serious first.
ORDER = ["CLASSIC_ASPNET_NO_FIX_OS", "BUILD_BELOW_FIX", "CLASSIC_ASPNET",
         "POSSIBLE_ASPNET", "IIS_ONLY", "BUILD_AT_OR_ABOVE_FIX", "ASPNET_CORE",
         "NOT_DETECTED", "UNREACHABLE"]


def main() -> int:
    """Command line entry point: read targets, check them in parallel, print and save."""
    ap = argparse.ArgumentParser(
        description="Remote exposure check for CVE-2026-142748 (NemesIIS). "
                    "Detector only. Authorised targets only.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  one host:
    python3 check_nemesiis.py www.example.com

  a list of hosts (one per line in targets.txt), saving CSV and JSON:
    python3 check_nemesiis.py -f targets.txt -o nemesiis-results

Cytadel - Offensive Assurance | cytadel.co.uk | Author: Manit Sahib""")
    ap.add_argument("targets", nargs="*", help="host, host:port or full URL")
    ap.add_argument("-f", "--file", help="file with one target per line (# comments allowed)")
    ap.add_argument("-o", "--out", help="output prefix; writes <prefix>.csv and <prefix>.json")
    ap.add_argument("-w", "--workers", type=int, default=6, help="hosts in parallel (default 6)")
    ap.add_argument("-t", "--timeout", type=float, default=10.0, help="per request, seconds")
    ap.add_argument("--delay", type=float, default=0.3,
                    help="pause between requests to the same host, seconds")
    ap.add_argument("--no-banner", action="store_true", help="skip the start-up banner")
    argv = sys.argv[1:]
    wants_help = "-h" in argv or "--help" in argv or not argv
    if wants_help and "--no-banner" not in argv:
        banner()            # argparse exits on --help, so show it first
    args = ap.parse_args()
    if not args.no_banner and not wants_help:
        banner()

    # Gather targets from the command line and the file, dropping duplicates.
    targets = list(args.targets)
    if args.file:
        with open(args.file) as fh:
            targets += [ln.split("#", 1)[0].strip() for ln in fh]
    targets = list(dict.fromkeys(t for t in targets if t))
    if not targets:
        ap.error("no targets given")

    print(f"  Checking {len(targets)} target(s), 5 benign GET requests each\n",
          file=sys.stderr)
    # Check hosts in parallel. Requests to any one host stay sequential and paced.
    results = []
    with cf.ThreadPoolExecutor(max_workers=max(1, args.workers)) as ex:
        futs = {ex.submit(check, t, args.timeout, args.delay): t for t in targets}
        for fut in cf.as_completed(futs):
            try:
                r = fut.result()
            except Exception as e:  # keep the sweep alive, record the failure
                r = Result(target=futs[fut], verdict="UNREACHABLE", note=f"error: {e}")
            finalize(r)
            results.append(r)
            print(f"  {r.result:<23} {r.target}", file=sys.stderr)

    # Print the results table, vulnerable hosts first, then a count per verdict.
    results.sort(key=lambda r: (RESULT_ORDER.index(r.result), ORDER.index(r.verdict), r.target))
    tw = min(45, max([len(r.target) for r in results] + [6]))
    print()
    print(f"{'VERDICT':<23} {'TARGET':<{tw}} {'BUILD FOUND':<15} {'FIXED BUILD':<15} "
          f"{'WINDOWS':<21} REASON")
    for r in results:
        print(f"{paint(r.result, r.result, 23)} {r.target[:tw]:<{tw}} "
              f"{r.aspnet_build or '-':<15} {r.fixed_build or '-':<15} "
              f"{r.os_hint[:21] or '-':<21} {r.reason}")
    print()
    for name in RESULT_ORDER:
        n = sum(1 for r in results if r.result == name)
        if n:
            print(f"  {n:>4}  {paint(name, name)}")
    if any(r.result in ("VULNERABLE", "PATCHED") for r in results):
        print("\n  Build verdicts come from the error page footer. Confirm on the host.")

    # Save CSV (for Excel) and JSON (for scripts) if an output prefix was given.
    if args.out:
        cols = ["target", "result", "reason", "base_url", "verdict", "priority", "server", "os_hint",
                "no_fix_os", "clr_header", "mvc_header", "aspnet_build", "fixed_build",
                "build_note", "signals", "statuses", "note"]
        with open(args.out + ".csv", "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(cols)
            for r in results:
                d = asdict(r)
                d["signals"] = "; ".join(d["signals"])
                d["statuses"] = "; ".join(f"{k}={v}" for k, v in d["statuses"].items())
                w.writerow([d[c] for c in cols])
        with open(args.out + ".json", "w") as fh:
            json.dump({"tool": "check_nemesiis", "version": VERSION,
                       "author": __author__, "company": __company__,
                       "website": __website__,
                       "cve": "CVE-2026-142748",
                       "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                       "results": [asdict(r) for r in results]}, fh, indent=2)
        print(f"\nwrote {args.out}.csv and {args.out}.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
