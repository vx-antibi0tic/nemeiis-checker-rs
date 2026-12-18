# NemesIIS exposure checker

A safe, remote checker for **CVE-2026-142748 ("NemesIIS")**.

**Author:** Manit Sahib, [Cytadel - Offensive Assurance](https://cytadel.co.uk)

![The checker running in a terminal, showing a VULNERABLE verdict](cytadel-nemesiis-checker.png)

## What is NemesIIS?

NemesIIS is a critical flaw in classic ASP.NET, the web framework that runs on
.NET Framework inside Microsoft IIS. It lets an attacker run code on the server
with a single web request and no login. Microsoft released a fix on
8 December 2026. ASP.NET Core is not affected.

## Impact of the vulnerability

![NemesIIS attack chain: from one web request to server takeover](attack-chain.png)

NemesIIS is rated **CVSS 9.8, Critical**. An attacker needs no account, no
user interaction and only one web request.

**What an attacker gains**

- **Code running on the server,** as the account the web application runs
  under.
- **Everything that application can reach:** its source code, configuration
  files, stored passwords and keys, and the databases behind it.
- **A foothold that lasts.** A web shell lets them come back after the first
  request.
- **A route inwards.** The web server becomes a starting point for moving into
  the internal network, which is how incidents of this kind turn into data
  theft and ransomware.

**Who is affected**

- Any site or application built on classic ASP.NET (WebForms, MVC 5 and
  earlier, Web API 2, `.asmx` and `.svc` services) on .NET Framework under IIS.
- ASP.NET Core and .NET 5 or later are not affected.
- Windows Server 2012 and 2012 R2 are reported as affected and have no
  Microsoft fix.

**How urgent it is** (as of 9 December 2026)

- Microsoft rates exploitation as "More Likely".
- No attacks in the wild and no credible public exploit had been reported.
- Around a million internet-facing servers advertise classic ASP.NET in their
  response headers. That is a count of servers running it, not of vulnerable
  ones.

**The fix**

Install the December 2026 .NET Framework security update, then restart IIS.
The restart matters: running sites keep the old code loaded until they are
restarted.

## Affected versions and assets

**Affected assets**

Any internet-facing or internal web server running **classic ASP.NET on .NET
Framework under IIS**. That covers:

- WebForms sites (`.aspx` pages)
- ASP.NET MVC 5 and earlier
- Web API 2
- Web services (`.asmx`, `.svc`) and handlers (`.ashx`, `.axd`)

**Vulnerable versions**

A server is vulnerable if its `System.Web.dll` file version is below the fixed
build for its .NET Framework version:

| .NET Framework | Vulnerable below | Notes |
|---|---|---|
| 4.8.1 | `4.8.9366.0` | `4.8.10011.0` on Windows 11 26H2 |
| 4.8 | `4.8.4813.0` | |
| 4.6.2 to 4.7.2 | `4.7.4152.0` | |
| 3.5 | `2.0.50727.9192` | `2.0.50727.9077` on Server 2019 and Windows 10 1809; `2.0.50727.8990` on Server 2016 and Windows 10 1607 |
| Older than 4.6.2 | All builds | Out of support, no fix |

These fixed builds came from secondary reporting and are **not yet verified**
against Microsoft's advisory. Treat the advisory as the authority.

**Windows releases with no fix**

| Windows | IIS version | Status |
|---|---|---|
| Server 2012 | 8.0 | Reported as affected, no Microsoft fix |
| Server 2012 R2 | 8.5 | Reported as affected, no Microsoft fix |
| Server 2008 R2 and older | 7.5 and below | Out of support, no fix |

**Not affected**

- ASP.NET Core
- .NET 5 and later

## What does the checker do?

You give it a web host. It tells you whether that host is exposed.

It works by sending **five ordinary web requests** to the host and reading the
replies. From those it works out three things:

1. **Is classic ASP.NET running here?** It looks at response headers, cookies
   and error pages.
2. **Is it patched?** Many servers print their ASP.NET build number at the
   bottom of an error page. If the checker sees one, it compares it to the
   build Microsoft fixed the flaw in.
3. **Can it be patched at all?** Windows Server 2012 and 2012 R2 have no fix.
   The checker spots those from the IIS version.

It then gives one clear verdict per host.

It is a **detector, not an exploit**. It never sends an attack request, and a
built-in guard blocks any request that looks like one.

## Quick start

You need Python 3.9 or later. There is nothing to install.

Check one host:

```
python3 check_nemesiis.py www.example.com
```

Check a list of hosts (one per line in `targets.txt`) and save the results:

```
python3 check_nemesiis.py -f targets.txt -o nemesiis-results
```

See every option:

```
python3 check_nemesiis.py --help
```

A full walkthrough is in [USAGE.md](USAGE.md).

## Example output

```
VERDICT                 TARGET              BUILD FOUND  FIXED BUILD  WINDOWS               REASON
VULNERABLE              portal.example.com  4.8.4797.0   4.8.4813.0   Server 2016 or later  build below fix (4.8.4797.0 found, fixed in 4.8.4813.0)
POTENTIALLY VULNERABLE  www.example.com     -            -            Server 2016 or later  classic ASP.NET confirmed, build hidden, check on host
NOT AFFECTED            shop.example.com    -            -            -                     no IIS or ASP.NET found (a proxy or WAF can hide it)
```

## What the verdicts mean

| Verdict | Meaning | What to do |
|---|---|---|
| `VULNERABLE` | The build is older than the fix, or the host runs classic ASP.NET on a Windows release with no fix. | Patch and restart IIS. If there is no fix, take it off the internet, add a WAF rule, or migrate. |
| `POTENTIALLY VULNERABLE` | Classic ASP.NET is running, but the build number is hidden. | Check the patch level on the server itself. |
| `UNCONFIRMED` | IIS is there, with only weak signs of ASP.NET. | Check on the server, at lower priority. |
| `PATCHED` | The build is at or above the fix. | Nothing urgent. Confirm on the server if the host matters. |
| `NOT AFFECTED` | ASP.NET Core, or no IIS or ASP.NET found. | Nothing, unless a proxy or WAF is hiding the server. |
| `UNREACHABLE` | The host did not answer. | Check the host name and port. |

## Is it safe to run?

Yes. These are the only five requests it sends to each host, 0.3 seconds apart:

| Request | Why |
|---|---|
| `/` | Read the headers, cookies and page |
| `/cyt<random>.aspx` | A page that does not exist, to see the ASP.NET error page |
| `/WebResource.axd` | A handler built into classic ASP.NET |
| `/trace.axd` | Another built-in handler |
| `/cyt<random>:x` | Classic ASP.NET rejects a colon in the path in a recognisable way |

No login, no data sent, no redirects followed, and no request that resembles
the attack. Only run it against hosts you own or are authorised to test.

## Limits

- **It shows exposure, not exploitability.** It never attempts the attack, so
  it cannot prove a host can be compromised.
- **Build verdicts are indicative.** `VULNERABLE` and `PATCHED` come from the
  build number on an error page. Confirm the file version of `System.Web.dll`
  on the server before treating either as final.
- **The fixed-build numbers are not yet verified** against Microsoft's
  advisory. They came from secondary reporting. Check them before relying on a
  verdict.
- **Many servers hide their build number,** so `POTENTIALLY VULNERABLE` is the
  most common result.
- **A proxy, CDN or WAF in front of a server can hide it** and produce
  `NOT AFFECTED`.
- **TLS certificates are not verified,** because internet-facing hosts often
  have invalid ones.
- Tested against local mock servers and one real IIS host so far.

## References

Official

- [Microsoft Security Response Center: CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
- [Microsoft: upgrade guidance and Azure WAF mitigations](https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/addressing-cve-2026-142748-upgrade-guidance-and-azure-waf-mitigations/4580359)
- [NVD: CVE-2026-142748](https://nvd.nist.gov/vuln/detail/CVE-2026-142748)
- [CVE.org record](https://www.cve.org/CVERecord?id=CVE-2026-142748)
- [NCSC-NL advisory NCSC-2026-0544](https://advisories.ncsc.nl/advisory?id=NCSC-2026-0544)
- [CISA Known Exploited Vulnerabilities catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (check here for confirmed exploitation)

Research and analysis

- [Searchlight Cyber: NemesIIS](https://www.slcyber.io/research/nemesiis) (the team that found and reported the flaw)
- [watchTowr: NemesIIS analysis](https://watchtowr.com/intelligence/nemesiis-microsoft-iis-remote-code-execution-cve-2026-142748/) and [FAQ](https://watchtowr.com/intelligence/nemesiis-microsoft-iis-cve-2026-142748-faq/)
- [Akamai: unauthenticated RCE in NemesIIS](https://www.akamai.com/blog/security-research/cve-2026-142748-unauthenticated-rce-nemesiis)
- [eSentire security advisory](https://www.esentire.com/security-advisories/nemesiis-critical-net-framework-vulnerability-cve-2026-142748)

Detection

- [Corelight: Zeek and Suricata detections](https://github.com/corelight/cve-2026-142748)

## Files

| File | What it is |
|---|---|
| `check_nemesiis.py` | The checker. A single file, standard library only. |
| `USAGE.md` | Step-by-step guide, options and troubleshooting. |
| `attack-chain.png` | The attack chain diagram shown above. |
| `cytadel-nemesiis-checker.png` | The screenshot shown above. |
| `README.md` | This page. |

## Author

Manit Sahib, Cytadel - Offensive Assurance

- Company: [cytadel.co.uk](https://cytadel.co.uk)
- Personal site: [manitsahib.com](https://manitsahib.com)
