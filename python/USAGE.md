# How to use the NemesIIS checker

A step-by-step guide to running `check_nemesiis.py` and acting on the results.
For what the checker is and its limits, see `README.md`.

**Author:** Manit Sahib, [Cytadel - Offensive Assurance](https://cytadel.co.uk)

**In short:** you give it one or more web hosts. It sends five harmless
requests to each and tells you whether the host is exposed to NemesIIS
(CVE-2026-142748).

## Impact of the vulnerability

Why a `VULNERABLE` result matters.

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

## Before you start

- **Authorisation.** Only run it against hosts you own or are authorised to test.
- **Requirements.** Python 3.9 or later. Nothing to install.
- **Where it runs.** From your own machine, against the internet-facing hosts.
  It does not need access to the servers themselves.
- **What the target will see.** Five ordinary GET requests per host from your
  IP address, with the user agent `Mozilla/5.0 (compatible; exposure-check/1.0)`.
  Two of them use a random path starting `/cyt`, so a security team can
  recognise the traffic if you tell them in advance.

## 1. Check one host

Running the script with `--help` shows every option and two examples.

```
python3 check_nemesiis.py www.example.com
```

You can pass several targets at once, in any of three forms:

```
python3 check_nemesiis.py www.example.com app.example.com:8443 https://portal.example.com
```

| Form | What is tried |
|---|---|
| `host` | HTTPS on 443, then HTTP on 80 if that fails |
| `host:port` | HTTPS on that port, then HTTP on the same port |
| `https://host:port` | Exactly that, nothing else |

## 2. Check a list of hosts

Put one target per line in a text file. Blank lines and anything after a `#`
are ignored.

```
# targets.txt
www.example.com
portal.example.com:8443     # customer portal
https://legacy.example.com
```

Then run:

```
mkdir -p results
python3 check_nemesiis.py -f targets.txt -o results/nemesiis
```

`-o` is a file prefix. The command above writes `results/nemesiis.csv` and
`results/nemesiis.json`. The folder must already exist, which is why the
`mkdir` comes first.

## 3. Options

| Option | Default | Use it when |
|---|---|---|
| `-f FILE` | none | Reading targets from a file |
| `-o PREFIX` | none | You want CSV and JSON saved |
| `-w N` | 6 | Changing how many hosts are checked in parallel |
| `-t SECONDS` | 10 | Hosts are slow and timing out |
| `--delay SECONDS` | 0.3 | You want more space between requests to one host |
| `--no-banner` | off | You want to skip the Cytadel start-up banner |

For a fragile or closely monitored estate, slow it down:

```
python3 check_nemesiis.py -f targets.txt -o results/nemesiis -w 2 --delay 1
```

## 4. Read the output

While it runs, each host is printed as it finishes. At the end you get a table
with the vulnerable hosts first, then a count of each verdict. In a terminal the
verdict is coloured red, amber or green.

```
VERDICT                 TARGET             BUILD FOUND  FIXED BUILD  WINDOWS               REASON
VULNERABLE              portal.example.com 4.8.4797.0   4.8.4813.0   Server 2016 or later  build below fix (4.8.4797.0 found, fixed in 4.8.4813.0)
POTENTIALLY VULNERABLE  www.example.com    -            -            Server 2016 or later  classic ASP.NET confirmed, build hidden, check on host
```

The table has six columns:

| Column | What it shows |
|---|---|
| `VERDICT` | The answer: is this host vulnerable? |
| `TARGET` | The host you gave it |
| `BUILD FOUND` | The ASP.NET build the server leaked in its error page, or `-` if hidden |
| `FIXED BUILD` | The build Microsoft fixed it in, for that version of .NET Framework |
| `WINDOWS` | The Windows Server release, read from the IIS version |
| `REASON` | One line explaining the verdict |

## 5. What to do with each verdict

| Verdict | Meaning | Next step |
|---|---|---|
| `VULNERABLE` | The leaked build is below the fixed build, or classic ASP.NET runs on Server 2012 / 2012 R2 or older, where Microsoft has no fix. | Report it. Patch and restart IIS, or for a no-fix platform take it off the internet, add a WAF rule, or migrate. |
| `POTENTIALLY VULNERABLE` | Classic ASP.NET is confirmed but the build is hidden. The most common result. | Do the on-host check in step 6. |
| `UNCONFIRMED` | IIS is there, with at most weak signs of ASP.NET. | Include in the on-host check list at lower priority. |
| `PATCHED` | The leaked build is at or above the fixed build. | Confirm on the host if the asset matters. |
| `NOT AFFECTED` | ASP.NET Core, or no IIS or ASP.NET found. | None, unless a proxy or WAF is hiding the server. |
| `UNREACHABLE` | No HTTP answer. The reason column says why. | Check the host and port, or raise `-t`. |

## 6. Confirm on the host

A remote result is never the final word on patch level. Confirm by reading the
file version of `System.Web.dll` on the server itself, in PowerShell:

```powershell
Get-ChildItem "$env:windir\Microsoft.NET\Framework*\v*\System.Web.dll" |
  ForEach-Object { "{0}  {1}" -f $_.VersionInfo.FileVersion, $_.FullName }
```

Compare each version to the fixed builds listed at the top of
`check_nemesiis.py`. After patching, IIS must be restarted (`iisreset`), because
running worker processes keep the old file loaded.

## 7. Use the saved files

- **`<prefix>.csv`** opens in Excel. Useful columns: `result`, `reason`, `priority`,
  `os_hint`, `aspnet_build`, `fixed_build`, `signals` (the evidence behind the
  verdict) and `statuses` (the HTTP status of each of the five requests).
- **`<prefix>.json`** holds the same data for scripts, with a timestamp.

To list only the vulnerable hosts from the CSV:

```
grep ',VULNERABLE,' results/nemesiis.csv | cut -d, -f1
```

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `UNREACHABLE` with `timeout` | Host is slow or filtered | Raise `-t`, or check the port |
| `UNREACHABLE` with `tls:` | Very old TLS on the server | Try the `http://` form, and note the legacy TLS as its own finding |
| Everything is `NOT AFFECTED` | A WAF or CDN is answering for the servers | Test the origin addresses if they are in scope |
| `No such file or directory` when saving | The folder in `-o` does not exist | Create it first with `mkdir -p` |
| `refused path` error | The built-in safety guard blocked a request | This should never happen with an unmodified script. Do not remove the guard. |

## Further reading

Microsoft's advisory and the main research write-ups are listed under
"References" in `README.md`.

## Before you rely on a result

1. The fixed-build numbers in the script have not yet been verified against
   Microsoft's advisory. Check them first.
2. A build verdict is indicative. Confirm on the host before calling a server
   unpatched or patched.
3. The tool shows exposure, not exploitability.
