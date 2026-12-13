# IIS-Sentinel

**Subnet-wide scanner and non-destructive verifier for two December 2026 IIS / Windows vulnerabilities:**

| CVE | Alias | Class | Vector |
|-----|-------|-------|--------|
| **CVE-2026-142748** | NemesIIS | Unauthenticated **RCE** | IIS + classic ASP.NET Framework (.NET 3.5, 4.6.2–4.8.1) |
| **CVE-2026-145705** | IIS2BLEED | Pre-auth **memory disclosure** | Windows `HTTP.sys` HTTP/2 multi-range over-read |

Both were fixed in Microsoft's **2026-12-08** updates.

IIS-Sentinel is built for one job: **sweep the IP ranges you are authorized to test, tell you which hosts are vulnerable, and prove it without breaking anything.** Point it at one subnet or a dozen, get a clean list of affected endpoints, and attach non-destructive evidence to your report.

> ⚠️ **Authorized testing only.** Use this only against systems you own or have explicit, documented permission to test. You are solely responsible for complying with applicable law and your rules of engagement.

---

## Why it exists

- **One tool, many subnets.** Comma-separated CIDRs, ranges, and single hosts — expanded, de-duplicated, port-preflighted, and scanned concurrently.
- **Check, then prove — safely.** Detection *is* the proof, and the proof is harmless:
  - **NemesIIS** confirms RCE by making the target return its own **machine name** via injected code. Code executed — but no OS command ran, nothing was written, nothing changed.
  - **IIS2BLEED** confirms the leak by detecting the tell-tale **inverted byte-range signature** (`bytes N-(N-2)/total`). By default it never emits the leaked bytes.
- **Evidence when you want it.** `--exploit` prints the proof detail; machine-readable `--output json|csv` for your findings pipeline.

---

## Install

Requires **Python 3.9+**.

```bash
git clone https://github.com/Hari-prasaanth/iis-sentinel.git
cd iis-sentinel
python -m pip install -r requirements.txt     # installs 'h2' (needed for IIS2BLEED)
```

Or install as a package (adds the `iis-sentinel` command):

```bash
python -m pip install .
```

> NemesIIS (CVE-2026-142748) detection uses only the Python standard library.
> IIS2BLEED (CVE-2026-145705) speaks HTTP/2 and needs the `h2` library.

---

## Quick start

```bash
# Scan two subnets and a range for BOTH CVEs; show vulnerable hosts
python -m iis_sentinel 10.0.0.0/24,10.0.5.0/24,10.0.9.10-50

# Just the vulnerable endpoints, one per line (pipe into your toolchain)
python -m iis_sentinel 10.0.0.0/24 --list

# Non-destructive proof + evidence detail, JSON report for the engagement
python -m iis_sentinel 10.0.0.0/24 --exploit -o findings.json

# Non-standard web ports (service-detected as http/https automatically)
python -m iis_sentinel 10.0.0.0/24 --cve nemesiis -p 80,443,8080,8443

# Full-port coverage: feed an nmap scan, let IIS-Sentinel test the web ports
nmap -p- --open -oX scan.xml 10.0.0.0/24
python -m iis_sentinel --nmap scan.xml --cve nemesiis -o findings.json

# Only IIS2BLEED, and capture 64 bytes of leaked memory as evidence (opt-in)
python -m iis_sentinel 10.0.0.0/24 --cve iis2bleed --exploit --leak-sample 64
```

Exit codes: **0** = ran, nothing vulnerable · **1** = at least one vulnerable host · **2** = usage/precondition error. (Handy for CI / cron gating.)

> **TLS note:** certificate verification is **off by default** — internal IIS hosts
> usually have self-signed certs, and verifying would skip them. Pass `--verify-tls`
> to require valid certs. Ports are **service-detected** (http vs https) rather than
> assumed, so IIS on any port is classified correctly.

📄 **See [`docs/SAMPLE-OUTPUT.md`](docs/SAMPLE-OUTPUT.md)** for full colour-coded sample output — NemesIIS only, IIS2BLEED only, and both combined across two subnets, plus `--list`/JSON examples. Force colour in captured reports with `--color always`.

---

## The two modes you asked for

| Mode | Flag | What it does |
|------|------|--------------|
| **Find vulnerable hosts** | *(default)* or `--list` | Sends the safe probe and reports each endpoint as VULNERABLE / not / error. `--list` prints just the vulnerable endpoints. |
| **Exploit (non-destructive)** | `--exploit` | Performs the same safe verification and prints the **proof**: NemesIIS → the host's machine name (proof code ran); IIS2BLEED → the leak signature, over-read size, and *presence-only* flags for config/secret markers. |

### Custom commands (`--cmd`)

The flag exists so the intent is unambiguous — but in **this public edition** `--cmd` is disabled on purpose:

- **IIS2BLEED cannot run commands at all** — it is a memory-disclosure bug, full stop.
- **NemesIIS can**, but turning the canary into an arbitrary-command weapon and publishing it openly (days after the patch) would arm attackers against every still-unpatched host on the internet. So the public build stops at **proof of code execution**, exactly like the upstream PoC it adapts.

If you are running an authorized internal engagement and need live command execution (`whoami` default + custom command), that capability belongs in a **private** build — keep it off public GitHub.

---

## Target syntax

Mix and match, comma-separated or via `-T targets.txt`:

```
10.0.0.5                 single host
host.corp.local          hostname
10.0.0.0/24              CIDR (usable hosts)
10.0.0.10-20             short range (last octet)
10.0.0.10-10.0.0.50      explicit range
2001:db8::/120           IPv6 CIDR
```

---

## Options

```
positional targets           IPs / hostnames / CIDRs / ranges
-t, --targets                comma-separated targets
-T, --targets-file           file, one target per line (# comments ok)
    --nmap XML               ingest open ports from an nmap XML report (nmap -oX)
    --cve {nemesiis,iis2bleed,all}   which CVE(s) to test (default: all)

mode
    --list                   print only vulnerable endpoints, one per line
    --exploit                non-destructive evidence mode (show proof detail)
    --cmd COMMAND            OS command execution (disabled in this edition)

network
    --scheme {http,https,both}   restrict to http/https services (default: both)
-p, --ports                  ports to probe: list/ranges/presets, e.g.
                             80,443,8443 or 8000-8100 or 'web' or 'all' (default: 80,443)
    --timeout                per-request timeout (default: 15s)
    --connect-timeout        service-detect / connect timeout (default: 3s)
-c, --concurrency            concurrent workers (default: 50)
    --verify-tls             verify TLS certs (default: OFF; internal hosts are
                             usually self-signed and would otherwise be skipped)
    --no-port-check          skip service detection (assume scheme by port)

CVE-2026-142748 (NemesIIS)
    --winsxs DIR             test only one WinSxS directory
    --page NAME              WinSxS page (default: default.aspx)
    --max-candidates N       cap WinSxS candidates per host

CVE-2026-145705 (IIS2BLEED)
    --vehicle PATH           static file to use as over-read vehicle
    --shortname NAME         8.3 short name of web.config (default: WEB~1.CON)
    --leak-sample N          emit N bytes of leaked memory as hex (opt-in)

output
-o, --output FILE            write JSON/CSV results
    --format {json,csv}      file format (else inferred from extension)
    --show-all               include not-vulnerable/skipped rows
    --color {auto,always,never}  colour output (always = force for reports)
    --no-color               alias for --color never
    --no-progress            disable the live progress indicator
-v, --verbose                verbose logging
    --dry-run                expand targets and exit (no traffic)
-y, --yes                    acknowledge the authorized-use notice
```

---

## How detection works (and why it's safe)

See [`docs/CVE-2026-142748-nemesiis.md`](docs/CVE-2026-142748-nemesiis.md) and
[`docs/CVE-2026-145705-iis2bleed.md`](docs/CVE-2026-145705-iis2bleed.md) for the
full write-ups, including the exact request shapes, response signatures, and the
safety reasoning.

Short version:

- **NemesIIS** sends a single crafted `GET` whose URL smuggles a few lines of
  VB.NET into a WinSxS ASP.NET page. The injected code writes a fixed marker plus
  `System.Environment.MachineName` and a nonce header, then ends the response.
  A marker in the reply proves code executed. **It runs nothing else.**
- **IIS2BLEED** caches a benign static file, then sends one malformed HTTP/2
  multi-range request. A vulnerable `HTTP.sys` responds with a part whose
  byte-range is *inverted* and includes bytes past the file's end. IIS-Sentinel
  reports the signature; it will not dump leaked memory unless you ask with
  `--leak-sample`, and it refuses files below 4 KB to avoid the documented
  crash risk on unpatched hosts.

---

## Remediation

- Apply Microsoft's **2026-12-08** cumulative updates to all IIS / Windows hosts.
- **IIS2BLEED:** patching stops the leak but cannot un-leak anything already
  exposed. Treat any `machineKey` or `web.config` secret that lived on an
  unpatched host as compromised and **rotate it**.
- Re-run IIS-Sentinel after patching to confirm the signature is gone.

---

## Credits

Detection logic adapts public research and proof-of-concept work:

- **CVE-2026-142748 (NemesIIS):** [dinosn/CVE-2026-142748](https://github.com/dinosn/CVE-2026-142748) (MIT).
- **CVE-2026-145705 (IIS2BLEED):** [caveeroo/IIS2BLEED](https://github.com/caveeroo/IIS2BLEED) and [Ibonok/CVE-2026-145705-Poc](https://github.com/Ibonok/CVE-2026-145705-Poc). Vulnerability credited by the upstream authors to Pietro Foroni, Daniele Farronato, and Alessio Dalla Piazza.

## License

MIT — see [`LICENSE`](LICENSE).

## Disclaimer

This software is provided for lawful, authorized security testing and defensive
use. The authors accept no liability for misuse or for any damage arising from
its use. Running it against systems without authorization may be illegal.
