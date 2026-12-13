# Changelog

All notable changes to IIS-Sentinel are documented here.

## [1.3.0] — 2026-12-13

- **HTTP/HTTPS service detection (nmap-style).** Every probed port is tested for
  whether it actually speaks TLS or plaintext HTTP and scanned with the correct
  scheme — so IIS on non-standard ports (8080, 8443, ...) is no longer missed by
  a wrong scheme assumption.
- **`--nmap scan.xml`.** Ingest open ports from an nmap XML report (`nmap -oX`)
  for full-port coverage without IIS-Sentinel crawling 65k ports itself.
- **TLS verification is now OFF by default.** Internal hosts commonly use
  self-signed certs, which previously errored out and were silently skipped.
  Re-enable strict verification with `--verify-tls`.
- **`-p/--ports` accepts ranges and presets** — e.g. `8000-8100`, `web`, `all`.

## [1.2.0] — 2026-12-13

- **Vulnerable-only summary block** printed at the end of every run: a clean,
  screenshot-ready list of just the vulnerable hosts with severity, machine
  name / ASP.NET build, and proof — so PoC capture on a large scan is trivial.
- **Results table now defaults to vulnerable-only.** Errors (e.g. self-signed
  TLS on internal hosts) and not-vulnerable rows are hidden unless `--show-all`,
  so findings are no longer buried under thousands of noise lines. The summary
  line still reports the error count.

## [1.1.0] — 2026-12-13

- **Live progress indicator** for the preflight and scan phases: a single
  updating line on stderr with counts, percent, open-host tally, and a rolling
  ETA — so large (e.g. /18) scans are no longer a silent black box.
- Shown automatically on a TTY; hidden when output is piped/redirected. Disable
  with `--no-progress`.
- Each phase prints a persistent summary line when it finishes.

## [1.0.0] — 2026-12-11

Initial release.

- Multi-subnet target parsing: CIDRs, ranges, short ranges, single hosts,
  hostnames, IPv6; comma-separated or from a targets file.
- Concurrent TCP preflight + detector execution.
- **CVE-2026-142748 (NemesIIS)** detector — non-destructive RCE canary (returns
  the host machine name; no OS command execution). Full WinSxS sweep.
- **CVE-2026-145705 (IIS2BLEED)** detector — HTTP/2 memory-disclosure signature
  detection with crash-safety guard; leaked bytes are opt-in (`--leak-sample`).
- Modes: default scan, `--list` (vulnerable endpoints only), `--exploit`
  (non-destructive evidence).
- Output: coloured table, JSON, CSV. Exit codes for automation.
- `--cmd` is present but disabled in the public edition (see README).
