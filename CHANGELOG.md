# Changelog

All notable changes to IIS-Sentinel are documented here.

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
