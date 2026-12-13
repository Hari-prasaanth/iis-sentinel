"""Output formatting: coloured human table, JSON, and CSV.

Colour is produced with ANSI escapes and is controlled by the caller (auto when
stdout is a TTY, or forced on/off with --color). Status, severity, the banner and
the evidence block are all colourised so a captured run reads well in a report.
"""
from __future__ import annotations

import csv
import json
import sys
import time
from typing import List, TextIO

from iis_sentinel.detectors.base import ERROR, Finding, SKIPPED, VULNERABLE

_C = {
    "red": "\033[31m", "bright_red": "\033[91m", "green": "\033[32m",
    "yellow": "\033[33m", "magenta": "\033[35m", "cyan": "\033[36m",
    "blue": "\033[34m", "white": "\033[97m",
    "bold": "\033[1m", "dim": "\033[2m", "reset": "\033[0m",
}


def paint(text: str, *styles: str, enable: bool = True) -> str:
    """Wrap text in the given ANSI styles when enabled."""
    if not enable or not styles:
        return text
    pre = "".join(_C[s] for s in styles if s in _C)
    return f"{pre}{text}{_C['reset']}" if pre else text


def colorize_banner(text: str, enable: bool = True) -> str:
    return paint(text, "cyan", "bold", enable=enable)


_SEV_STYLES = {
    "CRITICAL": ("bright_red", "bold"),
    "HIGH": ("magenta", "bold"),
    "MEDIUM": ("yellow",),
    "LOW": ("blue",),
}


def _status_label(f: Finding):
    """Return (label, ansi-styles) for a finding's status."""
    if f.status == VULNERABLE:
        if f.detail.get("output"):            # a command actually ran
            return "EXPLOITED", ("bright_red", "bold")
        return "VULNERABLE", ("red", "bold")
    if f.status == ERROR:
        return "error", ("yellow",)
    if f.status == SKIPPED:
        return "skipped", ("cyan",)
    return "not vuln", ("green",)


def print_table(findings: List[Finding], out: TextIO, color: bool = True,
                show_all: bool = False) -> None:
    # Default view is vulnerable-only, so a flood of cert errors / closed hosts
    # never buries the findings. Use --show-all to see errors and not-vuln rows.
    rows = [f for f in findings if show_all or f.status == VULNERABLE]

    out.write(paint("\n  IIS-Sentinel scan results\n", "white", "bold", enable=color))
    if not rows:
        out.write(paint("  No vulnerable hosts found.\n\n", "green", enable=color))
        _summary(findings, out, color)
        return

    header = f"  {'STATUS':<12}{'SEVERITY':<10}{'CVE':<17}{'ENDPOINT':<26}PROOF\n"
    out.write(paint(header, "bold", enable=color))
    out.write("  " + "-" * 100 + "\n")
    for f in rows:
        label, styles = _status_label(f)
        if f.status == VULNERABLE:
            sev = f.severity or ""
        elif f.status == ERROR:
            sev = ""
        else:
            sev = "-"
        sev_styles = _SEV_STYLES.get(f.severity, ("dim",))
        detail = f.proof or f.error or ""
        out.write(
            "  "
            + paint(f"{label:<12}", *styles, enable=color)
            + paint(f"{sev:<10}", *sev_styles, enable=color)
            + f"{f.cve:<17}{f.endpoint:<26}{detail}\n"
        )
    out.write("  " + "-" * 100 + "\n")
    _summary(findings, out, color)


def _summary(findings: List[Finding], out: TextIO, color: bool) -> None:
    total = len(findings)
    vuln = [f for f in findings if f.status == VULNERABLE]
    crit = sum(1 for f in vuln if f.severity == "CRITICAL")
    high = sum(1 for f in vuln if f.severity == "HIGH")
    errs = sum(1 for f in findings if f.status == ERROR)

    parts = [paint(f"{len(vuln)} vulnerable", "red" if vuln else "green", "bold", enable=color)]
    if crit:
        parts.append(paint(f"{crit} critical", "bright_red", "bold", enable=color))
    if high:
        parts.append(paint(f"{high} high", "magenta", "bold", enable=color))
    if errs:
        parts.append(paint(f"{errs} errors", "yellow", enable=color))
    out.write("  " + "  |  ".join(parts) + paint(f"  |  {total} checks\n\n", "dim", enable=color))


def vulnerable_endpoints(findings: List[Finding]) -> List[str]:
    return [f.endpoint for f in findings if f.status == VULNERABLE]


def print_vuln_summary(findings: List[Finding], out: TextIO, color: bool = True) -> None:
    """A clean, screenshot-ready block listing ONLY the vulnerable hosts with
    their proof/output — printed last so it sits at the bottom of the run."""
    vuln = [f for f in findings if f.status == VULNERABLE]
    if not vuln:
        return
    bar = "  " + "=" * 74
    out.write("\n" + paint(bar, "red", enable=color) + "\n")
    out.write(paint(f"   VULNERABLE HOSTS  -  {len(vuln)} finding(s)", "red", "bold",
                    enable=color) + "\n")
    out.write(paint(bar, "red", enable=color) + "\n")
    for i, f in enumerate(vuln, 1):
        d = f.detail or {}
        sev = f.severity or ""
        tag = paint(f"[{sev}]", *_SEV_STYLES.get(sev, ("dim",)), enable=color)
        out.write(f"  {i:>3}. {tag} {f.cve}  "
                  + paint(f.endpoint, "white", "bold", enable=color) + "\n")
        if d.get("machine_name"):
            build = f"   (ASP.NET {d['aspnet_build']})" if d.get("aspnet_build") else ""
            out.write(f"       host   : {d['machine_name']}{build}\n")
        if d.get("signature"):
            out.write(f"       leak   : {d['signature']}  "
                      f"({d.get('overread_bytes', '?')} bytes via {d.get('vehicle', '?')})\n")
        if d.get("command"):
            out.write(f"       command: {d['command']}  (via {d.get('shell', 'cmd')})\n")
            if d.get("output"):
                for line in str(d["output"]).splitlines():
                    out.write(paint(f"         | {line}", "bright_red", enable=color) + "\n")
        if not (d.get("machine_name") or d.get("signature") or d.get("command")):
            out.write(f"       {f.proof}\n")
    out.write(paint(bar, "red", enable=color) + "\n")


def write_json(path: str, findings: List[Finding]) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump([f.to_dict() for f in findings], fh, indent=2, default=str)


def write_csv(path: str, findings: List[Finding]) -> None:
    cols = ["cve", "name", "host", "port", "scheme", "severity", "status", "proof", "error"]
    with open(path, "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
        writer.writeheader()
        for f in findings:
            writer.writerow(f.to_dict())


def fmt_dur(seconds: float) -> str:
    """Human-readable duration: '5s', '1m05s', '1h02m'."""
    seconds = int(seconds)
    if seconds < 60:
        return f"{seconds}s"
    m, s = divmod(seconds, 60)
    if m < 60:
        return f"{m}m{s:02d}s"
    h, m = divmod(m, 60)
    return f"{h}h{m:02d}m"


class Progress:
    """A throttled, single-line progress indicator written to stderr.

    Active only when the stream is a TTY and `enable` is set, so piped or
    redirected runs stay clean. Uses carriage-return + space padding (no ANSI
    required), and shows a rolling ETA based on completion rate.
    """

    def __init__(self, label: str, total: int, enable: bool = True,
                 stream=None, min_interval: float = 0.25):
        self.label = label
        self.total = total
        self.stream = stream or sys.stderr
        self.enable = bool(enable) and self.stream.isatty()
        self.min_interval = min_interval
        self.start = time.monotonic()
        self._last = 0.0
        self._len = 0

    def elapsed(self) -> float:
        return time.monotonic() - self.start

    def update(self, n: int, extra: str = "") -> None:
        if not self.enable:
            return
        now = time.monotonic()
        if n < self.total and (now - self._last) < self.min_interval:
            return
        self._last = now
        pct = (100.0 * n / self.total) if self.total else 0.0
        eta = ""
        el = now - self.start
        if 0 < n < self.total and el > 1.0:
            eta = "  ~" + fmt_dur(el / n * (self.total - n)) + " left"
        tail = ("  " + extra) if extra else ""
        line = f"  [*] {self.label}: {n}/{self.total} ({pct:.0f}%){tail}{eta}"
        pad = max(0, self._len - len(line))
        self.stream.write("\r" + line + " " * pad)
        self.stream.flush()
        self._len = len(line)

    def finish(self, summary: str) -> None:
        if not self.enable:
            return
        line = "  [*] " + summary
        pad = max(0, self._len - len(line))
        self.stream.write("\r" + line + " " * pad + "\n")
        self.stream.flush()
        self._len = 0
