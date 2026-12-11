"""Output formatting: human table, JSON, and CSV."""
from __future__ import annotations

import csv
import json
from typing import List, TextIO

from iis_sentinel.detectors.base import ERROR, Finding, SKIPPED, VULNERABLE

# ANSI colours, disabled automatically when stdout is not a TTY.
_C = {
    "red": "\033[31m",
    "green": "\033[32m",
    "yellow": "\033[33m",
    "cyan": "\033[36m",
    "bold": "\033[1m",
    "reset": "\033[0m",
}


def _paint(text: str, colour: str, enable: bool) -> str:
    if not enable:
        return text
    return f"{_C[colour]}{text}{_C['reset']}"


def print_table(findings: List[Finding], out: TextIO, color: bool = True,
                show_all: bool = False) -> None:
    """Print a compact result table. By default only vulnerable/error rows are
    shown; pass show_all=True to include not-vulnerable and skipped rows."""
    rows = [f for f in findings
            if show_all or f.status in (VULNERABLE, ERROR)]
    if not rows:
        out.write(_paint("No vulnerable hosts found.\n", "green", color))
        return

    header = f"{'STATUS':<16} {'CVE':<16} {'ENDPOINT':<28} PROOF / DETAIL\n"
    out.write(_paint(header, "bold", color))
    out.write("-" * 92 + "\n")
    for f in rows:
        if f.status == VULNERABLE:
            label, colour = "VULNERABLE", "red"
        elif f.status == ERROR:
            label, colour = "error", "yellow"
        elif f.status == SKIPPED:
            label, colour = "skipped", "cyan"
        else:
            label, colour = "not vulnerable", "green"
        detail = f.proof or f.error or ""
        out.write(
            f"{_paint(f'{label:<16}', colour, color)} "
            f"{f.cve:<16} {f.endpoint:<28} {detail}\n"
        )
    out.write("-" * 92 + "\n")
    vuln = sum(1 for f in findings if f.status == VULNERABLE)
    out.write(_paint(f"{vuln} vulnerable", "red" if vuln else "green", color))
    out.write(f" of {len(findings)} checks.\n")


def vulnerable_endpoints(findings: List[Finding]) -> List[str]:
    """Just the list of vulnerable endpoints — the --list view."""
    return [f.endpoint for f in findings if f.status == VULNERABLE]


def write_json(path: str, findings: List[Finding]) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump([f.to_dict() for f in findings], fh, indent=2, default=str)


def write_csv(path: str, findings: List[Finding]) -> None:
    cols = ["cve", "name", "host", "port", "scheme", "status", "proof", "error"]
    with open(path, "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
        writer.writeheader()
        for f in findings:
            writer.writerow(f.to_dict())
