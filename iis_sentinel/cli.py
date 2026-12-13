"""Command-line interface and scan orchestration for IIS-Sentinel."""
from __future__ import annotations

import argparse
import os
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Set, Tuple

from iis_sentinel import __version__, netutil, report
from iis_sentinel.detectors import DETECTORS
from iis_sentinel.detectors.base import Finding, SKIPPED
from iis_sentinel.targets import TargetError, parse_targets, read_targets_file

BANNER = r"""
  _ _ ___   ___         _   _           _
 (_|_) __| / __| ___ _ _| |_(_)_ _  ___| |
 | | \__ \ \__ \/ -_) ' \  _| | ' \/ -_) |
 |_|_|___/ |___/\___|_||_\__|_|_||_\___|_|   v{ver}
 Subnet scanner & non-destructive verifier
 CVE-2026-142748 (NemesIIS)  |  CVE-2026-145705 (IIS2BLEED)
""".format(ver=__version__)

LEGAL = (
    "AUTHORIZED USE ONLY. Run this only against systems you own or are "
    "explicitly authorized to test. You are responsible for compliance with "
    "all applicable laws and engagement rules.\n"
)


def resolve_targets(det_name: str, opts: Dict[str, Any]) -> List[Tuple[str, int]]:
    """Compute the (scheme, port) pairs to try for a detector, honoring
    --scheme and --ports overrides."""
    scheme = opts.get("scheme", "both")
    ports = opts.get("ports")

    if det_name == "iis2bleed":
        if scheme == "http":           # IIS2BLEED is HTTP/2-over-TLS only
            return []
        if ports:
            return [("https", p) for p in ports]
        return [("https", 443)]

    # nemesiis (HTTP or HTTPS)
    if ports:
        pairs = []
        for p in ports:
            if scheme == "http":
                pairs.append(("http", p))
            elif scheme == "https":
                pairs.append(("https", p))
            else:
                pairs.append(("http", p) if p == 80 else ("https", p))
        return pairs
    base = [("https", 443), ("http", 80)]
    if scheme == "http":
        return [("http", 80)]
    if scheme == "https":
        return [("https", 443)]
    return base


def _preflight(endpoints: Set[Tuple[str, int]], opts: Dict[str, Any]) -> Set[Tuple[str, int]]:
    """Concurrently TCP-probe endpoints; return the set that is open."""
    timeout = float(opts.get("connect_timeout", 3.0))
    conc = int(opts.get("concurrency", 50))
    open_set: Set[Tuple[str, int]] = set()
    total = len(endpoints)
    prog = report.Progress("preflight (TCP)", total, enable=not opts.get("no_progress"))
    done = 0
    with ThreadPoolExecutor(max_workers=conc) as ex:
        futs = {ex.submit(netutil.tcp_open, h, p, timeout): (h, p)
                for (h, p) in endpoints}
        for fut in as_completed(futs):
            done += 1
            hp = futs[fut]
            try:
                if fut.result():
                    open_set.add(hp)
            except Exception:
                pass
            prog.update(done, f"{len(open_set)} open")
    prog.finish(f"preflight: {len(open_set)} open of {total} endpoints "
                f"in {report.fmt_dur(prog.elapsed())}")
    return open_set


def run_scan(hosts: List[str], det_names: List[str], opts: Dict[str, Any]) -> List[Finding]:
    detectors = {name: DETECTORS[name]() for name in det_names}

    tasks: List[Tuple[str, str, str, int]] = []   # (det_name, host, scheme, port)
    for host in hosts:
        for name in det_names:
            for scheme, port in resolve_targets(name, opts):
                tasks.append((name, host, scheme, port))

    findings: List[Finding] = []
    if not opts.get("no_port_check", False):
        unique = {(h, p) for (_, h, _, p) in tasks}
        open_set = _preflight(unique, opts)
        kept = []
        for name, host, scheme, port in tasks:
            if (host, port) in open_set:
                kept.append((name, host, scheme, port))
            elif opts.get("show_all"):
                det = detectors[name]
                findings.append(det._skip(host, scheme, port, "port closed"))
        tasks = kept

    conc = int(opts.get("concurrency", 50))
    prog = report.Progress(f"scanning ({', '.join(det_names)})", len(tasks),
                           enable=not opts.get("no_progress"))
    done = 0
    vuln = 0
    with ThreadPoolExecutor(max_workers=conc) as ex:
        futs = {}
        for name, host, scheme, port in tasks:
            det = detectors[name]
            futs[ex.submit(det.check, host, scheme, port, opts)] = (name, host, scheme, port)
        for fut in as_completed(futs):
            name, host, scheme, port = futs[fut]
            try:
                finding = fut.result()
            except Exception as exc:  # defensive: never let one host kill the run
                finding = detectors[name]._error(host, scheme, port, exc)
            findings.append(finding)
            done += 1
            if finding.vulnerable:
                vuln += 1
            prog.update(done, f"{vuln} vulnerable")
    prog.finish(f"scan: {len(tasks)} endpoints checked, {vuln} vulnerable "
                f"in {report.fmt_dur(prog.elapsed())}")
    return findings


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="iis-sentinel",
        description="Scan internal subnets for CVE-2026-142748 (NemesIIS) and "
                    "CVE-2026-145705 (IIS2BLEED), and verify them non-destructively.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Authorized testing only.",
    )
    p.add_argument("targets", nargs="*",
                   help="targets: IPs, hostnames, CIDRs or ranges "
                        "(e.g. 10.0.0.0/24,10.0.1.10-50,host.corp.local)")
    p.add_argument("-t", "--targets", dest="targets_opt", default=None,
                   help="comma-separated targets (same syntax as positional)")
    p.add_argument("-T", "--targets-file", default=None,
                   help="file with one target per line (# comments allowed)")
    p.add_argument("--cve", choices=["nemesiis", "iis2bleed", "all"], default="all",
                   help="which CVE(s) to test (default: all)")

    mode = p.add_argument_group("mode")
    mode.add_argument("--list", action="store_true",
                      help="print only vulnerable endpoints, one per line (pipeable)")
    mode.add_argument("--exploit", action="store_true",
                      help="non-destructive exploitation/evidence mode: show the "
                           "proof detail (NemesIIS machine name; IIS2BLEED leak "
                           "signature + markers)")
    mode.add_argument("--cmd", default=None, metavar="COMMAND",
                      help="run an OS command via NemesIIS RCE "
                           "(NOT available in this public edition; see README)")

    net = p.add_argument_group("network")
    net.add_argument("--scheme", choices=["http", "https", "both"], default="both",
                     help="scheme(s) to try for NemesIIS (default: both)")
    net.add_argument("-p", "--ports", default=None,
                     help="comma-separated ports to override defaults (e.g. 80,443,8443)")
    net.add_argument("--timeout", type=float, default=15.0,
                     help="per-request socket timeout in seconds (default: 15)")
    net.add_argument("--connect-timeout", type=float, default=3.0,
                     help="TCP port-check timeout in seconds (default: 3)")
    net.add_argument("-c", "--concurrency", type=int, default=50,
                     help="concurrent workers (default: 50)")
    net.add_argument("--insecure", action="store_true",
                     help="skip TLS certificate verification")
    net.add_argument("--no-port-check", action="store_true",
                     help="skip the TCP preflight (probe every endpoint directly)")

    nem = p.add_argument_group("CVE-2026-142748 (NemesIIS)")
    nem.add_argument("--winsxs", default=None,
                     help="test only this WinSxS directory (skip the built-in sweep)")
    nem.add_argument("--page", default="default.aspx",
                     help="WinSxS page name (default: default.aspx)")
    nem.add_argument("--max-candidates", type=int, default=None,
                     help="cap how many WinSxS candidates to try per host")

    bleed = p.add_argument_group("CVE-2026-145705 (IIS2BLEED)")
    bleed.add_argument("--vehicle", default=None,
                       help="static file path to use as the over-read vehicle")
    bleed.add_argument("--shortname", default="WEB~1.CON",
                       help="8.3 short name of web.config (default: WEB~1.CON)")
    bleed.add_argument("--leak-sample", type=int, default=0, metavar="N",
                       help="emit a bounded hexdump of the first N leaked bytes "
                            "(opt-in evidence; default: 0 = none)")

    out = p.add_argument_group("output")
    out.add_argument("-o", "--output", default=None,
                     help="write machine-readable results to this file")
    out.add_argument("--format", choices=["json", "csv"], default=None,
                     help="output file format (inferred from extension if omitted)")
    out.add_argument("--show-all", action="store_true",
                     help="also show not-vulnerable/skipped rows in the table")
    out.add_argument("--color", choices=["auto", "always", "never"], default="auto",
                     help="colour output: auto (when a TTY), always (force, good for "
                          "captured report output), or never")
    out.add_argument("--no-color", action="store_true", help="alias for --color never")
    out.add_argument("--no-progress", action="store_true",
                     help="disable the live progress indicator (preflight/scan)")
    out.add_argument("-v", "--verbose", action="store_true", help="verbose logging")

    p.add_argument("--max-hosts", type=int, default=65536,
                   help="safety cap on expanded host count (default: 65536)")
    p.add_argument("--dry-run", action="store_true",
                   help="expand and print targets, then exit without sending traffic")
    p.add_argument("-y", "--yes", action="store_true",
                   help="acknowledge authorized-use notice without the prompt")
    p.add_argument("--version", action="version", version=f"iis-sentinel {__version__}")
    return p


def _gather_target_specs(args) -> List[str]:
    specs: List[str] = []
    specs.extend(args.targets or [])
    if args.targets_opt:
        specs.append(args.targets_opt)
    if args.targets_file:
        specs.extend(read_targets_file(args.targets_file))
    return specs


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    mode = "never" if args.no_color else args.color
    color = (mode == "always") or (mode == "auto" and sys.stdout.isatty())
    if color and os.name == "nt":
        try:  # enable ANSI VT processing on legacy Windows consoles
            import ctypes
            h = ctypes.windll.kernel32.GetStdHandle(-11)
            ctypes.windll.kernel32.SetConsoleMode(h, 7)
        except Exception:
            pass

    sys.stderr.write(report.colorize_banner(BANNER, color) + "\n")
    sys.stderr.write(report.paint(LEGAL, "yellow", enable=color) + "\n")

    if args.cmd is not None:
        sys.stderr.write(
            "[x] --cmd (OS command execution) is NOT included in this public "
            "edition.\n    This build verifies exploitability non-destructively: "
            "NemesIIS proves\n    code execution by returning the host's machine "
            "name; IIS2BLEED is a\n    memory-disclosure bug and cannot run "
            "commands at all.\n    See the README (\"Command execution\") for the "
            "private/authorized build.\n"
        )
        return 2

    specs = _gather_target_specs(args)
    if not specs:
        sys.stderr.write("[x] no targets given. See --help.\n")
        return 2

    try:
        hosts = parse_targets(specs, max_hosts=args.max_hosts)
    except TargetError as exc:
        sys.stderr.write(f"[x] {exc}\n")
        return 2
    if not hosts:
        sys.stderr.write("[x] no hosts after expansion.\n")
        return 2

    det_names = ["nemesiis", "iis2bleed"] if args.cve == "all" else [args.cve]

    ports = None
    if args.ports:
        try:
            ports = [int(x) for x in args.ports.split(",") if x.strip()]
        except ValueError:
            sys.stderr.write("[x] --ports must be a comma-separated list of integers.\n")
            return 2

    opts: Dict[str, Any] = {
        "scheme": args.scheme, "ports": ports, "timeout": args.timeout,
        "connect_timeout": args.connect_timeout, "concurrency": args.concurrency,
        "insecure": args.insecure, "no_port_check": args.no_port_check,
        "winsxs": args.winsxs, "page": args.page, "max_candidates": args.max_candidates,
        "vehicle": args.vehicle, "shortname": args.shortname,
        "leak_sample": args.leak_sample, "show_all": args.show_all,
        "verbose": args.verbose, "no_progress": args.no_progress,
    }

    sys.stderr.write(f"[*] targets: {len(hosts)} host(s); CVEs: {', '.join(det_names)}\n")

    if args.dry_run:
        for h in hosts:
            sys.stdout.write(h + "\n")
        planned = sum(len(resolve_targets(n, opts)) for n in det_names) * len(hosts)
        sys.stderr.write(f"[*] dry-run: {planned} endpoint check(s) planned; no traffic sent.\n")
        return 0

    findings = run_scan(hosts, det_names, opts)

    if args.list:
        for ep in report.vulnerable_endpoints(findings):
            sys.stdout.write(ep + "\n")
    else:
        report.print_table(findings, sys.stdout, color=color, show_all=args.show_all)
        if args.exploit or args.verbose:
            _print_evidence(findings, color)
        report.print_vuln_summary(findings, sys.stdout, color=color)

    if args.output:
        fmt = args.format
        if not fmt:
            fmt = "csv" if args.output.lower().endswith(".csv") else "json"
        (report.write_csv if fmt == "csv" else report.write_json)(args.output, findings)
        sys.stderr.write(f"[*] wrote {fmt} results to {args.output}\n")

    return 1 if any(f.vulnerable for f in findings) else 0


def _print_evidence(findings: List[Finding], color: bool = True) -> None:
    vuln = [f for f in findings if f.vulnerable]
    if not vuln:
        return
    sys.stderr.write(report.paint("\n  === evidence ===\n", "white", "bold", enable=color))
    for f in vuln:
        sys.stderr.write(report.paint(f"  [{f.cve}] {f.endpoint}\n", "red", "bold", enable=color))
        for k, v in f.detail.items():
            sys.stderr.write("      " + report.paint(str(k), "cyan", enable=color) + f": {v}\n")


if __name__ == "__main__":
    raise SystemExit(main())
