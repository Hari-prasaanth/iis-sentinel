"""Command-line interface and scan orchestration for IIS-Sentinel."""
from __future__ import annotations

import argparse
import os
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Set, Tuple

from iis_sentinel import __version__, ingest, netutil, report
from iis_sentinel.detectors import DETECTORS
from iis_sentinel.detectors.base import Finding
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


def default_ports(det_names: List[str]) -> List[int]:
    """Ports to probe when the user gives no --ports."""
    if det_names == ["iis2bleed"]:
        return [443]
    return [80, 443]


def build_endpoints(hosts: List[str], det_names: List[str],
                    opts: Dict[str, Any]) -> Set[Tuple[str, int]]:
    ports = opts.get("ports") or default_ports(det_names)
    endpoints: Set[Tuple[str, int]] = set()
    for host in hosts:
        for port in ports:
            endpoints.add((host, port))
    for hp in opts.get("nmap_endpoints") or ():
        endpoints.add(hp)
    return endpoints


def _preflight_services(endpoints: Set[Tuple[str, int]],
                        opts: Dict[str, Any]) -> Dict[Tuple[str, int], str]:
    """Concurrently detect which endpoints speak HTTP or HTTPS (nmap-style),
    returning {(host, port): scheme}."""
    timeout = float(opts.get("connect_timeout", 3.0))
    conc = int(opts.get("concurrency", 50))
    services: Dict[Tuple[str, int], str] = {}
    total = len(endpoints)
    prog = report.Progress("preflight (service detect)", total,
                           enable=not opts.get("no_progress"))
    done = 0
    with ThreadPoolExecutor(max_workers=conc) as ex:
        futs = {ex.submit(netutil.detect_web, h, p, timeout): (h, p)
                for (h, p) in endpoints}
        for fut in as_completed(futs):
            done += 1
            hp = futs[fut]
            try:
                scheme = fut.result()
            except Exception:
                scheme = None
            if scheme:
                services[hp] = scheme
            prog.update(done, f"{len(services)} web")
    prog.finish(f"preflight: {len(services)} web service(s) of {total} endpoints "
                f"in {report.fmt_dur(prog.elapsed())}")
    return services


def run_scan(hosts: List[str], det_names: List[str], opts: Dict[str, Any]) -> List[Finding]:
    detectors = {name: DETECTORS[name]() for name in det_names}
    scheme_filter = opts.get("scheme", "both")
    endpoints = build_endpoints(hosts, det_names, opts)
    findings: List[Finding] = []

    if opts.get("no_port_check", False):
        # No detection: assume scheme by port number.
        services = {(h, p): ("http" if p in netutil._PLAINTEXT_HINT else "https")
                    for (h, p) in endpoints}
    else:
        services = _preflight_services(endpoints, opts)

    # Build tasks from detected services, honoring --scheme and detector support.
    tasks: List[Tuple[str, str, str, int]] = []
    for (host, port), scheme in services.items():
        if scheme_filter != "both" and scheme_filter != scheme:
            continue
        for name in det_names:
            if name == "iis2bleed" and scheme != "https":
                continue   # IIS2BLEED is HTTP/2-over-TLS only
            tasks.append((name, host, scheme, port))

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
    p.add_argument("--nmap", default=None, metavar="XML",
                   help="ingest open ports from an nmap XML report (nmap -oX); "
                        "each open port is then HTTP/HTTPS service-detected")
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
                     help="restrict to http or https services (default: both)")
    net.add_argument("-p", "--ports", default=None,
                     help="ports to probe: list/ranges/presets, e.g. 80,443,8443 or "
                          "8000-8100 or 'web' or 'all' (default: 80,443)")
    net.add_argument("--timeout", type=float, default=15.0,
                     help="per-request socket timeout in seconds (default: 15)")
    net.add_argument("--connect-timeout", type=float, default=3.0,
                     help="service-detect / connect timeout in seconds (default: 3)")
    net.add_argument("-c", "--concurrency", type=int, default=50,
                     help="concurrent workers (default: 50)")
    net.add_argument("--verify-tls", action="store_true",
                     help="verify TLS certificates (default: OFF — internal hosts "
                          "commonly use self-signed certs, which would otherwise be skipped)")
    net.add_argument("--insecure", action="store_true",
                     help="(deprecated; TLS verification is already off by default)")
    net.add_argument("--no-port-check", action="store_true",
                     help="skip service detection (assume scheme by port number)")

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

    det_names = ["nemesiis", "iis2bleed"] if args.cve == "all" else [args.cve]

    # Gather targets from positional/-t/-T and/or an nmap XML report.
    specs = _gather_target_specs(args)
    nmap_pairs: Set[Tuple[str, int]] = set()
    if args.nmap:
        try:
            nmap_pairs = ingest.parse_nmap_xml(args.nmap)
        except Exception as exc:
            sys.stderr.write(f"[x] could not parse nmap XML {args.nmap!r}: {exc}\n")
            return 2
    if not specs and not nmap_pairs:
        sys.stderr.write("[x] no targets given. See --help.\n")
        return 2

    hosts: List[str] = []
    if specs:
        try:
            hosts = parse_targets(specs, max_hosts=args.max_hosts)
        except TargetError as exc:
            sys.stderr.write(f"[x] {exc}\n")
            return 2
    if nmap_pairs:
        nmap_hosts, _ = ingest.hosts_and_endpoints(nmap_pairs)
        for h in nmap_hosts:
            if h not in hosts:
                hosts.append(h)
    if not hosts:
        sys.stderr.write("[x] no hosts after expansion.\n")
        return 2

    try:
        ports = netutil.parse_ports(args.ports)
    except ValueError:
        sys.stderr.write("[x] --ports must be ports, ranges, or 'web'/'all' "
                         "(e.g. 80,443,8000-8100).\n")
        return 2

    opts: Dict[str, Any] = {
        "scheme": args.scheme, "ports": ports, "timeout": args.timeout,
        "connect_timeout": args.connect_timeout, "concurrency": args.concurrency,
        "insecure": not args.verify_tls, "no_port_check": args.no_port_check,
        "winsxs": args.winsxs, "page": args.page, "max_candidates": args.max_candidates,
        "vehicle": args.vehicle, "shortname": args.shortname,
        "leak_sample": args.leak_sample, "show_all": args.show_all,
        "verbose": args.verbose, "no_progress": args.no_progress,
        "nmap_endpoints": nmap_pairs,
    }

    sys.stderr.write(f"[*] targets: {len(hosts)} host(s); CVEs: {', '.join(det_names)}"
                     + (f"; {len(nmap_pairs)} nmap port(s)" if nmap_pairs else "") + "\n")

    if args.dry_run:
        for h in hosts:
            sys.stdout.write(h + "\n")
        endpoints = build_endpoints(hosts, det_names, opts)
        sys.stderr.write(f"[*] dry-run: {len(endpoints)} endpoint(s) to probe; "
                         "no traffic sent.\n")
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
