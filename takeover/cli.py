"""takeover command-line interface."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

from . import __version__
from .detect import evaluate
from .resolver import resolve

SEVERITY_ORDER = ["high", "medium", "info"]
VERDICT_COLOR = {"vulnerable": "\033[1;31m", "potential": "\033[33m",
                 "dangling": "\033[33m", "clean": "\033[32m", "error": "\033[90m"}
BOLD, DIM, RESET = "\033[1m", "\033[90m", "\033[0m"


def read_hosts(args) -> list[str]:
    hosts = list(args.hosts)
    if args.list:
        with open(args.list, encoding="utf-8") as fh:
            hosts += [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
    if not hosts and not sys.stdin.isatty():
        hosts += [ln.strip() for ln in sys.stdin if ln.strip()]
    # de-dup, preserve order
    seen, out = set(), []
    for h in hosts:
        if h not in seen:
            seen.add(h)
            out.append(h)
    return out


def render_line(res, color):
    def paint(t, c):
        return f"{c}{t}{RESET}" if color else t

    label = paint(res.verdict.upper(), VERDICT_COLOR.get(res.verdict, ""))
    svc = f" [{res.service}]" if res.service else ""
    line = [f"{label:10} {res.host}{svc}"]
    if res.cname_chain:
        line.append(paint(f"           CNAME: {' -> '.join(res.cname_chain)}", DIM))
    if res.detail:
        line.append(paint(f"           {res.detail}", DIM))
    if res.recommendation:
        line.append(f"           -> {res.recommendation}")
    return "\n".join(line)


def build_parser():
    p = argparse.ArgumentParser(
        prog="takeover",
        description="Detect subdomain-takeover risk: a DNS record pointing at an unclaimed "
                    "third-party service (GitHub Pages, S3, Heroku, Azure, and more).",
        epilog="Only check domains you own or are explicitly authorised to test. takeover makes "
               "DNS lookups and one HTTP GET per host. A 'vulnerable' result is a lead to "
               "confirm by hand, not proof.",
    )
    p.add_argument("hosts", nargs="*", help="hostnames, e.g. blog.example.com (or pipe/--list)")
    p.add_argument("-l", "--list", metavar="FILE", help="file of hostnames, one per line")
    p.add_argument("--delay", type=float, default=0.2, help="seconds between hosts (default 0.2)")
    p.add_argument("--only-risky", action="store_true",
                   help="only print vulnerable/potential/dangling results")
    p.add_argument("-f", "--format", choices=("text", "json"), default="text")
    p.add_argument("--timeout", type=float, default=12.0)
    p.add_argument("-k", "--insecure", action="store_true")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--fail-on-risky", action="store_true",
                   help="exit 2 if any host is vulnerable or potential")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


RISKY = {"vulnerable", "potential", "dangling"}


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    hosts = read_hosts(args)
    if not hosts:
        parser.error("give at least one hostname (argument, --list FILE, or stdin)")

    color = (not args.no_color and args.format == "text" and sys.stdout.isatty()
             and "NO_COLOR" not in os.environ)
    if color and os.name == "nt":
        os.system("")

    results = []
    for i, host in enumerate(hosts):
        if i:
            time.sleep(args.delay)
        results.append(evaluate(resolve(host, args.timeout, args.insecure)))

    shown = [r for r in results if not args.only_risky or r.verdict in RISKY]
    if args.format == "json":
        print(json.dumps([{
            "host": r.host, "verdict": r.verdict, "service": r.service,
            "severity": r.severity, "detail": r.detail, "cname_chain": r.cname_chain,
            "recommendation": r.recommendation,
        } for r in shown], indent=2, ensure_ascii=False))
    else:
        if not shown:
            print("No risky subdomains found." if args.only_risky else "No results.")
        else:
            print("\n".join(render_line(r, color) for r in shown))

    if args.fail_on_risky and any(r.verdict in ("vulnerable", "potential") for r in results):
        return 2
    return 0
