"""Command-line interface.

Exit codes:
  0 - clean (no verdicts in the fail set)
  1 - at least one failing verdict (default: dead*, network-error, dns-error;
      plus relative-missing when --check-relative is on)
  2 - usage / configuration error
  3 - internal error

Read-only unless --out is given; --out writes exactly one report file.
"""
from __future__ import annotations

import argparse
import os
import sys

from . import __version__
from .report import render
from .scanner import DEFAULT_FAIL_ON, ScanConfig, run_scan


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="rotcheck",
        description="Link-rot triage for AI agents: verify every http(s) "
                    "link in Markdown/HTML/text files, classify dead links "
                    "(rotted vs likely hallucinated), SSRF-safe by default.")
    p.add_argument("paths", nargs="+",
                   help="files or directories to scan")
    p.add_argument("--format", choices=("text", "markdown", "json"),
                   default="text", help="report format (default: text)")
    p.add_argument("--out", metavar="FILE", default=None,
                   help="also write the report to FILE")
    p.add_argument("--fail-on", metavar="VERDICTS", default=None,
                   help="comma-separated verdict list that fails the run "
                        "(default: %s; 'none' never fails)" %
                        ",".join(sorted(DEFAULT_FAIL_ON)))
    p.add_argument("--timeout", type=float, default=10.0,
                   help="per-request timeout seconds (default 10)")
    p.add_argument("--max-redirects", type=int, default=5)
    p.add_argument("--max-bytes", type=int, default=2 * 1024 * 1024,
                   help="response read cap in bytes (default 2MiB)")
    p.add_argument("--max-urls", type=int, default=500,
                   help="unique URL cap per run (default 500)")
    p.add_argument("--max-file-bytes", type=int, default=5 * 1024 * 1024)
    p.add_argument("--workers", type=int, default=4,
                   help="concurrent fetches (1 = deterministic)")
    p.add_argument("--retry", type=int, default=1,
                   help="retries for transient failures (default 1)")
    p.add_argument("--backoff", type=float, default=0.5)
    p.add_argument("--no-triage", action="store_true",
                   help="skip Wayback Machine triage of dead links")
    p.add_argument("--no-skip-examples", action="store_true",
                   help="also check example.com/.invalid/localhost hosts")
    p.add_argument("--check-relative", action="store_true",
                   help="verify relative links exist on disk (offline)")
    p.add_argument("--allow-loopback", action="store_true",
                   help="DEV/TESTS ONLY: permit fetching 127.0.0.0/8, ::1")
    p.add_argument("--allow-private", action="store_true",
                   help="DEV/TESTS ONLY: permit private/link-local ranges")
    p.add_argument("--budget", type=float, default=300.0,
                   help="wall-clock budget seconds (default 300)")
    p.add_argument("--quiet", action="store_true",
                   help="report goes to --out only")
    p.add_argument("--version", action="version",
                   version="rotcheck %s" % __version__)
    return p


def config_from_args(args) -> tuple:
    errors = []
    if args.timeout < 1 or args.timeout > 60:
        errors.append("--timeout must be 1..60")
    if args.workers < 1 or args.workers > 32:
        errors.append("--workers must be 1..32")
    if args.max_redirects < 0 or args.max_redirects > 20:
        errors.append("--max-redirects must be 0..20")
    if args.max_urls < 1 or args.max_urls > 5000:
        errors.append("--max-urls must be 1..5000")
    if args.max_bytes < 1024 or args.max_bytes > 16 * 1024 * 1024:
        errors.append("--max-bytes must be 1KiB..16MiB")
    if args.max_file_bytes < 1024 or args.max_file_bytes > 64 * 1024 * 1024:
        errors.append("--max-file-bytes must be 1KiB..64MiB")
    if args.retry < 0 or args.retry > 5:
        errors.append("--retry must be 0..5")
    if args.backoff < 0 or args.backoff > 30:
        errors.append("--backoff must be 0..30")
    if args.budget < 1 or args.budget > 3600:
        errors.append("--budget must be 1..3600")
    fail_on = frozenset(DEFAULT_FAIL_ON)
    if args.fail_on:
        parts = {s.strip() for s in args.fail_on.split(",") if s.strip()}
        if parts == {"none"}:
            fail_on = frozenset()
        else:
            fail_on = frozenset(parts)
    elif args.check_relative:
        fail_on = frozenset(set(DEFAULT_FAIL_ON) | {"relative-missing"})
    if errors:
        return None, errors
    cfg = ScanConfig(
        timeout=args.timeout, max_redirects=args.max_redirects,
        max_bytes=args.max_bytes, max_urls=args.max_urls,
        max_file_bytes=args.max_file_bytes, workers=args.workers,
        retry=args.retry, backoff=args.backoff,
        allow_loopback=args.allow_loopback, allow_private=args.allow_private,
        check_relative=args.check_relative, triage=not args.no_triage,
        skip_examples=not args.no_skip_examples,
        budget_seconds=args.budget, fail_on=fail_on)
    return cfg, []


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cfg, errors = config_from_args(args)
    if errors:
        for e in errors:
            sys.stderr.write("rotcheck: %s\n" % e)
        return 2
    for path in args.paths:
        if not os.path.exists(path):
            sys.stderr.write("rotcheck: no such file or directory: %s\n" % path)
            return 2
    if args.out and os.path.isdir(args.out):
        sys.stderr.write("rotcheck: --out must be a file path\n")
        return 2
    try:
        report = run_scan(args.paths, cfg)
    except Exception as exc:                                  # noqa: BLE001
        sys.stderr.write("rotcheck: internal error: %s: %s\n" % (
            type(exc).__name__, str(exc)[:200]))
        return 3
    text = render(report, args.format)
    if args.out:
        try:
            with open(args.out, "w", encoding="utf-8") as fh:
                fh.write(text)
        except OSError as exc:
            sys.stderr.write("rotcheck: cannot write %s: %s\n" %
                             (args.out, str(exc)[:120]))
            return 2
    if not args.quiet:
        sys.stdout.write(text)
    return report.exit_code


if __name__ == "__main__":
    sys.exit(main())
