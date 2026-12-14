"""Scan orchestration: files -> findings -> verdicts -> report data.

Read-only by construction: the scanner only reads the files it was
given, makes outbound HTTP requests only through the guarded fetch
layer, and writes nothing unless the caller asks for a report file.

Verdicts (see references/verdict-codes.md for the full taxonomy):
  ok, ok-redirect            live, evidence = HTTP status
  dead, dead-rotted, dead-unarchived, dead-triage-unavailable
  rate-limited               429/503 after retries - retest later, not dead
  network-error, dns-error
  blocked-scheme, blocked-loopback, blocked-private, blocked-link-local,
  blocked-reserved, blocked-host, blocked-port, blocked-url-malformed
  skipped-example, skipped-other, skipped-relative, skipped-budget
  relative-ok, relative-missing, relative-escape   (with --check-relative)

Default failing verdicts (exit code 1): dead*, network-error, dns-error,
and relative-missing when --check-relative is on.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import os
import time
from urllib.parse import urlsplit

from . import __version__
from .extract import extract_paths
from .fetch import FetchConfig, FetchOutcome, follow, real_once
from .triage import wayback_lookup

EXAMPLE_HOSTS = ("example.com", "example.org", "example.net", "www.example.com",
                 "www.example.org", "www.example.net")
EXAMPLE_SUFFIXES = (".example", ".invalid", ".test", ".localhost")

OTHER_BLOCKED_SCHEMES = {"file", "ftp", "ftps", "gopher", "ws", "wss",
                         "data", "javascript", "vbscript"}

HEAD_METHOD_FALLBACK_STATUSES = {405, 501}

DEFAULT_FAIL_ON = {"dead", "dead-rotted", "dead-unarchived",
                   "dead-triage-unavailable", "network-error", "dns-error"}


@dataclass
class ScanConfig:
    timeout: float = 10.0
    max_redirects: int = 5
    max_bytes: int = 2 * 1024 * 1024
    max_urls: int = 500
    max_file_bytes: int = 5 * 1024 * 1024
    workers: int = 4
    retry: int = 1
    backoff: float = 0.5
    allow_loopback: bool = False
    allow_private: bool = False
    check_relative: bool = False
    triage: bool = True
    skip_examples: bool = True
    budget_seconds: float = 300.0
    fail_on: frozenset = frozenset(DEFAULT_FAIL_ON)
    once: object = None           # injected transport for tests; default real
    archive_once: object = None   # injected transport for triage tests
    resolver: object = None       # injected DNS resolver for offline tests


@dataclass
class Result:
    url: str
    verdict: str
    status: int | None = None
    detail: str | None = None
    locations: list = field(default_factory=list)   # [(file, line)]
    final_url: str | None = None
    chain: list = field(default_factory=list)
    content_type: str | None = None
    bytes_read: int = 0
    attempts: int = 0
    archive: dict | None = None


@dataclass
class ScanReport:
    version: str = __version__
    when_utc: str = ""
    config: dict = field(default_factory=dict)
    stats: dict = field(default_factory=dict)
    results: list = field(default_factory=list)
    summary: dict = field(default_factory=dict)

    @property
    def failing_count(self) -> int:
        return self.summary.get("failing", 0)

    @property
    def exit_code(self) -> int:
        return 1 if self.failing_count else 0


def _example_host(url: str) -> bool:
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return False
    if host in EXAMPLE_HOSTS or host.endswith(EXAMPLE_SUFFIXES):
        return True
    return host == "localhost" or host.endswith(".localhost")


def _safe_relative(file_path: str, target: str, roots: list) -> tuple:
    """Resolve a relative link target; refuse paths leaving the scanned
    roots (path-traversal guard). Returns (verdict, detail)."""
    base = os.path.dirname(file_path) or "."
    candidate = os.path.normpath(os.path.join(base, target))
    real_candidate = os.path.realpath(candidate)
    inside = False
    for root in roots:
        real_root = os.path.realpath(root)
        if real_candidate == real_root or real_candidate.startswith(
                real_root + os.sep):
            inside = True
            break
    if not inside:
        return ("relative-escape",
                "resolves outside the scanned roots; not read")
    if os.path.isfile(real_candidate):
        return ("relative-ok", None)
    return ("relative-missing", "target file not found")


def _scan_roots(paths) -> list:
    roots = []
    for p in paths:
        ap = os.path.abspath(p)
        roots.append(ap if os.path.isdir(ap) else
                     os.path.dirname(ap) or os.path.abspath("."))
    return roots


def _verdict_from_outcome(url: str, oc: FetchOutcome, cfg: ScanConfig,
                          attempts: int) -> Result:
    result = Result(url=url, verdict="dead", status=oc.status,
                    final_url=oc.final_url, chain=list(oc.chain),
                    content_type=oc.content_type, bytes_read=oc.bytes_read,
                    attempts=attempts)
    if oc.error:
        if oc.error == "dns":
            result.verdict = "dns-error"
        elif oc.error.startswith("blocked-"):
            result.verdict = oc.error
        elif oc.error in ("redirect-loop", "too-many-redirects",
                          "redirect-no-location"):
            result.verdict = "dead"
            result.detail = oc.error
        elif oc.error == "http":
            result.verdict = "network-error"
        else:
            result.verdict = "network-error"
            result.detail = oc.error_detail or oc.error
        return result
    cls = _status_class(oc.status)
    if cls == "ok":
        result.verdict = "ok-redirect" if len(oc.chain) > 1 else "ok"
    elif cls == "transient":
        result.verdict = "rate-limited"
        result.detail = "HTTP %d after %d attempt(s) - retest later" % (
            oc.status, attempts)
    else:
        result.verdict = "dead"
        result.detail = "HTTP %s" % oc.status
    return result


def _status_class(status):
    if status is None:
        return "error"
    if 200 <= status < 300:
        return "ok"
    if status in (429, 503):
        return "transient"
    if 400 <= status < 600:
        return "dead"
    return "error"


def _check_url(url: str, cfg: ScanConfig) -> Result:
    """Fetch one unique URL: HEAD first, GET fallback on 405/501,
    bounded retries on transient failures."""
    once = cfg.once or real_once
    fetch_cfg = FetchConfig(timeout=cfg.timeout,
                            max_redirects=cfg.max_redirects,
                            max_bytes=cfg.max_bytes,
                            allow_loopback=cfg.allow_loopback,
                            allow_private=cfg.allow_private,
                            resolver=cfg.resolver)
    # attempt budget: 1 + retry per method, plus one spare attempt for
    # the HEAD -> GET fallback (servers rejecting HEAD with 405/501)
    total_attempts = 1 + max(0, cfg.retry)
    oc: FetchOutcome | None = None
    attempts = 0
    method = "HEAD"
    for attempt in range(1, total_attempts + 2):
        attempts = attempt
        oc = follow(url, method, fetch_cfg, once)
        if method == "HEAD" and oc.status in HEAD_METHOD_FALLBACK_STATUSES:
            method = "GET"          # server rejects HEAD; ask with GET
            continue
        cls = _status_class(oc.status) if not oc.error else "error"
        transient = (oc.error in {"timeout", "refused", "reset", "conn",
                                  "proxy"} or cls == "transient")
        if transient and attempt < total_attempts:
            if cfg.backoff:
                time.sleep(cfg.backoff)
            continue
        break
    result = _verdict_from_outcome(url, oc, cfg, attempts)
    return result


def _triage_result(url: str, base: Result, cfg: ScanConfig) -> Result:
    tri_cfg = FetchConfig(timeout=cfg.timeout, max_bytes=64 * 1024,
                          resolver=cfg.resolver)
    tri = wayback_lookup(url, tri_cfg, once=cfg.archive_once or cfg.once)
    if tri.status == "available":
        base.verdict = "dead-rotted"
        base.archive = {"available": True,
                        "snapshot_url": tri.snapshot_url,
                        "timestamp": tri.timestamp}
        base.detail = (base.detail or "") + \
            " - archive snapshot exists; suggest the archived copy"
    elif tri.status == "empty":
        base.verdict = "dead-unarchived"
        base.archive = {"available": False}
        base.detail = (base.detail or "") + \
            " - no Wayback Machine snapshot; consistent with a hallucinated" \
            " or never-indexed URL (not proof)"
    else:
        base.verdict = "dead-triage-unavailable"
        base.archive = {"available": None, "error": tri.error}
        base.detail = (base.detail or "") + \
            " - triage unavailable (%s)" % (tri.error or "unknown")
    return base


def run_scan(paths, cfg: ScanConfig) -> ScanReport:
    started = time.time()
    deadline = time.monotonic() + max(1.0, cfg.budget_seconds)
    extract = extract_paths(paths, cfg.max_file_bytes)
    roots = _scan_roots(paths)

    http_findings = [f for f in extract.findings if f.kind == "http"]
    relative_findings = [f for f in extract.findings if f.kind == "relative"]
    other_findings = [f for f in extract.findings
                      if f.kind in ("other", "anchor", "protocol-relative")]

    results: list = []
    unique_urls = []
    seen = set()
    for f in http_findings:
        if f.url not in seen:
            seen.add(f.url)
            unique_urls.append(f.url)

    # work queue honouring max_urls and the wall-clock budget
    checked, budgeted = [], []
    for url in unique_urls:
        (checked if len(checked) < cfg.max_urls else budgeted).append(url)

    def worker(url: str):
        if time.monotonic() >= deadline:
            return Result(url=url, verdict="skipped-budget",
                          detail="run budget exhausted")
        if cfg.skip_examples and _example_host(url):
            return Result(url=url, verdict="skipped-example",
                          detail="documentation example host")
        result = _check_url(url, cfg)
        if result.verdict == "dead" and cfg.triage:
            result = _triage_result(url, result, cfg)
        return result

    if checked:
        if cfg.workers > 1:
            with ThreadPoolExecutor(max_workers=cfg.workers) as pool:
                results.extend(pool.map(worker, checked))
        else:
            results.extend(worker(u) for u in checked)
    for url in budgeted:
        results.append(Result(url=url, verdict="skipped-budget",
                              detail="exceeded --max-urls (%d)" % cfg.max_urls))

    locs_by_url = {}
    for f in extract.findings:
        locs_by_url.setdefault((f.kind, f.url), []).extend(
            (loc.file, loc.line) for loc in f.locations)

    for result in results:
        result.locations = sorted(
            locs_by_url.get(("http", result.url), []))

    # other-scheme findings
    for f in other_findings:
        if f.kind != "other":
            continue
        scheme = ""
        try:
            scheme = (urlsplit(f.url).scheme or "").lower()
        except ValueError:
            pass
        if scheme in OTHER_BLOCKED_SCHEMES:
            verdict = "blocked-scheme"
            detail = "scheme %r is never fetched" % scheme
        else:
            verdict = "skipped-other"
            detail = "non-web target (%s)" % (scheme or "no scheme")
        results.append(Result(url=f.url, verdict=verdict, detail=detail,
                              locations=sorted(
                                  [(loc.file, loc.line)
                                   for loc in f.locations])))

    # relative links
    for f in relative_findings:
        if not cfg.check_relative:
            results.append(Result(url=f.url, verdict="skipped-relative",
                                  detail="enable --check-relative to verify",
                                  locations=sorted(
                                      [(loc.file, loc.line)
                                       for loc in f.locations])))
            continue
        first = f.locations[0] if f.locations else None
        verdict, detail = _safe_relative(first.file, f.url, roots) \
            if first else ("relative-missing", "no location")
        results.append(Result(url=f.url, verdict=verdict, detail=detail,
                              locations=sorted(
                                  [(loc.file, loc.line)
                                   for loc in f.locations])))

    order = {"dead-rotted": 0, "dead-unarchived": 1, "dead": 2,
             "dead-triage-unavailable": 3, "rate-limited": 4,
             "network-error": 5, "dns-error": 6, "relative-escape": 7,
             "relative-missing": 8, "skipped-budget": 9}
    results.sort(key=lambda r: (order.get(r.verdict, 20), r.url))

    counts: dict = {}
    for r in results:
        counts[r.verdict] = counts.get(r.verdict, 0) + 1
    fail_on = set(cfg.fail_on)
    failing = sum(counts.get(v, 0) for v in fail_on)

    report = ScanReport(
        when_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        config={"paths": [os.path.abspath(p) for p in paths],
                "timeout": cfg.timeout, "max_redirects": cfg.max_redirects,
                "max_bytes": cfg.max_bytes, "max_urls": cfg.max_urls,
                "workers": cfg.workers, "retry": cfg.retry,
                "triage": cfg.triage, "check_relative": cfg.check_relative,
                "allow_loopback": cfg.allow_loopback,
                "allow_private": cfg.allow_private,
                "fail_on": sorted(fail_on)},
        stats={"files_scanned": extract.files_scanned,
               "skipped_oversize": extract.skipped_oversize,
               "skipped_binary": extract.skipped_binary,
               "skipped_symlink": extract.skipped_symlink,
               "unique_urls": len(unique_urls),
               "urls_checked": len(checked),
               "elapsed_seconds": round(time.time() - started, 2)},
        results=results,
        summary={"counts": counts, "failing": failing,
                 "fail_on": sorted(fail_on), "exit_code":
                 1 if failing else 0})
    return report
