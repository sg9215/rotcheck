"""Report rendering: JSON, Markdown and plain text.

Output-safety rules (untrusted URL content must never become an attack
surface downstream):
- credentials in URLs are redacted before any rendering;
- control characters and ANSI escapes are stripped;
- markdown rendering removes backticks from URLs so code spans cannot
  be broken out of, and escapes pipes inside tables;
- long URLs are truncated for display; the JSON report keeps the full
  (redacted) URL for tooling.
"""
from __future__ import annotations

import json
import re

from .fetch import _redact

CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
MAX_DISPLAY_URL = 160

_VERDICT_NOTES = {
    "ok": "live HTTP response (2xx)",
    "ok-redirect": "live after redirect (2xx at final hop)",
    "dead": "live HTTP response says this URL is not retrievable",
    "dead-rotted": "live response + Wayback Machine snapshot exists",
    "dead-unarchived": "live response + no Wayback Machine snapshot",
    "dead-triage-unavailable": "live response; archive lookup failed",
    "rate-limited": "server returned 429/503 - not classified as dead",
    "network-error": "connection-level failure, evidence in detail",
    "dns-error": "hostname did not resolve",
    "blocked-scheme": "guard: scheme not allowed (config-driven)",
    "blocked-loopback": "guard: loopback address (config-driven)",
    "blocked-private": "guard: private address (config-driven)",
    "blocked-link-local": "guard: link-local address (config-driven)",
    "blocked-reserved": "guard: reserved address (config-driven)",
    "blocked-host": "guard: invalid host (config-driven)",
    "blocked-port": "guard: invalid port (config-driven)",
    "blocked-url-malformed": "guard: URL did not parse (config-driven)",
    "skipped-example": "config-driven skip (documentation host)",
    "skipped-other": "config-driven skip (non-web target)",
    "skipped-relative": "config-driven skip",
    "skipped-budget": "not checked: URL or time budget exhausted",
    "relative-ok": "offline file-existence check",
    "relative-missing": "offline file-existence check",
    "relative-escape": "guard: target leaves the scanned roots",
}


def sanitize(value: str, limit: int = MAX_DISPLAY_URL) -> str:
    text = CONTROL_RE.sub("", str(value))
    if len(text) > limit:
        text = text[:limit - 1] + "…"
    return text


def code_span(value: str, limit: int = MAX_DISPLAY_URL) -> str:
    """Safe markdown code-span rendering of untrusted text. Backticks
    cannot be broken out of and pipes are escaped for table cells."""
    return "`%s`" % (sanitize(value, limit)
                     .replace("`", "'").replace("\n", " ")
                     .replace("|", "\\|"))


def result_to_dict(r) -> dict:
    return {
        "url": _redact(r.url),
        "verdict": r.verdict,
        "status": r.status,
        "detail": sanitize(r.detail or "", 400) if r.detail else None,
        "locations": [{"file": f, "line": ln} for f, ln in r.locations],
        "final_url": _redact(r.final_url) if r.final_url else None,
        "chain": [_redact(u) for u in r.chain],
        "content_type": r.content_type,
        "bytes_read": r.bytes_read,
        "attempts": r.attempts,
        "archive": r.archive,
    }

def report_to_dict(report) -> dict:
    return {
        "tool": "rotcheck",
        "version": report.version,
        "when_utc": report.when_utc,
        "config": report.config,
        "stats": report.stats,
        "summary": report.summary,
        "results": [result_to_dict(r) for r in report.results],
    }


def render_json(report) -> str:
    return json.dumps(report_to_dict(report), indent=2, sort_keys=False)


def render_markdown(report) -> str:
    lines = [
        "# rotcheck report",
        "",
        "Tool version: %s · Run: %s" % (sanitize(report.version, 40),
                                        sanitize(report.when_utc, 40)),
        "",
        "Every verdict below states its evidence kind: **live** verdicts "
        "come from actual HTTP responses fetched this run; **config-driven** "
        "verdicts come from guard/skip rules and involve no fetch; "
        "**offline** verdicts come from local file-existence checks only.",
        "",
        "## Summary",
        "",
        "| Verdict | Count | Evidence kind |",
        "|---|---|---|",
    ]
    counts = report.summary.get("counts", {})
    for verdict in sorted(counts):
        note = _VERDICT_NOTES.get(verdict, "")
        lines.append("| %s | %d | %s |" % (verdict, counts[verdict],
                                           sanitize(note, 80)))
    if not counts:
        lines.append("| (no URLs found) | 0 | - |")
    lines += [
        "",
        "Failing verdicts: %s · Failing links: %d · Files scanned: %d · "
        "Unique URLs: %d" % (
            ", ".join(report.summary.get("fail_on", [])) or "-",
            report.summary.get("failing", 0),
            report.stats.get("files_scanned", 0),
            report.stats.get("unique_urls", 0)),
        "",
    ]
    problems = [r for r in report.results if not r.verdict.startswith(
        ("ok", "skipped"))]
    if problems:
        lines += ["## Links needing attention", ""]
        for r in problems:
            lines.append("- %s → **%s**%s%s" % (
                code_span(_redact(r.url)), r.verdict,
                " · HTTP %s" % r.status if r.status else "",
                " · " + code_span(r.detail, 200) if r.detail else ""))
            for f, ln in r.locations[:5]:
                lines.append("  - %s:%d" % (code_span(f, 200), ln))
            if r.archive and r.archive.get("available") and \
                    r.archive.get("snapshot_url"):
                lines.append("  - archived copy: %s" %
                             code_span(_redact(r.archive["snapshot_url"]),
                                       250))
    else:
        lines += ["## Links needing attention", "",
                  "None. All checkable links were verified live or are "
                  "explicitly config-driven skips."]
    if report.stats.get("skipped_oversize") or \
            report.stats.get("skipped_binary") or \
            report.stats.get("skipped_symlink"):
        lines += ["", "## Files not scanned", ""]
        for f in report.stats.get("skipped_oversize", []):
            lines.append("- oversize: %s" % code_span(f, 200))
        for f in report.stats.get("skipped_binary", []):
            lines.append("- binary: %s" % code_span(f, 200))
        for f in report.stats.get("skipped_symlink", []):
            lines.append("- symlink: %s" % code_span(f, 200))
    return "\n".join(lines) + "\n"


def render_text(report) -> str:
    lines = [
        "rotcheck %s - %s" % (report.version, report.when_utc),
        "files scanned: %d | unique urls: %d | checked: %d" % (
            report.stats.get("files_scanned", 0),
            report.stats.get("unique_urls", 0),
            report.stats.get("urls_checked", 0)),
        "-" * 64,
    ]
    for r in report.results:
        status = "HTTP %s" % r.status if r.status else ""
        lines.append("%-28s %-12s %s" % (r.verdict, status,
                                         sanitize(_redact(r.url), 110)))
    lines.append("-" * 64)
    lines.append("failing: %d (fail_on: %s)" % (
        report.summary.get("failing", 0),
        ", ".join(report.summary.get("fail_on", [])) or "-"))
    return "\n".join(lines) + "\n"


def render(report, fmt: str) -> str:
    if fmt == "json":
        return render_json(report)
    if fmt == "markdown":
        return render_markdown(report)
    if fmt == "text":
        return render_text(report)
    raise ValueError("unknown format: %r" % fmt)
