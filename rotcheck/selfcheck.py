"""Offline self-check: verify the engine's core invariants without any
network access. Designed to be run by CI and by agents before trusting
a rotcheck installation. Never touches the network (fake transports and
a fake DNS resolver only) and never reads or writes outside this process.
"""
from __future__ import annotations

import sys

from .extract import extract_paths
from .fetch import FetchConfig, follow
from .guard import check_url
from .report import render_json, render_markdown, render_text
from .scanner import ScanConfig, run_scan
from .triage import parse_wayback_payload

FAKE_PUBLIC_IP = "1.2.3.4"


def fake_resolver(host, port=None, proto=None):
    """Offline resolver: numeric IPs resolve normally (no network);
    named hosts map to a public-looking address."""
    import socket
    import ipaddress
    try:
        ipaddress.ip_address(host)
        return socket.getaddrinfo(host, port, proto=proto or 6)
    except ValueError:
        pass
    return [(socket.AF_INET, socket.SOCK_STREAM, proto or 6, "",
             (FAKE_PUBLIC_IP, port or 0))]


class _FakeOnce:
    def __init__(self, plan):
        self.plan = plan

    def __call__(self, url, method, cfg):
        action = self.plan.get(url)
        if action is None:
            raise AssertionError("unexpected URL: %s" % url)
        if "error" in action:
            from .fetch import TransportError
            raise TransportError(action["error"], "selfcheck")
        if "redirect" in action:
            from .fetch import RedirectSignal
            raise RedirectSignal(action["redirect"], action.get("status", 301))
        from .fetch import OnceResult
        return OnceResult(action["status"], "text/html", 10, False)


def _write_temp(tmpdir, name, text):
    import os
    path = os.path.join(tmpdir, name)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path


def _extract_finds(text, url):
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        path = _write_temp(tmp, "doc.md", text)
        result = extract_paths([path])
        return any(f.url == url for f in result.findings)


def run() -> bool:
    checks = []

    def check(name, ok):
        checks.append((name, ok))

    # 1. extraction: links found, code skipped, injection inert
    check("extract: inline link found",
          _extract_finds("see [docs](https://docs.example.dev/guide).",
                         "https://docs.example.dev/guide"))
    check("extract: fenced code skipped",
          not _extract_finds("```\nhttps://inside-code.example.dev/x\n```",
                             "https://inside-code.example.dev/x"))
    # injection: '](' without an opening bracket must not forge a markdown
    # link; the bare URL is still extracted as plain DATA for the guard
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        path = _write_temp(
            tmp, "doc.md", "safe ](https://evil.example.dev/x) text")
        result = extract_paths([path])
        urls = {f.url: f.kind for f in result.findings}
        check("extract: injection cannot forge a markdown link",
              urls.get("https://evil.example.dev/x") == "http"
              and len(urls) == 1)

    # 2. guard: private space blocked by default, scheme allowlist
    check("guard: loopback blocked",
          not check_url("http://127.0.0.1:8080/x").ok)
    check("guard: metadata endpoint blocked",
          not check_url("http://169.254.169.254/latest/meta-data/").ok)
    check("guard: file scheme blocked",
          not check_url("file:///etc/passwd").ok)

    # 3. fetch: status mapping and guard on redirect (fake resolver)
    outcome = follow("https://public.example.dev/a", "HEAD",
                     FetchConfig(resolver=fake_resolver),
                     _FakeOnce({"https://public.example.dev/a":
                                {"status": 404}}))
    check("fetch: 404 surfaces as dead status", outcome.status == 404)
    outcome = follow("https://public.example.dev/r", "HEAD",
                     FetchConfig(resolver=fake_resolver),
                     _FakeOnce({"https://public.example.dev/r":
                                {"redirect": "http://127.0.0.1:9/x",
                                 "status": 302}}))
    check("fetch: redirect to loopback blocked", outcome.error ==
          "blocked-loopback")

    # 4. triage: archive payload parsing
    snap = parse_wayback_payload(
        b'{"archived_snapshots":{"closest":{"available":true,'
        b'"url":"https://web.archive.org/web/1/https://x","timestamp":"1"}}}')
    check("triage: snapshot parsed", snap.status == "available")
    empty = parse_wayback_payload(b'{"archived_snapshots":{}}')
    check("triage: empty parsed", empty.status == "empty")

    # 5. scanner end-to-end on a temp fixture (fake transport only)
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        _write_temp(tmp, "doc.md",
                    "a [x](https://public.example.dev/ok) "
                    "b [y](https://public.example.dev/gone) "
                    "c [z](https://example.com/fine)")
        cfg = ScanConfig(triage=False, workers=1, retry=0, backoff=0,
                         once=_FakeOnce({
                             "https://public.example.dev/ok": {"status": 200},
                             "https://public.example.dev/gone":
                                 {"status": 404}}),
                         resolver=fake_resolver,
                         budget_seconds=30)
        report = run_scan([tmp], cfg)
        verdicts = {r.url: r.verdict for r in report.results}
        check("scanner: 200 -> ok",
              verdicts.get("https://public.example.dev/ok") == "ok")
        check("scanner: 404 -> dead",
              verdicts.get("https://public.example.dev/gone") == "dead")
        check("scanner: example.com skipped",
              "https://example.com/fine" in verdicts and
              verdicts["https://example.com/fine"].startswith("skipped"))
        check("scanner: exit code reflects failures",
              report.exit_code == 1)

    # 6. report safety: escaping and redaction
    report_json = render_json(report)
    check("report: JSON renders", isinstance(report_json, str)
          and '"verdict"' in report_json)
    md = render_markdown(report)
    check("report: markdown escapes pipes/backticks",
          "| Verdict |" in md and "``" not in md)
    txt = render_text(report)
    check("report: text renders", "failing:" in txt)

    # 7. credential redaction
    from .fetch import _redact
    check("redact: userinfo dropped",
          "secret" not in _redact("https://user:secret@example.com/x"))

    ok = all(ok for _, ok in checks)
    for name, ok in checks:
        print("%s %s" % ("PASS" if ok else "FAIL", name))
    print("selfcheck: %d/%d checks passed" % (
        sum(1 for _, ok in checks if ok), len(checks)))
    return ok


def main() -> int:
    return 0 if run() else 1


if __name__ == "__main__":
    sys.exit(main())
