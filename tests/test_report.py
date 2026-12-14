"""Report tests: JSON schema, markdown/text rendering, escaping,
redaction, truncation, summary consistency."""
import json

from rotcheck.report import code_span, render_json, render_markdown, \
    render_text, sanitize
from rotcheck.scanner import Result, ScanReport


def make_report():
    results = [
        Result(url="https://a.example.dev/gone", verdict="dead-rotted",
               status=404, detail="HTTP 404 - archive snapshot exists",
               locations=[("docs/README.md", 12)],
               chain=["https://a.example.dev/gone"],
               archive={"available": True,
                        "snapshot_url": "https://web.archive.org/web/1/x",
                        "timestamp": "20250101"}),
        Result(url="https://b.example.dev/ok", verdict="ok", status=200,
               locations=[("docs/README.md", 30)],
               chain=["https://b.example.dev/ok"]),
        Result(url="https://example.com/fine", verdict="skipped-example",
               detail="documentation example host",
               locations=[("docs/README.md", 44)]),
    ]
    report = ScanReport(
        version="1.0.0", when_utc="2026-01-01T00:00:00Z",
        config={"paths": ["/tmp/site"], "fail_on": ["dead"]},
        stats={"files_scanned": 3, "unique_urls": 3, "urls_checked": 2,
               "skipped_oversize": [], "skipped_binary": [],
               "skipped_symlink": [], "elapsed_seconds": 1.0},
        results=results,
        summary={"counts": {"dead-rotted": 1, "ok": 1,
                            "skipped-example": 1},
                 "failing": 1, "fail_on": ["dead"], "exit_code": 1})
    return report


def test_json_schema():
    data = json.loads(render_json(make_report()))
    assert data["tool"] == "rotcheck"
    assert data["version"] == "1.0.0"
    for key in ("when_utc", "config", "stats", "summary", "results"):
        assert key in data
    r0 = data["results"][0]
    for key in ("url", "verdict", "status", "detail", "locations",
                "final_url", "chain", "content_type", "bytes_read",
                "attempts", "archive"):
        assert key in r0
    assert r0["locations"] == [{"file": "docs/README.md", "line": 12}]


def test_markdown_renders_sections():
    md = render_markdown(make_report())
    assert "# rotcheck report" in md
    assert "| dead-rotted | 1 |" in md
    assert "## Links needing attention" in md
    assert "archived copy" in md
    assert "docs/README.md" in md and ":12" in md


def test_markdown_no_attention_for_clean_report():
    clean = make_report()
    clean.results = [r for r in clean.results if r.verdict == "ok"]
    clean.summary["counts"] = {"ok": 1}
    clean.summary["failing"] = 0
    md = render_markdown(clean)
    assert "None. All checkable links were verified" in md


def test_sanitize_strips_control_and_ansi():
    assert sanitize("a\x01b\x1b[31mred\x1b[0m") == "ab[31mred[0m"


def test_sanitize_truncates():
    out = sanitize("x" * 500)
    assert len(out) <= 160 and out.endswith("…")


def test_code_span_neutralizes_backticks():
    assert code_span("has `backtick` inside") == "`has 'backtick' inside`"


def test_markdown_injection_is_neutralized():
    hostile = "https://a.example.dev/x `injected` | ](http://evil.example.dev)"
    r = Result(url=hostile, verdict="dead", status=404,
               locations=[("d.md", 1)])
    report = ScanReport(results=[r],
                        summary={"counts": {"dead": 1}, "failing": 1,
                                 "fail_on": ["dead"]},
                        stats={"files_scanned": 1, "unique_urls": 1,
                               "urls_checked": 1},
                        config={"fail_on": ["dead"]})
    md = render_markdown(report)
    assert "``" not in md                      # spans cannot be broken
    assert "http://evil.example.dev" in md     # but remains visible data
    assert md.count("|") >= 4                  # table intact


def test_credentials_redacted_in_reports():
    r = Result(url="https://user:secret@a.example.dev/x", verdict="dead",
               status=404, final_url="https://user:secret@a.example.dev/y",
               chain=["https://user:secret@a.example.dev/x"],
               locations=[("d.md", 1)])
    report = ScanReport(results=[r],
                        summary={"counts": {"dead": 1}, "failing": 1,
                                 "fail_on": ["dead"]},
                        stats={}, config={})
    rendered = render_json(report) + render_markdown(report) + \
        render_text(report)
    assert "secret" not in rendered
    assert "a.example.dev" in rendered


def test_text_report_summary_line():
    txt = render_text(make_report())
    assert "failing: 1 (fail_on: dead)" in txt
    assert "dead-rotted" in txt and "ok" in txt


def test_unknown_format_raises():
    try:
        render_text(make_report())
    except Exception:
        pass
    from rotcheck.report import render
    try:
        render(make_report(), "yaml")
        assert False, "should raise"
    except ValueError:
        pass
