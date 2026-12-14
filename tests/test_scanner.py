"""Scanner tests: end-to-end verdicts with the fake transport,
triage integration, budgets, relative-link checks, determinism,
HEAD->GET fallback and retries."""
import json

from rotcheck.scanner import ScanConfig, _example_host, run_scan


def make_site(tmp_path, text=""):
    doc = tmp_path / "doc.md"
    doc.write_text(text or (
        "ok [a](https://a.example.dev/ok)\n"
        "gone [b](https://a.example.dev/gone)\n"
        "busy [c](https://a.example.dev/busy)\n"
        "example [d](https://example.com/fine)\n"
        "other [e](mailto:x@y.example.dev)\n"
        "fsys [f](file:///etc/passwd)\n"))
    return tmp_path


def base_cfg(**kw):
    defaults = dict(triage=True, workers=1, retry=0, backoff=0,
                    budget_seconds=60)
    defaults.update(kw)
    return ScanConfig(**defaults)


PLAN = {
    "https://a.example.dev/ok": {"status": 200},
    "https://a.example.dev/gone": {"status": 404},
    "https://a.example.dev/busy": {"status": 429},
}


def test_verdict_end_to_end(tmp_path, fake_once, fake_resolver_fx):
    site = make_site(tmp_path)
    report = run_scan([site], base_cfg(once=fake_once(PLAN),
                                       resolver=fake_resolver_fx,
                                       triage=False))
    verdicts = {r.url: r.verdict for r in report.results}
    assert verdicts["https://a.example.dev/ok"] == "ok"
    assert verdicts["https://a.example.dev/gone"] == "dead"
    assert verdicts["https://a.example.dev/busy"] == "rate-limited"
    assert verdicts["https://example.com/fine"] == "skipped-example"
    assert verdicts["mailto:x@y.example.dev"] == "skipped-other"
    assert verdicts["file:///etc/passwd"] == "blocked-scheme"


def test_exit_code_and_failing(tmp_path, fake_once, fake_resolver_fx):
    site = make_site(tmp_path)
    report = run_scan([site], base_cfg(once=fake_once(PLAN),
                                       resolver=fake_resolver_fx))
    assert report.exit_code == 1
    assert report.summary["failing"] >= 1
    assert "dead" in report.summary["fail_on"]


def test_fail_on_none_never_fails(tmp_path, fake_once, fake_resolver_fx):
    site = make_site(tmp_path)
    report = run_scan([site], base_cfg(once=fake_once(PLAN),
                                       resolver=fake_resolver_fx,
                                       fail_on=frozenset()))
    assert report.exit_code == 0


def test_dns_error_verdict(tmp_path, fake_once, fake_resolver_fx):
    site = tmp_path / "doc.md"
    site.write_text("[x](https://dns.example.dev/broken)")
    plan = {"https://dns.example.dev/broken": {"error": "dns"}}
    report = run_scan([site], base_cfg(once=fake_once(plan),
                                       resolver=fake_resolver_fx))
    assert report.results[0].verdict == "dns-error"
    assert report.exit_code == 1


def test_network_error_verdict(tmp_path, fake_once, fake_resolver_fx):
    site = tmp_path / "doc.md"
    site.write_text("[x](https://net.example.dev/broken)")
    plan = {"https://net.example.dev/broken": {"error": "refused"}}
    report = run_scan([site], base_cfg(once=fake_once(plan),
                                       resolver=fake_resolver_fx))
    assert report.results[0].verdict == "network-error"


def test_triage_off_dead_stays_dead(tmp_path, fake_once, fake_resolver_fx):
    site = tmp_path / "doc.md"
    site.write_text("[x](https://a.example.dev/gone)")
    report = run_scan([site], base_cfg(once=fake_once(PLAN),
                                       resolver=fake_resolver_fx,
                                       triage=False))
    assert report.results[0].verdict == "dead"
    assert report.results[0].archive is None


def test_triage_rotted(tmp_path, fake_once, fake_resolver_fx):
    site = tmp_path / "doc.md"
    site.write_text("[x](https://a.example.dev/gone)")
    api = "https://archive.org/wayback/available?url=" \
          "https%3A%2F%2Fa.example.dev%2Fgone"
    archive_plan = {api: {"status": 200, "body": json.dumps({
        "archived_snapshots": {"closest": {
            "available": True,
            "url": "https://web.archive.org/web/1/https://a.example.dev/gone",
            "timestamp": "20250101000000"}}}).encode()}}
    report = run_scan([site], base_cfg(
        once=fake_once({**PLAN, "https://a.example.dev/gone":
                        {"status": 404}}),
        archive_once=fake_once(archive_plan),
        resolver=fake_resolver_fx))
    r = report.results[0]
    assert r.verdict == "dead-rotted"
    assert r.archive["available"] is True
    assert r.archive["snapshot_url"].startswith("https://web.archive.org/")


def test_triage_unarchived(tmp_path, fake_once, fake_resolver_fx):
    site = tmp_path / "doc.md"
    site.write_text("[x](https://a.example.dev/gone)")
    api = "https://archive.org/wayback/available?url=" \
          "https%3A%2F%2Fa.example.dev%2Fgone"
    archive_plan = {api: {"status": 200,
                          "body": b'{"archived_snapshots":{}}'}}
    report = run_scan([site], base_cfg(
        once=fake_once({**PLAN, "https://a.example.dev/gone":
                        {"status": 404}}),
        archive_once=fake_once(archive_plan),
        resolver=fake_resolver_fx))
    assert report.results[0].verdict == "dead-unarchived"


def test_triage_unavailable(tmp_path, fake_once, fake_resolver_fx):
    site = tmp_path / "doc.md"
    site.write_text("[x](https://a.example.dev/gone)")
    report = run_scan([site], base_cfg(
        once=fake_once({**PLAN, "https://a.example.dev/gone":
                        {"status": 404}}),
        archive_once=fake_once({}),           # archive API unreachable
        resolver=fake_resolver_fx))
    assert report.results[0].verdict == "dead-triage-unavailable"


def test_max_urls_budget(tmp_path, fake_once, fake_resolver_fx):
    lines = ["[a%d](https://a.example.dev/%d)" % (i, i)
             for i in range(10)]
    site = tmp_path / "doc.md"
    site.write_text("\n".join(lines))
    plan = {"https://a.example.dev/%d" % i: {"status": 200}
            for i in range(10)}
    report = run_scan([site], base_cfg(once=fake_once(plan),
                                       resolver=fake_resolver_fx,
                                       max_urls=3))
    verdicts = [r.verdict for r in report.results]
    assert verdicts.count("skipped-budget") == 7
    assert verdicts.count("ok") == 3


def test_time_budget(tmp_path, fake_once, fake_resolver_fx):
    lines = ["[a%d](https://a.example.dev/%d)" % (i, i)
             for i in range(50)]
    site = tmp_path / "doc.md"
    site.write_text("\n".join(lines))
    plan = {"https://a.example.dev/%d" % i: {"status": 200}
            for i in range(50)}
    report = run_scan([site], base_cfg(once=fake_once(plan),
                                       resolver=fake_resolver_fx,
                                       budget_seconds=0.001))
    assert all(r.verdict in ("ok", "skipped-budget")
               for r in report.results)


def test_relative_checks(tmp_path, fake_once, fake_resolver_fx):
    (tmp_path / "guide.md").write_text("target\n")
    site = tmp_path / "doc.md"
    site.write_text("[here](./guide.md)\n[absent](./nope.md)\n"
                    "[out](../../../etc/passwd)")
    report = run_scan([site], base_cfg(once=fake_once(PLAN),
                                       resolver=fake_resolver_fx,
                                       check_relative=True))
    verdicts = {r.url: r.verdict for r in report.results}
    assert verdicts["./guide.md"] == "relative-ok"
    assert verdicts["./nope.md"] == "relative-missing"
    assert verdicts["../../../etc/passwd"] == "relative-escape"


def test_relative_skipped_by_default(tmp_path, fake_once,
                                     fake_resolver_fx):
    site = tmp_path / "doc.md"
    site.write_text("[here](./guide.md)")
    report = run_scan([site], base_cfg(once=fake_once(PLAN),
                                       resolver=fake_resolver_fx))
    assert report.results[0].verdict == "skipped-relative"


def test_relative_missing_fails_when_checking(tmp_path, fake_once,
                                              fake_resolver_fx):
    from rotcheck.scanner import DEFAULT_FAIL_ON
    site = tmp_path / "doc.md"
    site.write_text("[absent](./nope.md)")
    report = run_scan([site], base_cfg(
        once=fake_once(PLAN), resolver=fake_resolver_fx,
        check_relative=True,
        fail_on=frozenset(set(DEFAULT_FAIL_ON) | {"relative-missing"})))
    assert report.exit_code == 1
    assert "relative-missing" in report.summary["fail_on"]


def test_head_to_get_fallback(tmp_path, fake_once, fake_resolver_fx):
    site = tmp_path / "doc.md"
    site.write_text("[x](https://a.example.dev/method)")
    transport = fake_once({"https://a.example.dev/method": {
        "by_method": {"HEAD": {"status": 405}, "GET": {"status": 200}}}})
    report = run_scan([site], base_cfg(once=transport,
                                       resolver=fake_resolver_fx))
    r = report.results[0]
    assert r.verdict == "ok"
    assert r.attempts == 2
    assert transport.calls == [("https://a.example.dev/method", "HEAD"),
                               ("https://a.example.dev/method", "GET")]


def test_retry_on_transient(tmp_path, fake_once, fake_resolver_fx):
    site = tmp_path / "doc.md"
    site.write_text("[x](https://a.example.dev/flaky)")

    class Flaky:
        def __init__(self):
            self.calls = []

        def __call__(self, url, method, cfg):
            self.calls.append(method)
            if len(self.calls) == 1:
                from rotcheck.fetch import TransportError
                raise TransportError("timeout", "first try fails")
            return fake_once({url: {"status": 200}})(url, method, cfg)

    flaky = Flaky()
    report = run_scan([site], base_cfg(once=flaky, retry=1,
                                       resolver=fake_resolver_fx))
    assert report.results[0].verdict == "ok"
    assert report.results[0].attempts == 2


def test_dedupe_single_fetch(tmp_path, fake_once, fake_resolver_fx):
    site = tmp_path / "doc.md"
    site.write_text("[a](https://a.example.dev/ok)\n"
                    "[b](https://a.example.dev/ok)\n"
                    "[c](https://a.example.dev/ok)")
    transport = fake_once(PLAN)
    report = run_scan([site], base_cfg(once=transport,
                                       resolver=fake_resolver_fx))
    assert transport.calls == [("https://a.example.dev/ok", "HEAD")]
    assert len(report.results) == 1
    assert len(report.results[0].locations) == 3


def test_workers_consistent(tmp_path, fake_once, fake_resolver_fx):
    site = make_site(tmp_path)
    one = run_scan([site], base_cfg(once=fake_once(PLAN),
                                    resolver=fake_resolver_fx,
                                    workers=1))
    four = run_scan([site], base_cfg(once=fake_once(PLAN),
                                     resolver=fake_resolver_fx,
                                     workers=4))
    one_v = {r.url: r.verdict for r in one.results}
    four_v = {r.url: r.verdict for r in four.results}
    assert one_v == four_v
    assert [r.url for r in one.results] == [r.url for r in four.results]


def test_scan_makes_no_writes(tmp_path, fake_once, fake_resolver_fx):
    site = make_site(tmp_path)
    before = sorted(p.name for p in tmp_path.iterdir())
    run_scan([site], base_cfg(once=fake_once(PLAN),
                              resolver=fake_resolver_fx))
    after = sorted(p.name for p in tmp_path.iterdir())
    assert before == after


def test_idempotent_report(tmp_path, fake_once, fake_resolver_fx):
    site = make_site(tmp_path)
    cfg = base_cfg(once=fake_once(PLAN), resolver=fake_resolver_fx)
    from rotcheck.report import render_json
    a = render_json(run_scan([site], cfg))
    b = render_json(run_scan([site], base_cfg(once=fake_once(PLAN),
                                              resolver=fake_resolver_fx)))
    ja, jb = json.loads(a), json.loads(b)
    ja["when_utc"] = jb["when_utc"] = ""
    ja["stats"]["elapsed_seconds"] = jb["stats"]["elapsed_seconds"] = 0
    assert ja == jb


def test_example_host_detection():
    assert _example_host("https://example.com/x")
    assert _example_host("https://www.example.org/y")
    assert _example_host("https://sub.example.invalid/z")
    assert _example_host("https://api.localhost/v1")
    assert _example_host("https://localhost:8080/")
    assert not _example_host("https://example.com.evil.dev/x")
    assert not _example_host("https://myexample.com/x")
    assert not _example_host("https://notexample.org/x")


def test_ok_redirect_verdict(tmp_path, fake_once, fake_resolver_fx):
    site = tmp_path / "doc.md"
    site.write_text("[x](https://a.example.dev/1)")
    plan = {
        "https://a.example.dev/1": {"redirect": "/2", "status": 302},
        "https://a.example.dev/2": {"status": 200},
    }
    report = run_scan([site], base_cfg(once=fake_once(plan),
                                       resolver=fake_resolver_fx))
    assert report.results[0].verdict == "ok-redirect"
    assert report.results[0].final_url == "https://a.example.dev/2"
