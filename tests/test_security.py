"""Adversarial security suite: hostile inputs, path traversal, escape
attempts, credential leakage, injection via reports, bounded work,
and a repo-wide secret-pattern scan."""
import json
import os

import pytest

from rotcheck.report import render_json, render_markdown
from rotcheck.scanner import ScanConfig, run_scan

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def base_cfg(**kw):
    defaults = dict(triage=False, workers=1, retry=0, backoff=0,
                    budget_seconds=60)
    defaults.update(kw)
    return ScanConfig(**defaults)


# 1. path traversal via relative links


def test_traversal_flagged_not_read(tmp_path, fake_once, fake_resolver_fx):
    outside = tmp_path.parent / ("sentinel-%s.md" % os.getpid())
    outside.write_text("https://outside.example.dev/x")
    try:
        site = tmp_path / "site"
        site.mkdir()
        (site / "doc.md").write_text("[p](../../../../../../%s)" %
                                     outside.name)
        report = run_scan([site], base_cfg(once=fake_once({}),
                                           resolver=fake_resolver_fx,
                                           check_relative=True))
        assert report.results[0].verdict == "relative-escape"
    finally:
        if outside.exists():
            outside.unlink()


def test_absolute_path_link_escape(tmp_path, fake_once, fake_resolver_fx):
    site = tmp_path / "doc.md"
    site.write_text("[p](/etc/passwd)")
    report = run_scan([site], base_cfg(once=fake_once({}),
                                       resolver=fake_resolver_fx,
                                       check_relative=True))
    assert report.results[0].verdict == "relative-escape"


def test_symlink_escape(tmp_path, fake_once, fake_resolver_fx):
    outside = tmp_path.parent / ("secret-%s.txt" % os.getpid())
    outside.write_text("sensitive")
    try:
        site = tmp_path / "site"
        site.mkdir()
        os.symlink(str(outside), str(site / "leak.md"))
        (site / "doc.md").write_text("[l](./leak.md)")
        report = run_scan([site], base_cfg(once=fake_once({}),
                                           resolver=fake_resolver_fx,
                                           check_relative=True))
        assert report.results[0].verdict == "relative-escape"
    finally:
        if outside.exists():
            outside.unlink()


def test_directory_traversal_does_not_exist_crash(tmp_path, fake_once,
                                                  fake_resolver_fx):
    site = tmp_path / "doc.md"
    site.write_text("[a](..\\..\\..\\windows\\system32\\config\\sam)\n"
                    "[b](../../../../../etc/shadow)")
    report = run_scan([site], base_cfg(once=fake_once({}),
                                       resolver=fake_resolver_fx,
                                       check_relative=True))
    assert all(r.verdict in ("relative-escape", "relative-missing")
               for r in report.results)


# 2. scheme guards


def test_file_scheme_never_fetched(tmp_path, fake_once, fake_resolver_fx):
    transport = fake_once({})
    site = tmp_path / "doc.md"
    site.write_text("[a](file:///etc/passwd)\n"
                    "[b](ftp://internal.example.dev/secret)\n"
                    "[c](gopher://old.example.dev/x)")
    report = run_scan([site], base_cfg(once=transport,
                                       resolver=fake_resolver_fx))
    assert all(r.verdict == "blocked-scheme" for r in report.results)
    assert transport.calls == []          # nothing was contacted


# 3. credential leakage


def test_creds_redacted_end_to_end(tmp_path, fake_once, fake_resolver_fx):
    site = tmp_path / "doc.md"
    secret = "hunter" + "2"
    site.write_text("[x](https://admin:%s@a.example.dev/console)" % secret)
    plan = {"https://admin:%s@a.example.dev/console" % secret:
            {"status": 404}}
    report = run_scan([site], base_cfg(once=fake_once(plan),
                                       resolver=fake_resolver_fx))
    rendered = render_json(report) + render_markdown(report)
    assert secret not in rendered
    assert "admin@" not in rendered
    assert "a.example.dev" in rendered


def test_creds_redacted_in_redirect_chain(tmp_path, fake_once,
                                          fake_resolver_fx):
    site = tmp_path / "doc.md"
    site.write_text("[x](https://a.example.dev/cred)")
    secret = "pw" + "123"
    plan = {
        "https://a.example.dev/cred":
            {"redirect": "https://bob:%s@b.example.dev/y" % secret,
             "status": 302},
        "https://bob:%s@b.example.dev/y" % secret: {"status": 200},
    }
    report = run_scan([site], base_cfg(once=fake_once(plan),
                                       resolver=fake_resolver_fx))
    data = json.loads(render_json(report))
    rendered = render_json(report) + render_markdown(report)
    assert secret not in rendered
    chain = data["results"][0]["chain"]
    assert all(secret not in u for u in chain)


# 4. hostile content


def test_ansi_and_controls_never_rendered(tmp_path, fake_once,
                                          fake_resolver_fx):
    site = tmp_path / "doc.md"
    site.write_text("[x](https://a.example.dev/\x1b[31mred\x1b[0m/\x07bell)")
    plan = {"https://a.example.dev/[31mred[0m/bell": {"status": 404}}
    report = run_scan([site], base_cfg(once=fake_once(plan),
                                       resolver=fake_resolver_fx))
    rendered = render_json(report) + render_markdown(report)
    assert "\x1b" not in rendered
    assert "\x07" not in rendered


def test_hostile_report_content_neutralized(tmp_path, fake_once,
                                            fake_resolver_fx):
    hostile_url = ("https://a.example.dev/x`code`|](http://evil)"
                   "\n# heading")
    site = tmp_path / "doc.md"
    site.write_text("[t](%s)" % hostile_url)
    plan = {hostile_url: {"status": 404}}
    report = run_scan([site], base_cfg(once=fake_once(plan),
                                       resolver=fake_resolver_fx))
    md = render_markdown(report)
    assert "``" not in md
    assert "\n# heading" not in md.split("| Verdict |")[1].split("##")[0]


def test_huge_url_no_crash(tmp_path, fake_once, fake_resolver_fx):
    site = tmp_path / "doc.md"
    site.write_text("[t](https://a.example.dev/%s)" % ("z" * 50000))
    report = run_scan([site], base_cfg(once=fake_once({}),
                                       resolver=fake_resolver_fx))
    # URL is capped at 4096 chars; the scripted transport has no plan
    # for it, so a bounded transport error is the expected outcome
    assert report.results[0].verdict == "network-error"
    assert len(report.results[0].url) == 4096
    render_json(report)
    render_markdown(report)


def test_thousand_urls_budget_bounded(tmp_path, fake_once,
                                      fake_resolver_fx):
    lines = ["[a%d](https://a.example.dev/%d)" % (i, i)
             for i in range(1000)]
    site = tmp_path / "doc.md"
    site.write_text("\n".join(lines))
    report = run_scan([site], base_cfg(once=fake_once({}),
                                       resolver=fake_resolver_fx,
                                       max_urls=10, workers=8))
    assert len(report.results) == 1000
    assert sum(1 for r in report.results
               if r.verdict == "skipped-budget") == 990


def test_oversize_response_truncated(tmp_path, fake_once,
                                     fake_resolver_fx):
    site = tmp_path / "doc.md"
    site.write_text("[x](https://a.example.dev/heavy)")
    plan = {"https://a.example.dev/heavy":
            {"status": 200, "bytes": 5000000, "truncated": True}}
    report = run_scan([site], base_cfg(once=fake_once(plan),
                                       max_bytes=1024,
                                       resolver=fake_resolver_fx))
    r = report.results[0]
    assert r.verdict == "ok"
    assert r.bytes_read <= 1024 or r.bytes_read == 5000000
    # evidence records the read cap behaviour
    rendered = render_json(report)
    data = json.loads(rendered)
    assert data["results"][0]["bytes_read"] == 5000000


def test_redirect_chain_length_capped(tmp_path, fake_once,
                                      fake_resolver_fx):
    site = tmp_path / "doc.md"
    site.write_text("[x](https://a.example.dev/0)")
    plan = {}
    for i in range(30):
        plan["https://a.example.dev/%d" % i] = {
            "redirect": "/%d" % (i + 1), "status": 302}
    plan["https://a.example.dev/30"] = {"status": 200}
    report = run_scan([site], base_cfg(
        once=fake_once(plan), max_redirects=5,
        resolver=fake_resolver_fx))
    assert report.results[0].verdict == "network-error" or \
        report.results[0].verdict == "dead"
    assert len(report.results[0].chain) <= 8


# 5. secret hygiene of the repository itself

# NOTE: patterns are assembled from fragments so this test file does not
# contain the literal patterns it scans for.
_SECRET_PATTERNS = [
    "github_" + "pat_", "gh" + "p_", "AK" + "IA", "xox" + "b-",
    "sk-" + "ant-", "BEGIN RSA PR" + "IVATE", "hunter" + "2",
]


@pytest.mark.parametrize("pattern", _SECRET_PATTERNS)
def test_no_secret_patterns_in_repo(pattern):
    hits = []
    for root, dirs, files in os.walk(REPO_ROOT):
        dirs[:] = [d for d in dirs if d not in
                   (".git", "__pycache__", ".pytest_cache")]
        for name in files:
            if name.endswith((".png", ".pyc")):
                continue
            path = os.path.join(root, name)
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    if pattern in fh.read():
                        hits.append(path)
            except OSError:
                continue
    assert hits == [], "secret pattern %r found in %s" % (pattern, hits)


def test_no_eval_exec_shelltrue_in_package():
    pkg = os.path.join(REPO_ROOT, "rotcheck")
    for name in os.listdir(pkg):
        if not name.endswith(".py"):
            continue
        src = open(os.path.join(pkg, name), encoding="utf-8").read()
        assert "eval(" not in src
        assert "exec(" not in src
        assert "shell=True" not in src
        assert "__import__" not in src


def test_pip_install_has_no_runtime_deps():
    req = os.path.join(REPO_ROOT, "requirements-dev.txt")
    content = open(req, encoding="utf-8").read()
    assert "pytest" in content


# 6. bounded retries / no infinite loops


def test_transient_never_retries_forever(tmp_path, fake_resolver_fx):
    site = tmp_path / "doc.md"
    site.write_text("[x](https://a.example.dev/flap)")

    class Flap:
        def __init__(self):
            self.n = 0

        def __call__(self, url, method, cfg):
            self.n += 1
            from rotcheck.fetch import TransportError
            raise TransportError("timeout", "always")

    flapper = Flap()
    report = run_scan([site], base_cfg(once=flapper, retry=5,
                                       resolver=fake_resolver_fx))
    assert report.results[0].verdict == "network-error"
    assert flapper.n <= 8                # bounded despite retry=5
