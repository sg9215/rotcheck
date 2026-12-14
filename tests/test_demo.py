"""Demo and selfcheck integration tests (both fully offline; the demo
contacts only its own 127.0.0.1 fixture server)."""
import glob
import os
import tempfile

from rotcheck.demo import run_demo
from rotcheck.selfcheck import run as selfcheck_run


def test_selfcheck_all_pass():
    assert selfcheck_run() is True


def test_demo_runs_clean():
    assert run_demo() == 0


def test_demo_report_written():
    with tempfile.TemporaryDirectory() as out_dir:
        code = run_demo(out_dir=out_dir)
        assert code == 0
        path = os.path.join(out_dir, "rotcheck-demo-report.md")
        assert os.path.isfile(path)
        content = open(path, encoding="utf-8").read()
        assert content.startswith("# rotcheck report")
        assert "dead" in content
        assert "127.0.0.1" in content
        assert "relative-missing" in content
        assert "relative-ok" in content
        assert "ok-redirect" in content
        assert "rate-limited" in content


def test_demo_cleans_up_site():
    before = set(glob.glob("/tmp/rotcheck-demo-site-*"))
    run_demo()
    after = set(glob.glob("/tmp/rotcheck-demo-site-*"))
    assert before == after
