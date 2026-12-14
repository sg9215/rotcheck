"""CLI tests - fully offline (example-host links are skipped, relative
links are checked on disk, file:// links are guard-blocked: none of
these touch the network)."""
import os
import subprocess
import sys

import pytest

from rotcheck.cli import main


@pytest.fixture
def docs_dir(tmp_path):
    doc = tmp_path / "docs"
    doc.mkdir()
    (doc / "README.md").write_text(
        "# docs\n\n"
        "- [example](https://example.com/policy)\n"
        "- [here](./guide.md)\n"
        "- [absent](./nope.md)\n"
        "- [fsys](file:///etc/passwd)\n"
        "- [mail](mailto:x@y.example.dev)\n")
    (doc / "guide.md").write_text("target\n")
    return doc


def test_missing_path_exit_2(capsys):
    assert main(["/nonexistent/path/xyz", "--format", "text"]) == 2
    err = capsys.readouterr().err
    assert "no such file" in err


def test_bad_config_exit_2(docs_dir):
    assert main([str(docs_dir), "--timeout", "0.5"]) == 2
    assert main([str(docs_dir), "--workers", "0"]) == 2
    assert main([str(docs_dir), "--max-urls", "99999"]) == 2
    assert main([str(docs_dir), "--max-bytes", "1"]) == 2


def test_clean_scan_exit_0(docs_dir, capsys):
    # example.com skipped; file:// guard-blocked; mailto skipped;
    # relative links NOT checked -> nothing in the fail set
    code = main([str(docs_dir)])
    assert code == 0
    out = capsys.readouterr().out
    assert "skipped-example" in out


def test_relative_missing_fails(docs_dir):
    code = main([str(docs_dir), "--check-relative"])
    assert code == 1


def test_out_file_and_quiet(docs_dir, tmp_path):
    out_file = tmp_path / "report.md"
    code = main([str(docs_dir), "--format", "markdown",
                 "--out", str(out_file), "--quiet"])
    assert code == 0
    content = out_file.read_text(encoding="utf-8")
    assert content.startswith("# rotcheck report")
    assert "rotcheck" in content


def test_out_rejects_directory(docs_dir, tmp_path):
    assert main([str(docs_dir), "--out", str(tmp_path)]) == 2


def test_fail_on_none(docs_dir):
    assert main([str(docs_dir), "--check-relative",
                 "--fail-on", "none"]) == 0


def test_fail_on_override(docs_dir):
    # only network errors fail; relative-missing then does not fail
    assert main([str(docs_dir), "--check-relative",
                 "--fail-on", "network-error,dns-error"]) == 0


def test_json_format(docs_dir, capsys):
    import json
    code = main([str(docs_dir), "--format", "json"])
    out = capsys.readouterr().out
    data = json.loads(out)
    assert data["tool"] == "rotcheck"
    assert code == 0


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert "rotcheck" in capsys.readouterr().out


def test_module_invocation(docs_dir):
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    result = subprocess.run(
        [sys.executable, "-m", "rotcheck", str(docs_dir),
         "--format", "text"],
        cwd=repo_root, capture_output=True, text=True, timeout=120)
    assert result.returncode == 0
    assert "rotcheck" in result.stdout


def test_scripts_wrapper(docs_dir):
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    wrapper = os.path.join(repo_root, "scripts", "rotcheck.py")
    result = subprocess.run(
        [sys.executable, wrapper, str(docs_dir), "--quiet"],
        cwd=repo_root, capture_output=True, text=True, timeout=120)
    assert result.returncode == 0
