import asyncio
import json
import sys
from unittest.mock import AsyncMock, Mock
from urllib.error import URLError

import pytest

from spidercob_sentinel import scanner
from spidercob_sentinel.cli import main
from spidercob_sentinel.models import Finding
from spidercob_sentinel.scan import scan_path


@pytest.fixture
def run_scan(monkeypatch, capsys):
    def run(path, *args):
        monkeypatch.setattr(sys, "argv", ["sentinel", "scan", str(path), *args])
        code = main()
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    return run


@pytest.mark.parametrize("format_args", [(), ("--json",)])
def test_missing_explicit_path(run_scan, tmp_path, format_args):
    missing = tmp_path / "missing.py"
    code, out, err = run_scan(missing, *format_args, "--fail-on-findings")
    assert code == 2
    assert not out
    assert f"Path not found: {missing}" in err


@pytest.mark.parametrize("limit", ["0", "-1"])
def test_invalid_max_files(run_scan, tmp_path, limit):
    code, out, err = run_scan(tmp_path, "--max-files", limit, "--json")
    assert code == 2
    assert not out
    assert "max_files must be >= 1" in err


def test_directory_truncation(run_scan, tmp_path):
    for name in ("first.txt", "second.txt"):
        (tmp_path / name).write_text("ordinary text")

    code, out, _ = run_scan(tmp_path, "--max-files", "1")
    assert code == 0
    assert "Scan incomplete" in out
    assert "Scan truncated" in out
    assert "No findings" not in out

    code, out, _ = run_scan(tmp_path, "--max-files", "1", "--json", "--fail-on-incomplete")
    assert code == 2
    assert json.loads(out) == {
        "total": 0, "findings": [], "files_scanned": 1,
        "truncated": True, "errors": [], "incomplete": True,
    }


@pytest.mark.parametrize("count", [0, 1])
def test_directory_at_or_below_cap_is_complete(run_scan, tmp_path, count):
    if count:
        (tmp_path / "scannable.txt").write_text("ordinary text")
    (tmp_path / "ignored.png").touch()
    oversized = tmp_path / "oversized.txt"
    with oversized.open("wb") as f:
        f.truncate(2_000_001)

    code, out, _ = run_scan(tmp_path, "--max-files", "1", "--json", "--fail-on-incomplete")
    assert code == 0
    assert json.loads(out) == {
        "total": 0, "findings": [], "files_scanned": count,
        "truncated": False, "errors": [], "incomplete": False,
    }
    code, out, _ = run_scan(tmp_path, "--max-files", "1", "--fail-on-incomplete")
    assert code == 0
    assert "No findings. ✅" in out


def assert_incomplete_report(run_scan, path, error):
    code, out, _ = run_scan(path)
    assert code == 0
    assert "Scan incomplete" in out
    assert error in out
    assert "No findings" not in out

    code, out, _ = run_scan(path, "--json", "--fail-on-incomplete")
    assert code == 2
    report = json.loads(out)
    assert report["incomplete"] is True
    assert report["truncated"] is False
    assert report["files_scanned"] == 1
    assert report["findings"] == []
    assert any(error in message for message in report["errors"])


def test_osv_network_error(run_scan, tmp_path, monkeypatch):
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("requests==2.32.4\n")
    monkeypatch.setattr("osv_scan._osv.urlopen", Mock(side_effect=URLError("proxy unreachable")))
    assert_incomplete_report(run_scan, manifest, "OSV.dev API unreachable: proxy unreachable")


def test_osv_unchecked_dependencies(run_scan, tmp_path, monkeypatch):
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("requests\n")
    urlopen = Mock(side_effect=AssertionError("unpinned dependency should not query OSV"))
    monkeypatch.setattr("osv_scan._osv.urlopen", urlopen)
    assert_incomplete_report(run_scan, manifest, "1 dependency was NOT checked")
    urlopen.assert_not_called()


@pytest.mark.parametrize(
    ("failure", "error"),
    [
        ("missing_rules", "No vendored Semgrep rules found"),
        ("missing_binary", "Could not run Semgrep"),
        ("timeout", "Semgrep timed out"),
        ("no_output", "Semgrep produced non-JSON output"),
        ("scanner_error", "Semgrep reported errors"),
    ],
)
def test_semgrep_errors(run_scan, tmp_path, monkeypatch, failure, error):
    code = tmp_path / "app.py"
    code.write_text("print('hello')\n")
    rules_dir = tmp_path / "rules"
    monkeypatch.setattr(scanner, "SEMGREP_RULES_DIR", str(rules_dir))
    if failure != "missing_rules":
        (rules_dir / "python").mkdir(parents=True)
    if failure == "missing_binary":
        monkeypatch.setattr(scanner, "SEMGREP_BIN", str(tmp_path / "missing-semgrep"))
    elif failure in ("timeout", "no_output", "scanner_error"):
        process = Mock(returncode=0)
        if failure == "timeout":
            process.communicate = AsyncMock(side_effect=asyncio.TimeoutError)
        elif failure == "no_output":
            process.communicate = AsyncMock(return_value=(b"", b"could not start"))
        else:
            process.communicate = AsyncMock(
                return_value=(b'{"results": [], "errors": [{"type": "Timeout"}]}', b"")
            )
        monkeypatch.setattr(scanner.asyncio, "create_subprocess_exec", AsyncMock(return_value=process))
    assert_incomplete_report(run_scan, code, error)


def test_semgrep_partial_parse_preserves_findings(run_scan, tmp_path, monkeypatch):
    source = tmp_path / "app.py"
    source.write_text("print('hello')\n")
    (tmp_path / "python").mkdir()
    monkeypatch.setattr(scanner, "SEMGREP_RULES_DIR", str(tmp_path))
    payload = {
        "results": [{"check_id": "test-rule", "start": {"line": 1}}],
        "errors": [{"type": ["PartialParsing", [{"start": {"line": 1}}]]}, {"type": []}, None],
    }
    process = Mock(returncode=0)
    process.communicate = AsyncMock(return_value=(json.dumps(payload).encode(), b""))
    monkeypatch.setattr(scanner.asyncio, "create_subprocess_exec", AsyncMock(return_value=process))

    code, out, _ = run_scan(source, "--json", "--fail-on-incomplete")
    assert code == 2
    report = json.loads(out)
    assert report["incomplete"] is True
    assert report["errors"] == [f"Semgrep reported errors scanning {source}: PartialParsing, unknown error"]
    assert [finding["check_id"] for finding in report["findings"]] == ["test-rule"]


@pytest.mark.parametrize(
    ("paths", "error"),
    [
        ({"scanned": [], "skipped": [{"path": "target.py", "reason": "exceeded_size_limit"}]},
         "exceeded_size_limit"),
        ({"scanned": ["target.py"], "skipped": [{"path": "target.py", "reason": "exceeded_size_limit"}]},
         "exceeded_size_limit"),
        ({"scanned": []}, "Semgrep skipped scanning"),
        ({"scanned": ["target.py"], "skipped": []}, None),
    ],
)
def test_semgrep_target_coverage(run_scan, tmp_path, monkeypatch, paths, error):
    source = tmp_path / "app.py"
    source.touch()
    (tmp_path / "python").mkdir()
    monkeypatch.setattr(scanner, "SEMGREP_RULES_DIR", str(tmp_path))
    payload = {"results": [], "errors": [], "paths": paths}
    process = Mock(returncode=0)
    process.communicate = AsyncMock(return_value=(json.dumps(payload).encode(), b""))
    monkeypatch.setattr(scanner.asyncio, "create_subprocess_exec", AsyncMock(return_value=process))

    if error:
        assert_incomplete_report(run_scan, source, error)
    else:
        code, out, _ = run_scan(source, "--json", "--fail-on-incomplete")
        assert code == 0
        report = json.loads(out)
        assert report["incomplete"] is False
        assert report["errors"] == []


def test_blocking_findings_take_precedence(run_scan, tmp_path, monkeypatch):
    (tmp_path / "one.txt").touch()
    (tmp_path / "two.txt").touch()
    finding = Finding(category="SECRET", type="Test finding", description="Test",
                      severity="HIGH", file="one.txt", remediation="Remove it")
    monkeypatch.setattr("spidercob_sentinel.scan.scan_secrets", Mock(return_value=[finding]))

    code, out, _ = run_scan(tmp_path, "--max-files", "1", "--fail-on-findings", "--fail-on-incomplete")
    assert code == 1
    assert "Test finding" in out
    assert "Scan incomplete" in out


async def test_file_read_error(tmp_path, monkeypatch):
    path = tmp_path / "unreadable.txt"
    path.touch()
    monkeypatch.setattr("spidercob_sentinel.scan.open", Mock(side_effect=PermissionError("permission denied")),
                        raising=False)
    report = await scan_path(str(path))
    assert report.incomplete
    assert "permission denied" in report.errors[0]
