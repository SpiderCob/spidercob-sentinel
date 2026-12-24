import os

import pytest

from spidercob_sentinel.autofix import apply_fixes
from spidercob_sentinel.scanner import ReachabilityAnalyzer, _finding_type_from_cwe, scan_code_file

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


def test_reachability_decorated_function_is_entry_point():
    import ast
    tree = ast.parse(
        "@app.route('/x')\n"
        "def handler():\n"
        "    pass\n"
        "def helper():\n"
        "    pass\n"
    )
    analyzer = ReachabilityAnalyzer()
    analyzer.visit(tree)
    assert "handler" in analyzer.entry_point_functions
    assert "helper" not in analyzer.entry_point_functions
    assert "helper" not in analyzer.called_functions


def test_finding_type_from_cwe_parenthetical():
    assert _finding_type_from_cwe({"cwe": "CWE-89: Improper Neutralization ('SQL Injection')"}) == "SQL Injection"


def test_finding_type_from_cwe_no_parenthetical():
    assert _finding_type_from_cwe({"cwe": "CWE-287: Improper Authentication"}) == "Improper Authentication"


def test_finding_type_from_cwe_missing():
    assert _finding_type_from_cwe({}) == "Static Analysis Finding"


@pytest.mark.asyncio
async def test_autofix_after_non_ascii_text(monkeypatch):
    content = "# é\nold()\n"

    async def run_semgrep(*args, **kwargs):
        return [{"start": {"line": 2, "offset": 5}, "end": {"offset": 10}, "extra": {"fix": "new()"}}]

    monkeypatch.setattr("spidercob_sentinel.scanner._run_semgrep", run_semgrep)
    findings = await scan_code_file("example.py", content)

    assert apply_fixes(content, findings) == "# é\nnew()\n"


@pytest.mark.asyncio
async def test_multiple_autofixes_with_multibyte_text(monkeypatch):
    content = "# 界\nold()\n# 🙂\nold('🙂')"

    async def run_semgrep(*args, **kwargs):
        return [
            {"start": {"line": 2, "offset": 6}, "end": {"offset": 11}, "extra": {"fix": "longer()"}},
            {"start": {"line": 4, "offset": 19}, "end": {"offset": 30}, "extra": {"fix": "new()"}},
        ]

    monkeypatch.setattr("spidercob_sentinel.scanner._run_semgrep", run_semgrep)
    findings = await scan_code_file("example.py", content)

    assert [(f.start_offset, f.end_offset) for f in findings] == [(4, 9), (14, 22)]
    assert apply_fixes(content, findings) == "# 界\nlonger()\n# 🙂\nnew()"


@pytest.mark.parametrize(
    ("start", "end", "expected_offsets"),
    [
        (None, 10, (None, 9)),
        (-1, 10, (None, 9)),
        (5, 12, (4, None)),
        (3, 10, (None, 9)),
        (0, 3, (0, None)),
        ("5", 10, (None, 9)),
        (10, 5, (9, 4)),
    ],
)
@pytest.mark.asyncio
async def test_autofix_skips_invalid_semgrep_offsets(monkeypatch, start, end, expected_offsets):
    content = "# é\nold()\n"

    async def run_semgrep(*args, **kwargs):
        return [{"start": {"line": 2, "offset": start}, "end": {"offset": end}, "extra": {"fix": "new()"}}]

    monkeypatch.setattr("spidercob_sentinel.scanner._run_semgrep", run_semgrep)
    findings = await scan_code_file("example.py", content)

    assert [(f.start_offset, f.end_offset) for f in findings] == [expected_offsets]
    assert apply_fixes(content, findings) == content


@pytest.mark.skipif(not os.environ.get("SENTINEL_TEST_WITH_SEMGREP"), reason="requires semgrep binary + vendored rules; set SENTINEL_TEST_WITH_SEMGREP=1 to run")
@pytest.mark.asyncio
async def test_scan_code_file_detects_sql_injection_and_marks_dead_code():
    path = os.path.join(FIXTURES, "vulnerable_view.py")
    findings = await scan_code_file(path)

    assert any(f.severity == "HIGH" and "SQL" in f.type for f in findings), findings
    assert any(f.severity == "Unreachable" for f in findings), "dead helper should be demoted"
    reachable_sql = [f for f in findings if f.severity == "HIGH"]
    assert all(f.remediation and "parameteris" in f.remediation.lower() for f in reachable_sql)


@pytest.mark.skipif(not os.environ.get("SENTINEL_TEST_WITH_SEMGREP"), reason="requires semgrep binary + vendored rules")
@pytest.mark.asyncio
async def test_semgrep_fix_snippet_captured_for_rule_with_fix():
    path = os.path.join(FIXTURES, "jwt_unsafe.py")
    findings = await scan_code_file(path)
    assert any(f.fix_snippet for f in findings), "unverified-jwt-decode rule ships a fix: — should be captured"
