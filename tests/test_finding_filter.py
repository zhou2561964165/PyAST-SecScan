"""结果筛选与源码上下文读取测试（Model 层，不依赖界面）。"""
from __future__ import annotations

from pathlib import Path

from pyast_secscan.models.entities import Finding, Severity, count_by_severity
from pyast_secscan.models.finding_filter import filter_findings, read_source_context


def _finding(rule_id: str, severity: str, path: str, line: int = 1) -> Finding:
    return Finding(rule_id, f"rule {rule_id}", severity, path, line, 1, "code", "desc", "fix", "CWE-78")


FINDINGS = [
    _finding("PY001", Severity.HIGH, r"C:\proj\app\views.py"),
    _finding("PY002", Severity.LOW, r"C:\proj\tools\deploy.py"),
    _finding("PY004", Severity.MEDIUM, r"C:\proj\app\cache.py"),
    _finding("PY001", Severity.LOW, r"C:\proj\tools\calc.py"),
]


def test_no_filter_returns_all():
    assert filter_findings(FINDINGS) == FINDINGS


def test_filter_by_severity():
    assert [f.rule_id for f in filter_findings(FINDINGS, severity=Severity.LOW)] == ["PY002", "PY001"]


def test_filter_by_rule():
    assert len(filter_findings(FINDINGS, rule_id="PY001")) == 2


def test_search_by_path_is_case_insensitive():
    assert [f.rule_id for f in filter_findings(FINDINGS, path_keyword="APP")] == ["PY001", "PY004"]


def test_filters_are_combined():
    result = filter_findings(FINDINGS, severity=Severity.LOW, rule_id="PY001", path_keyword="tools")
    assert [f.file_path for f in result] == [r"C:\proj\tools\calc.py"]


def test_count_by_severity():
    assert count_by_severity(FINDINGS) == {Severity.HIGH: 1, Severity.MEDIUM: 1, Severity.LOW: 2}


def test_read_source_context_returns_numbered_lines(tmp_path: Path):
    path = tmp_path / "ctx.py"
    path.write_text("\n".join(f"line{i}" for i in range(1, 11)) + "\n", encoding="utf-8")

    context = read_source_context(path, line=5, radius=2)

    assert context == [(3, "line3"), (4, "line4"), (5, "line5"), (6, "line6"), (7, "line7")]


def test_read_source_context_clamps_at_file_edges(tmp_path: Path):
    path = tmp_path / "short.py"
    path.write_text("a\nb\n", encoding="utf-8")
    assert read_source_context(path, line=1, radius=3) == [(1, "a"), (2, "b")]


def test_read_source_context_missing_file_returns_empty(tmp_path: Path):
    assert read_source_context(tmp_path / "gone.py", line=1) == []
