"""说明书中的检测案例与局限样例：固定扫描结果，保证说明书与程序一致。"""
from __future__ import annotations

from pathlib import Path

import pytest

from conftest import PROJECT_ROOT
from pyast_secscan.models.analysis.analyzer import analyze_file

CASES = PROJECT_ROOT / "cases"


@pytest.mark.parametrize("name, expected", [
    ("case1_direct.py", [("PY002", 6)]),          # 直接调用 os.system(cmd)
    ("case2_alias.py", [("PY002", 6)]),           # import os as o; o.system(cmd)
    ("case3_comment_string.py", []),              # 注释和字符串中的 os.system 不报告
    ("case4_method.py", []),                      # model.eval() 不报告
])
def test_detection_cases(name: str, expected: list[tuple[str, int]]):
    result = analyze_file(CASES / name)
    assert result.success
    assert [(f.rule_id, f.line) for f in result.findings] == expected


def test_limits_sample_documents_known_limitations():
    """局限样例：4 处真实风险检测不到（漏报），自定义的同名 eval 被误报。"""
    findings = analyze_file(CASES / "limits_sample.py").findings
    assert [(f.rule_id, f.line) for f in findings] == [("PY001", 27)]
