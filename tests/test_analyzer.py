"""分析器测试：源码读取、AST 解析、语法错误处理、定位信息。"""
from __future__ import annotations

import ast
from pathlib import Path

from conftest import expected_markers
from pyast_secscan.models.analysis.analyzer import analyze_file, analyze_source, parse_source, read_source


def test_parse_source_returns_ast_module():
    tree = parse_source("x = 1 + 2\n", "<test>")
    assert isinstance(tree, ast.Module)
    assert isinstance(tree.body[0], ast.Assign)


def test_safe_source_has_no_findings():
    assert analyze_source("print('hello')\n", "<test>") == []


def test_finding_has_exact_line_column_and_snippet():
    source = "import os\n\n\ndef run(cmd):\n    os.system(cmd)\n"
    findings = analyze_source(source, "demo.py")

    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "PY002"
    assert finding.file_path == "demo.py"
    assert finding.line == 5
    assert finding.column == 5  # 列号从 1 开始计数，前面有 4 个空格
    assert finding.snippet == "os.system(cmd)"
    assert finding.cwe == "CWE-78"
    assert finding.recommendation


def test_vulnerable_sample_lines_match_expect_markers(samples_dir: Path):
    sample = samples_dir / "vulnerable_sample.py"
    result = analyze_file(sample)

    assert result.success is True
    found = {(f.line, f.rule_id) for f in result.findings}
    assert found == expected_markers(sample)
    assert len(result.findings) == 18


def test_vulnerable_sample_snippets_are_the_flagged_lines(samples_dir: Path):
    sample = samples_dir / "vulnerable_sample.py"
    lines = sample.read_text(encoding="utf-8").splitlines()
    for finding in analyze_file(sample).findings:
        assert finding.snippet == lines[finding.line - 1].strip()
        assert finding.file_path == str(sample)


def test_safe_sample_has_no_findings(samples_dir: Path):
    result = analyze_file(samples_dir / "safe_sample.py")
    assert result.success is True
    assert result.findings == []


def test_syntax_error_is_reported_not_raised(samples_dir: Path):
    result = analyze_file(samples_dir / "syntax_error_sample.py")

    assert result.success is False
    assert result.findings == []
    assert result.error_type == "SyntaxError"
    assert result.error_line == 2
    assert "第 2 行" in result.error_message


def test_missing_file_is_reported_not_raised(tmp_path: Path):
    result = analyze_file(tmp_path / "not_exist.py")
    assert result.success is False
    assert result.error_type == "FileNotFoundError"


def test_read_source_respects_encoding_declaration(tmp_path: Path):
    path = tmp_path / "gbk_file.py"
    path.write_bytes("# -*- coding: gbk -*-\nresult = eval('中文')\n".encode("gbk"))

    assert "中文" in read_source(path)
    findings = analyze_file(path).findings
    assert len(findings) == 1
    assert findings[0].snippet == "result = eval('中文')"


def test_undecodable_file_is_reported_not_raised(tmp_path: Path):
    path = tmp_path / "bad_bytes.py"
    path.write_bytes(b"x = 1\ny = 2\nz = '\xff\xfe\xfa'\n")  # 第 3 行不是合法的 UTF-8
    result = analyze_file(path)
    assert result.success is False
    assert result.error_type == "UnicodeDecodeError"
    assert result.findings == []


def test_analyzed_code_is_never_executed(tmp_path: Path):
    marker = tmp_path / "executed.txt"
    target = tmp_path / "side_effect.py"
    target.write_text(f"open({str(marker)!r}, 'w').write('x')\neval('1')\n", encoding="utf-8")

    result = analyze_file(target)

    assert result.success is True
    assert len(result.findings) == 1
    assert not marker.exists()


def test_column_counts_characters_not_utf8_bytes():
    # ast 的 col_offset 按 UTF-8 字节计数；"中文" 占 6 个字节但只有 2 个字符
    findings = analyze_source("x = '中文'; eval(y)\n", "<test>")
    assert findings[0].column == 11


def test_oversized_file_is_skipped(tmp_path: Path, monkeypatch):
    from pyast_secscan.models.analysis import analyzer
    monkeypatch.setattr(analyzer, "MAX_FILE_SIZE_BYTES", 100)
    path = tmp_path / "huge.py"
    path.write_text("eval(x)\n" * 50, encoding="utf-8")  # 400 字节 > 100

    result = analyze_file(path)

    assert result.success is False
    assert result.error_type == "FileTooLarge"
    assert "过大" in result.error_message


def test_null_bytes_message_has_no_none_line(tmp_path: Path):
    path = tmp_path / "nul.py"
    path.write_bytes(b"x = 1\x00\n")
    result = analyze_file(path)
    assert result.success is False
    assert "None" not in result.error_message


def test_multiline_call_snippet_contains_whole_call():
    source = "import subprocess\nsubprocess.run(\n    cmd,\n    shell=True,\n)\n"
    finding = analyze_source(source, "<test>")[0]
    assert finding.line == 2
    assert finding.snippet.startswith("subprocess.run(")
    assert "shell=True" in finding.snippet
