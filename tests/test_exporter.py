"""报告导出测试：CSV 与 JSON。"""
from __future__ import annotations

import csv
import json
from pathlib import Path

from pyast_secscan.models.report_exporter import CSV_HEADERS, build_scan_info, export_csv, export_json
from pyast_secscan.models.scanner import scan_targets


def test_export_csv(tmp_path: Path, samples_dir: Path):
    result = scan_targets([samples_dir / "vulnerable_sample.py"])
    out = tmp_path / "reports" / "result.csv"

    export_csv(out, result.findings)

    with out.open(encoding="utf-8-sig", newline="") as file:  # 带 BOM，Excel 打开中文不乱码
        rows = list(csv.reader(file))
    assert rows[0] == CSV_HEADERS
    assert len(rows) == 1 + 18
    first = result.findings[0]
    assert rows[1][1:7] == [first.rule_id, first.rule_name, first.severity, first.file_path,
                            str(first.line), str(first.column)]
    assert rows[1][7] == first.snippet


def test_export_json(tmp_path: Path, samples_dir: Path):
    result = scan_targets([samples_dir])
    out = tmp_path / "result.json"

    export_json(out, build_scan_info(result), result.findings)

    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["tool"] == "PyAST-SecScan"
    assert "潜在" in data["disclaimer"]
    assert data["scan"]["target_path"] == str(samples_dir)
    assert data["scan"]["total_files"] == 3
    assert data["scan"]["failed_files"] == 1
    assert data["summary"]["total"] == 18
    assert sum(data["summary"]["by_severity"].values()) == 18
    assert len(data["findings"]) == 18
    assert data["findings"][0]["line"] == result.findings[0].line
    assert data["findings"][0]["cwe"].startswith("CWE-")


def test_export_empty_results(tmp_path: Path, samples_dir: Path):
    result = scan_targets([samples_dir / "safe_sample.py"])
    export_csv(tmp_path / "empty.csv", result.findings)
    export_json(tmp_path / "empty.json", build_scan_info(result), result.findings)

    assert (tmp_path / "empty.csv").read_text(encoding="utf-8-sig").strip() == ",".join(CSV_HEADERS)
    assert json.loads((tmp_path / "empty.json").read_text(encoding="utf-8"))["findings"] == []


def test_csv_cells_cannot_become_excel_formulas(tmp_path: Path):
    """CSV 注入防护：以 = + - @ 开头的单元格会被 Excel 当作公式，导出时加单引号前缀。"""
    from pyast_secscan.models.analysis.analyzer import analyze_source
    findings = analyze_source("@app.route(eval(x))\ndef f():\n    pass\n", "=cmd|' /C calc'!A0.py")
    out = export_csv(tmp_path / "inj.csv", findings)
    with out.open(encoding="utf-8-sig", newline="") as file:
        row = list(csv.reader(file))[1]
    assert row[4] == "'=cmd|' /C calc'!A0.py"
    assert row[7] == "'@app.route(eval(x))"
