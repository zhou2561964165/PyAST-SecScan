"""报告导出：把检测结果保存为 CSV 或 JSON 文件。"""
from __future__ import annotations

import csv
import json
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Iterable, Mapping, Union

from .. import APP_NAME, __version__
from .entities import Finding, ScanResult, ScanSession, count_by_severity

PathLike = Union[str, Path]

CSV_HEADERS = ["编号", "规则ID", "规则名称", "严重程度", "文件路径", "行号", "列号",
               "源代码", "风险说明", "修复建议", "CWE"]

DISCLAIMER = ("本报告由基于 AST 的静态模式匹配生成，列出的是潜在安全风险，"
              "不代表已确认可被利用的漏洞，需要结合代码上下文人工复核。")


FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _csv_cell(value: object) -> object:
    """防止 CSV 注入：Excel 会把以 = + - @ 开头的单元格当作公式执行，前面加单引号使其变成普通文本。"""
    if isinstance(value, str) and value.startswith(FORMULA_PREFIXES):
        return "'" + value
    return value


def build_scan_info(scan: Union[ScanResult, ScanSession]) -> dict:
    """把本次扫描（或历史扫描记录）整理成报告头部信息。"""
    if isinstance(scan, ScanSession):
        return asdict(scan)
    return {
        "scan_id": scan.scan_id,
        "target_path": scan.target_path,
        "scan_time": scan.scan_time,
        "total_files": scan.total_files,
        "parsed_files": scan.parsed_files,
        "failed_files": scan.failed_files,
        "total_findings": scan.total_findings,
        "failed_file_details": [
            {"file_path": r.file_path, "error": r.error_message} for r in scan.failed_results
        ],
    }


def export_csv(path: PathLike, findings: Iterable[Finding]) -> Path:
    """导出 CSV。使用 utf-8-sig（带 BOM）编码，Excel 直接打开中文不会乱码。"""
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(CSV_HEADERS)
        for f in findings:
            row = [
                f.finding_id if f.finding_id is not None else "",
                f.rule_id, f.rule_name, f.severity, f.file_path, f.line, f.column,
                f.snippet, f.description, f.recommendation, f.cwe,
            ]
            writer.writerow([_csv_cell(cell) for cell in row])
    return out


def export_json(path: PathLike, scan_info: Mapping[str, object], findings: Iterable[Finding]) -> Path:
    """导出 JSON，包含扫描信息、统计汇总和全部检测结果。"""
    findings = list(findings)
    report = {
        "tool": APP_NAME,
        "version": __version__,
        "exported_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "disclaimer": DISCLAIMER,
        "scan": dict(scan_info),
        "summary": {"total": len(findings), "by_severity": count_by_severity(findings)},
        "findings": [f.to_dict() for f in findings],
    }
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return out
