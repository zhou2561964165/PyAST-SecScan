"""数据模型：检测结果（Finding）、单文件分析结果、一次扫描的汇总结果。"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Optional


class Severity:
    """严重程度常量。数据库和导出文件中保存英文值，界面上再翻译成中文。"""

    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    ALL = (HIGH, MEDIUM, LOW)

    # 用于排序：数值越大越严重
    ORDER = {HIGH: 3, MEDIUM: 2, LOW: 1}
    # 界面显示用的中文名称
    LABELS = {HIGH: "高危", MEDIUM: "中危", LOW: "低危"}


@dataclass
class Finding:
    """一条安全检测结果（潜在风险，而不是已确认的漏洞）。"""

    rule_id: str
    rule_name: str
    severity: str
    file_path: str
    line: int            # 行号，从 1 开始
    column: int          # 列号，从 1 开始（ast 的 col_offset 从 0 开始，这里已经 +1）
    snippet: str         # 被标记的那一行源代码（去掉首尾空白）
    description: str     # 风险说明
    recommendation: str  # 修复建议
    cwe: str
    finding_id: Optional[int] = None  # 保存到数据库后才会有编号

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class FileAnalysisResult:
    """单个文件的分析结果。解析失败时 success=False，并记录错误信息。"""

    file_path: str
    success: bool
    findings: list[Finding] = field(default_factory=list)
    error_type: str = ""
    error_message: str = ""
    error_line: Optional[int] = None


@dataclass
class ScanResult:
    """一次扫描（可能包含多个文件）的完整结果。"""

    target_path: str
    scan_time: str = field(default_factory=lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    file_results: list[FileAnalysisResult] = field(default_factory=list)
    scan_id: Optional[int] = None
    cancelled: bool = False  # 用户中途停止扫描时为 True

    @property
    def findings(self) -> list[Finding]:
        return [f for result in self.file_results for f in result.findings]

    @property
    def total_files(self) -> int:
        return len(self.file_results)

    @property
    def parsed_files(self) -> int:
        return sum(1 for r in self.file_results if r.success)

    @property
    def failed_files(self) -> int:
        return self.total_files - self.parsed_files

    @property
    def failed_results(self) -> list[FileAnalysisResult]:
        return [r for r in self.file_results if not r.success]

    @property
    def total_findings(self) -> int:
        return len(self.findings)


@dataclass
class ScanSession:
    """数据库中的一条扫描历史记录（scan_sessions 表的一行）。"""

    scan_id: int
    target_path: str
    scan_time: str
    total_files: int
    parsed_files: int
    failed_files: int
    total_findings: int


def count_by_severity(findings: list[Finding]) -> dict[str, int]:
    """统计各严重程度的数量，返回 {"High": n, "Medium": n, "Low": n}。"""
    counts = {level: 0 for level in Severity.ALL}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return counts
