"""检测结果的筛选与详情查询。

筛选逻辑放在 Model 层而不是界面里，这样可以直接用 pytest 测试。
"""
from __future__ import annotations

from pathlib import Path
from typing import Iterable, Optional, Union

from .analysis.analyzer import read_source, split_source_lines
from .entities import Finding


def filter_findings(
    findings: Iterable[Finding],
    severity: Optional[str] = None,
    rule_id: Optional[str] = None,
    path_keyword: str = "",
) -> list[Finding]:
    """按严重程度、规则编号、文件路径关键字（不区分大小写）筛选，条件之间是“并且”关系。

    参数为 None 或空字符串表示不限制该条件。
    """
    keyword = path_keyword.strip().lower()
    return [
        f for f in findings
        if (not severity or f.severity == severity)
        and (not rule_id or f.rule_id == rule_id)
        and (not keyword or keyword in f.file_path.lower())
    ]


def read_source_context(path: Union[str, Path], line: int, radius: int = 3) -> list[tuple[int, str]]:
    """读取第 line 行前后各 radius 行源码，返回 [(行号, 内容), ...]。

    文件已被删除或无法读取时返回空列表，由调用者改为显示数据库中保存的代码片段。
    """
    try:
        lines = split_source_lines(read_source(path))
    except (OSError, SyntaxError, UnicodeDecodeError):
        return []
    if lines and lines[-1] == "":
        lines.pop()  # 文件末尾换行符产生的空字符串不是真正的一行

    start = max(1, line - radius)
    end = min(len(lines), line + radius)
    return [(number, lines[number - 1]) for number in range(start, end + 1)]
