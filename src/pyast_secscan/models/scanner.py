"""扫描服务：收集待扫描的 .py 文件，并逐个交给 AST 分析器处理。"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Callable, Iterable, Optional, Sequence, Union

from .analysis.analyzer import analyze_file
from .entities import ScanResult

PathLike = Union[str, Path]
ProgressCallback = Callable[[int, int, str], None]  # (当前第几个, 文件总数, 文件路径)

# 目录扫描时跳过的常见无关目录（比较时忽略大小写，Windows 文件名不区分大小写）
EXCLUDED_DIRS = frozenset({
    ".git", ".venv", ".runtime", "venv", "__pycache__", ".idea", ".vscode", "build", "dist", "node_modules",
})


class ScanTargetError(ValueError):
    """扫描目标无效（路径不存在、不是 .py 文件、没有选择目标等）。"""


def _path_key(path: Path) -> str:
    """生成用于比较的路径键：绝对路径 + Windows 下忽略大小写。"""
    return os.path.normcase(os.path.abspath(path))


def collect_python_files(targets: Sequence[PathLike], excluded_paths: Iterable[PathLike] = ()) -> list[Path]:
    """根据用户选择的文件/目录，收集所有需要扫描的 .py 文件（去重并排序）。

    excluded_paths 用来排除程序自身的数据目录、报告目录等。
    """
    excluded = {_path_key(Path(p)) for p in excluded_paths}
    collected: dict[str, Path] = {}

    for target in targets:
        path = Path(target)
        if not path.exists():
            raise ScanTargetError(f"路径不存在：{path}")

        if path.is_file():
            if path.suffix.lower() != ".py":
                raise ScanTargetError(f"不是 Python 源文件（.py）：{path}")
            collected.setdefault(_path_key(path), path)
            continue

        for dir_path, dir_names, file_names in os.walk(path):
            # 原地修改 dir_names，os.walk 就不会再进入被排除的子目录
            dir_names[:] = sorted(
                name for name in dir_names
                if name.lower() not in EXCLUDED_DIRS and _path_key(Path(dir_path) / name) not in excluded
            )
            for name in file_names:
                if name.lower().endswith(".py"):
                    file_path = Path(dir_path) / name
                    collected.setdefault(_path_key(file_path), file_path)

    return sorted(collected.values())


def scan_targets(
    targets: Sequence[PathLike],
    progress_callback: Optional[ProgressCallback] = None,
    excluded_paths: Iterable[PathLike] = (),
    should_cancel: Optional[Callable[[], bool]] = None,
) -> ScanResult:
    """扫描一个或多个文件/目录，返回汇总后的 ScanResult。

    单个文件解析失败（如语法错误）不会中断整个扫描，只会记录在结果中。
    should_cancel 在每个文件开始前被调用，返回 True 时停止扫描并标记 cancelled。
    """
    if not targets:
        raise ScanTargetError("没有选择扫描目标")

    files = collect_python_files(targets, excluded_paths)
    result = ScanResult(target_path="; ".join(str(Path(t)) for t in targets))

    total = len(files)
    for index, file_path in enumerate(files, start=1):
        if should_cancel and should_cancel():
            result.cancelled = True
            break
        result.file_results.append(analyze_file(file_path))
        if progress_callback:
            progress_callback(index, total, str(file_path))
    return result
