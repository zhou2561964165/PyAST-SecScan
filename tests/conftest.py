"""pytest 公共配置与辅助函数。"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLES_DIR = PROJECT_ROOT / "samples"

_EXPECT_PATTERN = re.compile(r"#\s*expect:\s*(PY\d{3})")


def expected_markers(path: Path) -> set[tuple[int, str]]:
    """读取样本文件中 "# expect: PYxxx" 注释，返回 {(行号, 规则ID)}。"""
    markers: set[tuple[int, str]] = set()
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        match = _EXPECT_PATTERN.search(line)
        if match:
            markers.add((line_no, match.group(1)))
    return markers


@pytest.fixture
def samples_dir() -> Path:
    return SAMPLES_DIR
