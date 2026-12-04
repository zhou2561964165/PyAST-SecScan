"""扫描服务测试：文件收集、目录排除、多文件扫描、进度回调。"""
from __future__ import annotations

from pathlib import Path

import pytest

from pyast_secscan.models.scanner import ScanTargetError, collect_python_files, scan_targets


def _touch(path: Path, content: str = "x = 1\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def test_scan_single_file(samples_dir: Path):
    result = scan_targets([samples_dir / "vulnerable_sample.py"])
    assert result.total_files == 1
    assert result.parsed_files == 1
    assert result.total_findings == 18
    assert result.target_path == str(samples_dir / "vulnerable_sample.py")


def test_scan_samples_directory(samples_dir: Path):
    result = scan_targets([samples_dir])
    assert result.total_files == 3
    assert result.parsed_files == 2
    assert result.failed_files == 1
    assert result.failed_results[0].file_path.endswith("syntax_error_sample.py")
    assert result.total_findings == 18


def test_scan_multiple_files_in_one_operation(samples_dir: Path):
    targets = [samples_dir / "vulnerable_sample.py", samples_dir / "safe_sample.py"]
    result = scan_targets(targets)
    assert result.total_files == 2
    assert result.total_findings == 18
    assert "vulnerable_sample.py" in result.target_path and "safe_sample.py" in result.target_path


def test_directory_scan_excludes_irrelevant_directories(tmp_path: Path):
    keep = [_touch(tmp_path / "app.py"), _touch(tmp_path / "pkg" / "module.py")]
    for name in [".git", ".venv", "venv", "__pycache__", ".idea", ".vscode", "build", "dist", "node_modules"]:
        _touch(tmp_path / name / "ignored.py")
    _touch(tmp_path / "pkg" / "__pycache__" / "nested_ignored.py")
    _touch(tmp_path / "notes.txt")

    assert collect_python_files([tmp_path]) == sorted(keep)


def test_directory_scan_excludes_application_paths(tmp_path: Path):
    keep = _touch(tmp_path / "main.py")
    _touch(tmp_path / "reports" / "generated.py")
    files = collect_python_files([tmp_path], excluded_paths=[tmp_path / "reports"])
    assert files == [keep]


def test_same_file_given_twice_is_scanned_once(samples_dir: Path):
    sample = samples_dir / "safe_sample.py"
    assert len(collect_python_files([sample, sample, samples_dir])) == 3


def test_invalid_path_raises_clear_error(tmp_path: Path):
    with pytest.raises(ScanTargetError, match="不存在"):
        collect_python_files([tmp_path / "missing"])


def test_non_python_file_raises_clear_error(tmp_path: Path):
    with pytest.raises(ScanTargetError, match=r"\.py"):
        collect_python_files([_touch(tmp_path / "readme.txt")])


def test_empty_target_list_raises():
    with pytest.raises(ScanTargetError):
        scan_targets([])


def test_empty_directory_gives_empty_result(tmp_path: Path):
    result = scan_targets([tmp_path])
    assert result.total_files == 0
    assert result.total_findings == 0


def test_progress_callback_reports_every_file(samples_dir: Path):
    calls: list[tuple[int, int, str]] = []
    scan_targets([samples_dir], progress_callback=lambda i, total, path: calls.append((i, total, path)))
    assert [(i, total) for i, total, _ in calls] == [(1, 3), (2, 3), (3, 3)]


def test_scan_can_be_cancelled_between_files(samples_dir: Path):
    seen: list[str] = []
    result = scan_targets(
        [samples_dir],
        progress_callback=lambda i, total, path: seen.append(path),
        should_cancel=lambda: len(seen) >= 1,  # 处理完第 1 个文件后请求取消
    )
    assert result.cancelled is True
    assert result.total_files == 1


def test_excluded_directory_names_ignore_case(tmp_path: Path):
    keep = _touch(tmp_path / "app.py")
    _touch(tmp_path / "Build" / "ignored.py")
    _touch(tmp_path / "NODE_MODULES" / "ignored.py")
    assert collect_python_files([tmp_path]) == [keep]
