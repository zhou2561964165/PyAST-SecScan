"""GUI 集成测试：用无界面（offscreen）模式驱动 MainWindow + MainController，
按照答辩演示流程走一遍：扫描 -> 查看详情 -> 筛选 -> 导出 -> 再扫描 -> 查看历史 -> 重启后历史仍在。
"""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6")

from PySide6.QtCore import QEventLoop, QTimer  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from conftest import SAMPLES_DIR  # noqa: E402
from pyast_secscan.controllers.main_controller import MainController  # noqa: E402
from pyast_secscan.models.database import Database  # noqa: E402
from pyast_secscan.models.entities import Severity  # noqa: E402
from pyast_secscan.views.main_window import MainWindow  # noqa: E402

VULNERABLE = SAMPLES_DIR / "vulnerable_sample.py"
SAFE = SAMPLES_DIR / "safe_sample.py"


@pytest.fixture(scope="module")
def qapp():
    return QApplication.instance() or QApplication([])


def make_app(db_path: Path, reports_dir: Path):
    window = MainWindow()
    controller = MainController(window, Database(db_path), reports_dir=reports_dir, start_dir=SAMPLES_DIR)
    return window, controller


@pytest.fixture
def gui(qapp, tmp_path: Path):
    window, controller = make_app(tmp_path / "gui.db", tmp_path / "reports")
    yield window, controller
    window.close()


def wait_for_scan(controller: MainController, timeout_ms: int = 15000) -> None:
    """等待 scan_finished 信号。

    注意：不能用 QTest.qWait() 轮询——它在等待期间不释放 Python 的 GIL，
    后台扫描线程结束时需要 GIL，二者会互相等待导致测试卡死。QEventLoop.exec() 会释放 GIL。
    """
    if not controller.is_scanning:
        return
    loop = QEventLoop()
    controller.scan_finished.connect(loop.quit)
    QTimer.singleShot(timeout_ms, loop.quit)
    loop.exec()
    controller.scan_finished.disconnect(loop.quit)
    assert not controller.is_scanning, "等待扫描结束超时"


def run_scan(controller: MainController, targets) -> None:
    controller.set_targets([str(t) for t in targets])
    controller.start_scan()
    assert controller.is_scanning
    wait_for_scan(controller)


def card(window: MainWindow, name: str) -> str:
    return getattr(window.dashboard, name).value_label.text()


def test_full_demo_workflow(gui, tmp_path: Path, qapp):
    window, controller = gui
    view = window.findings_view

    # 1. 扫描漏洞样本
    run_scan(controller, [VULNERABLE])
    assert view.row_count() == 18
    assert (card(window, "total_files_card"), card(window, "parsed_files_card"), card(window, "findings_card")) == ("1", "1", "18")
    assert (card(window, "high_card"), card(window, "medium_card"), card(window, "low_card")) == ("11", "5", "2")
    assert "18" in window.scan_panel.status_label.text()

    # 2. 选中第一行（默认按严重程度排序，应为高危），详情区显示并高亮对应源码行
    selected = []
    view.finding_selected.connect(selected.append)
    view.select_row(0)
    assert len(selected) == 1
    first = selected[0]
    assert first.severity == Severity.HIGH
    assert view.detail_panel.title_label.text() == first.rule_name
    assert f"第 {first.line} 行" in view.detail_panel.location_value.text()
    highlighted = view.detail_panel.highlighted_line_text()
    assert str(first.line) in highlighted and first.snippet in highlighted

    # 3. 按严重程度、规则、路径筛选
    view.severity_combo.setCurrentIndex(view.severity_combo.findData(Severity.LOW))
    assert view.row_count() == 2
    view.severity_combo.setCurrentIndex(0)
    view.rule_combo.setCurrentIndex(view.rule_combo.findData("PY003"))
    assert view.row_count() == 6
    view.rule_combo.setCurrentIndex(0)
    view.search_edit.setText("no_such_file")
    assert view.row_count() == 0
    view.search_edit.clear()
    assert view.row_count() == 18

    # 4. 导出报告
    json_path = controller.export_report(tmp_path / "out" / "report.json", "json")
    csv_path = controller.export_report(tmp_path / "out" / "report.csv", "csv")
    assert len(json.loads(json_path.read_text(encoding="utf-8"))["findings"]) == 18
    assert len(csv_path.read_text(encoding="utf-8-sig").strip().splitlines()) == 19

    # 5. 扫描安全样本：已实现规则不报告风险
    run_scan(controller, [SAFE])
    assert view.row_count() == 0
    assert card(window, "findings_card") == "0"
    assert "未发现" in view.empty_label.text()

    # 6. 扫描历史中有两条记录，可以打开之前的结果
    history = window.history_view.table
    assert history.rowCount() == 2
    first_scan_id = min(s.scan_id for s in controller.database.list_scans())
    controller.open_history_scan(first_scan_id)
    assert view.row_count() == 18
    assert window.tabs.currentIndex() == window.RESULTS_TAB


def test_history_persists_after_restart(qapp, tmp_path: Path):
    window, controller = make_app(tmp_path / "persist.db", tmp_path / "reports")
    run_scan(controller, [VULNERABLE])
    window.close()

    window2, _controller2 = make_app(tmp_path / "persist.db", tmp_path / "reports")  # 模拟重启程序
    assert window2.history_view.table.rowCount() == 1
    window2.close()


def test_directory_scan_with_syntax_error_does_not_crash(gui):
    window, controller = gui
    run_scan(controller, [SAMPLES_DIR])
    assert card(window, "total_files_card") == "3"
    assert card(window, "parsed_files_card") == "2"
    assert "解析失败" in window.scan_panel.status_label.text()
    assert not window.scan_panel.failure_button.isHidden()


def test_invalid_target_shows_error_without_crash(gui, tmp_path: Path):
    window, controller = gui
    controller.set_targets([str(tmp_path / "missing.py")])
    controller.start_scan()
    wait_for_scan(controller)
    assert "不存在" in window.scan_panel.status_label.text()
    assert window.findings_view.row_count() == 0


def test_export_without_results_is_rejected(gui, tmp_path: Path):
    _window, controller = gui
    assert controller.export_report(tmp_path / "x.json", "json") is None
    assert not (tmp_path / "x.json").exists()


def test_rapid_repeated_scans_do_not_crash(gui, tmp_path: Path):
    """回归测试：后台线程对象曾被 deleteLater 和 Python 垃圾回收重复释放，连续快速扫描时会导致堆损坏崩溃。"""
    window, controller = gui
    controller.set_targets([str(tmp_path / "missing.py")])
    for _ in range(300):
        controller.start_scan()
        wait_for_scan(controller)
    assert "不存在" in window.scan_panel.status_label.text()


def test_closing_window_during_scan_stops_worker(qapp, tmp_path: Path):
    project = tmp_path / "big_project"
    project.mkdir()
    for i in range(300):
        (project / f"module_{i}.py").write_text("import os\nos.system(cmd)\n" * 200, encoding="utf-8")
    window, controller = make_app(tmp_path / "close.db", tmp_path / "reports")
    controller.set_targets([str(project)])
    controller.start_scan()
    assert controller.is_scanning

    window.close()  # 扫描还没结束就关闭窗口

    assert not controller.is_scanning
    assert controller.database.list_scans() == []  # 被中断的扫描不保存


def test_changing_filter_clears_selection_and_detail(gui):
    """回归测试：筛选后 Qt 曾保留原来的“当前行”，自动选中一条用户没有点击的结果。"""
    window, controller = gui
    view = window.findings_view
    run_scan(controller, [VULNERABLE])
    view.select_row(3)
    assert view.detail_panel.stack.currentIndex() == 1  # 详情已显示

    selected = []
    view.finding_selected.connect(selected.append)
    view.severity_combo.setCurrentIndex(view.severity_combo.findData(Severity.LOW))

    assert view.row_count() == 2
    assert selected == []                                   # 没有自动选中任何结果
    assert not view.table.selectionModel().hasSelection()
    assert view.detail_panel.stack.currentIndex() == 0      # 详情区回到提示文字
