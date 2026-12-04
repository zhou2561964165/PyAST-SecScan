"""主控制器：连接 View 与 Model。

工作方式：
1. View 发出信号（例如“开始扫描被点击”）；
2. Controller 的槽函数调用 Model（扫描器、数据库、筛选、导出）完成业务处理；
3. Controller 调用 View 的方法把结果显示出来。

View 不知道数据库和扫描器的存在，Model 也不知道界面的存在，二者只通过 Controller 交互。
"""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Iterable, Optional, Union

from PySide6.QtCore import QObject, QThread, Signal, Slot

from ..models.analysis.rules import ALL_RULES
from ..models.database import Database, DatabaseError
from ..models.entities import FileAnalysisResult, Finding, ScanResult, count_by_severity
from ..models.finding_filter import filter_findings, read_source_context
from ..models.report_exporter import build_scan_info, export_csv, export_json
from ..views.main_window import MainWindow
from .scan_worker import ScanWorker

PathLike = Union[str, Path]

NO_SCAN_MESSAGE = "暂无检测结果。\n请在上方选择 Python 文件或项目目录，然后点击“开始扫描”。"
NO_FINDINGS_MESSAGE = ("本次扫描未发现已实现的 4 条规则所对应的风险模式。\n"
                       "（这只说明没有匹配到 eval/exec、os.system、subprocess shell=True、pickle 反序列化等写法，"
                       "不代表代码绝对安全。）")
NO_MATCH_MESSAGE = "没有符合筛选条件的检测结果，请调整筛选条件。"


def _shorten(text: str, limit: int = 90) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


class MainController(QObject):
    scan_finished = Signal()  # 一次扫描结束（完成、失败或停止）且后台线程已经回收

    def __init__(
        self,
        window: MainWindow,
        database: Database,
        reports_dir: PathLike,
        start_dir: PathLike = ".",
        excluded_paths: Iterable[PathLike] = (),
    ) -> None:
        super().__init__(window)
        self.window = window
        self.database = database
        self.reports_dir = Path(reports_dir)
        self._last_dir = str(start_dir)
        self._excluded_paths = [str(p) for p in excluded_paths]

        self._targets: list[str] = []
        self._thread: Optional[QThread] = None
        self._worker: Optional[ScanWorker] = None

        # 当前正在显示的扫描结果
        self._current_findings: list[Finding] = []
        self._current_scan_info: Optional[dict] = None
        self._current_scan_id: Optional[int] = None
        self._current_failures: list[FileAnalysisResult] = []

        self._connect_signals()
        window.findings_view.set_rule_options([(rule.rule_id, rule.name) for rule in ALL_RULES])
        self.refresh_history()

    def _connect_signals(self) -> None:
        panel, findings, history = self.window.scan_panel, self.window.findings_view, self.window.history_view
        panel.select_files_clicked.connect(self._on_select_files)
        panel.select_directory_clicked.connect(self._on_select_directory)
        panel.start_clicked.connect(self.start_scan)
        panel.stop_clicked.connect(self.stop_scan)
        panel.failure_details_clicked.connect(self._on_show_failures)
        findings.filter_changed.connect(self._on_filter_changed)
        findings.finding_selected.connect(self._on_finding_selected)
        findings.export_csv_clicked.connect(lambda: self._on_export_clicked("csv"))
        findings.export_json_clicked.connect(lambda: self._on_export_clicked("json"))
        history.open_requested.connect(self.open_history_scan)
        history.delete_requested.connect(self._on_delete_history)
        history.refresh_requested.connect(self.refresh_history)
        self.window.closing.connect(self.shutdown)

    # ------------------------------------------------------------------ 公开属性
    @property
    def is_scanning(self) -> bool:
        return self._thread is not None

    @property
    def current_findings(self) -> list[Finding]:
        return list(self._current_findings)

    # ------------------------------------------------------------------ 选择目标
    @Slot()
    def _on_select_files(self) -> None:
        files = self.window.ask_python_files(self._last_dir)
        if files:
            self._last_dir = str(Path(files[0]).parent)
            self.set_targets(files)

    @Slot()
    def _on_select_directory(self) -> None:
        directory = self.window.ask_directory(self._last_dir)
        if directory:
            self._last_dir = directory
            self.set_targets([directory])

    def set_targets(self, paths: list[str]) -> None:
        self._targets = [str(Path(p)) for p in paths]
        if len(self._targets) == 1:
            text = self._targets[0]
        else:
            text = f"已选择 {len(self._targets)} 个文件：" + "；".join(Path(p).name for p in self._targets)
        self.window.scan_panel.set_target_text(text)
        self.window.scan_panel.set_status("已选择扫描目标，点击“开始扫描”。")

    # ------------------------------------------------------------------ 扫描
    @Slot()
    def start_scan(self) -> None:
        if self.is_scanning:
            return
        panel = self.window.scan_panel
        if not self._targets:
            panel.set_status("请先选择要扫描的 Python 文件或项目目录。", "error")
            return

        panel.set_scanning(True)
        panel.set_status("正在收集待扫描的文件…")
        self.window.show_status_message("扫描中…")

        self._thread = QThread(self)
        self._worker = ScanWorker(self._targets, self._excluded_paths)
        self._worker.moveToThread(self._thread)
        self._thread.started.connect(self._worker.run)
        self._worker.progress.connect(self._on_scan_progress)
        self._worker.completed.connect(self._on_scan_completed)
        self._worker.failed.connect(self._on_scan_failed)
        self._thread.start()

    def _is_current_worker(self) -> bool:
        """信号是否来自当前这次扫描。线程已回收后才到达的信号（例如关闭窗口时）会被忽略。"""
        return self._worker is not None and self.sender() is self._worker

    def _release_thread(self) -> None:
        """结束并回收后台线程。

        先 quit() + wait() 确保线程已经完全退出，再释放引用。
        ScanWorker 没有父对象，由 Python 负责释放，所以这里不能再调用它的 deleteLater()，
        否则 Qt 和 Python 会各释放一次同一个对象（曾导致连续扫描时堆损坏崩溃）。
        QThread.wait() 会释放 GIL，不会和后台线程互相等待。
        """
        if self._thread is not None:
            self._thread.quit()
            self._thread.wait()
            self._thread.deleteLater()  # QThread 的父对象是控制器，由 Qt 管理
        self._thread = None
        self._worker = None

    @Slot()
    def stop_scan(self) -> None:
        if self._worker:
            self._worker.cancel()
            self.window.scan_panel.set_status("正在停止扫描…")

    @Slot(int, int, str)
    def _on_scan_progress(self, current: int, total: int, path: str) -> None:
        if not self._is_current_worker():
            return
        self.window.scan_panel.set_progress(current, total)
        self.window.scan_panel.set_status(f"正在分析（{current}/{total}）：{Path(path).name}")

    @Slot(object)
    def _on_scan_completed(self, result: ScanResult) -> None:
        if not self._is_current_worker():
            return
        self._release_thread()
        panel = self.window.scan_panel
        panel.set_scanning(False)
        if result.cancelled:
            panel.set_progress(0, 1)
            panel.set_status(f"扫描已停止（已分析 {result.total_files} 个文件），本次结果未保存。")
            self.window.show_status_message("扫描已停止")
            self.scan_finished.emit()
            return

        panel.set_progress(result.total_files, result.total_files)
        try:
            self.database.save_scan(result)
            self.refresh_history()
        except DatabaseError as error:
            self.window.show_warning("保存失败", f"扫描已完成，但保存到数据库失败：\n{error}\n\n本次结果仍可查看和导出。")

        self._current_failures = result.failed_results
        self._display_scan(result.findings, build_scan_info(result), result.scan_id,
                           result.total_files, result.parsed_files)

        message = (f"扫描完成：共 {result.total_files} 个文件，解析成功 {result.parsed_files} 个，"
                   f"发现 {result.total_findings} 个潜在风险")
        if result.total_files == 0:
            message = "扫描完成：所选目录中没有找到 .py 文件"
        if result.failed_files:
            message += f"；{result.failed_files} 个文件解析失败"
        panel.set_status(message, "success")
        panel.set_failure_button_visible(bool(result.failed_files))
        self.window.show_status_message(message)
        self.window.show_results_tab()
        self.scan_finished.emit()

    @Slot(str)
    def _on_scan_failed(self, message: str) -> None:
        if not self._is_current_worker():
            return
        self._release_thread()
        self.window.scan_panel.set_scanning(False)
        self.window.scan_panel.set_progress(0, 1)
        self.window.scan_panel.set_status(message, "error")
        self.window.show_status_message("扫描失败")
        self.scan_finished.emit()

    @Slot()
    def _on_show_failures(self) -> None:
        if not self._current_failures:
            return
        lines = [f"• {r.file_path}\n    {r.error_message}" for r in self._current_failures[:20]]
        if len(self._current_failures) > 20:
            lines.append(f"……另有 {len(self._current_failures) - 20} 个文件")
        self.window.show_info("解析失败的文件",
                              "以下文件无法解析，已跳过（不影响其他文件的检测）：\n\n" + "\n".join(lines))

    @Slot()
    def shutdown(self) -> None:
        """窗口关闭时停止后台线程，避免线程仍在运行时程序退出（否则会崩溃）。

        扫描在每个文件开始前检查取消标志，且单个文件有大小上限，所以这里最多等待一个文件分析完。
        被中断的扫描结果不会保存。
        """
        if self._worker is None:
            return
        self._worker.cancel()
        self._release_thread()
        self.scan_finished.emit()

    # ------------------------------------------------------------------ 显示与筛选
    def _display_scan(self, findings: list[Finding], scan_info: dict, scan_id: Optional[int],
                      total_files: int, parsed_files: int) -> None:
        self._current_findings = list(findings)
        self._current_scan_info = scan_info
        self._current_scan_id = scan_id

        counts = count_by_severity(findings)
        scan_label = f"扫描 #{scan_id}" if scan_id is not None else "扫描（未保存）"
        caption = f"当前显示：{scan_label} · {scan_info['scan_time']} · 目标：{_shorten(scan_info['target_path'])}"
        self.window.dashboard.update_stats(total_files, parsed_files, len(findings), counts["High"],
                                           counts["Medium"], counts["Low"], caption)
        self.window.findings_view.reset_filters()
        self._apply_filter()

    def _clear_display(self) -> None:
        self._current_findings = []
        self._current_scan_info = None
        self._current_scan_id = None
        self._current_failures = []
        self.window.dashboard.update_stats(0, 0, 0, 0, 0, 0, "当前没有扫描结果")
        self.window.scan_panel.set_failure_button_visible(False)
        self._apply_filter()

    @Slot(str, str, str)
    def _on_filter_changed(self, _severity: str, _rule_id: str, _keyword: str) -> None:
        self._apply_filter()

    def _apply_filter(self) -> None:
        severity, rule_id, keyword = self.window.findings_view.current_filter()
        shown = filter_findings(self._current_findings, severity, rule_id, keyword)
        if self._current_scan_info is None:
            empty = NO_SCAN_MESSAGE
        elif not self._current_findings:
            empty = NO_FINDINGS_MESSAGE
        else:
            empty = NO_MATCH_MESSAGE
        self.window.findings_view.show_findings(shown, self._current_scan_id, len(self._current_findings), empty)

    @Slot(object)
    def _on_finding_selected(self, finding: Finding) -> None:
        context = read_source_context(finding.file_path, finding.line, radius=4)
        self.window.findings_view.show_detail(finding, context)

    # ------------------------------------------------------------------ 导出
    def _on_export_clicked(self, fmt: str) -> None:
        if self._current_scan_info is None:
            self.window.show_info("无法导出", "当前没有扫描结果。请先完成一次扫描，或从“扫描历史”中打开一条记录。")
            return
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        scan_part = f"scan{self._current_scan_id}_" if self._current_scan_id is not None else ""
        default_path = self.reports_dir / f"report_{scan_part}{stamp}.{fmt}"
        try:
            self.reports_dir.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass  # 目录无法创建时，保存对话框会打开在最近的已有目录
        file_filter = "CSV 文件 (*.csv)" if fmt == "csv" else "JSON 文件 (*.json)"
        path = self.window.ask_save_path(f"导出 {fmt.upper()} 报告", str(default_path), file_filter)
        if path:
            out = self.export_report(path, fmt)
            if out:
                self.window.show_info("导出成功", f"已导出 {len(self._current_findings)} 条检测结果：\n{out}")

    def export_report(self, path: PathLike, fmt: str) -> Optional[Path]:
        """导出当前扫描的全部结果（不受筛选条件影响）。成功返回文件路径，失败返回 None。"""
        panel = self.window.scan_panel
        if self._current_scan_info is None:
            panel.set_status("没有可导出的扫描结果。", "error")
            return None
        try:
            if fmt == "csv":
                out = export_csv(path, self._current_findings)
            else:
                out = export_json(path, self._current_scan_info, self._current_findings)
        except OSError as error:
            panel.set_status(f"导出失败：{error}", "error")
            return None
        panel.set_status(f"已导出 {fmt.upper()} 报告：{out}", "success")
        return out

    # ------------------------------------------------------------------ 扫描历史
    @Slot()
    def refresh_history(self) -> None:
        try:
            self.window.history_view.show_sessions(self.database.list_scans())
        except DatabaseError as error:
            self.window.scan_panel.set_status(str(error), "error")

    @Slot(int)
    def open_history_scan(self, scan_id: int) -> None:
        try:
            session = self.database.get_scan(scan_id)
            findings = self.database.get_findings(scan_id) if session else []
        except DatabaseError as error:
            self.window.scan_panel.set_status(str(error), "error")
            return
        if session is None:
            self.window.scan_panel.set_status(f"扫描记录 #{scan_id} 不存在。", "error")
            self.refresh_history()
            return

        self._current_failures = []
        self.window.scan_panel.set_failure_button_visible(False)
        self._display_scan(findings, build_scan_info(session), session.scan_id,
                           session.total_files, session.parsed_files)
        self.window.scan_panel.set_status(f"已打开历史扫描 #{scan_id}（{session.scan_time}）。", "success")
        self.window.show_results_tab()

    @Slot(int)
    def _on_delete_history(self, scan_id: int) -> None:
        if not self.window.confirm("删除扫描记录", f"确定删除扫描记录 #{scan_id} 及其全部检测结果吗？此操作无法撤销。"):
            return
        try:
            self.database.delete_scan(scan_id)
        except DatabaseError as error:
            self.window.show_error("删除失败", str(error))
            return
        if scan_id == self._current_scan_id:
            self._clear_display()
        self.refresh_history()
        self.window.scan_panel.set_status(f"已删除扫描记录 #{scan_id}。")
