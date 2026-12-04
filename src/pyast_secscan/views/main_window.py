"""主窗口：组合各个界面区域，并提供文件对话框、消息框等通用交互。

MainWindow 不包含任何业务逻辑：不扫描、不读写数据库，这些都由 Controller 完成。
"""
from __future__ import annotations

from typing import Optional

from PySide6.QtCore import Signal
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (QFileDialog, QHBoxLayout, QLabel, QMainWindow, QMessageBox, QTabWidget,
                               QVBoxLayout, QWidget)

from .. import APP_NAME, __version__
from .dashboard_view import DashboardView
from .findings_view import FindingsView
from .history_view import HistoryView
from .scan_panel import ScanPanel


class MainWindow(QMainWindow):
    closing = Signal()  # 窗口即将关闭，Controller 用它来停止后台扫描线程

    RESULTS_TAB, HISTORY_TAB = 0, 1

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(f"{APP_NAME} — Python 源代码安全分析工具")
        self.resize(1360, 880)
        self.setMinimumSize(1100, 720)

        title = QLabel(APP_NAME)
        title.setObjectName("AppTitle")
        subtitle = QLabel("基于抽象语法树（AST）的 Python 源代码安全分析工具 · 本地离线运行，不执行被扫描的代码")
        subtitle.setObjectName("AppSubtitle")
        version = QLabel(f"v{__version__}")
        version.setObjectName("Muted")

        header = QHBoxLayout()
        header.addWidget(title)
        header.addSpacing(12)
        header.addWidget(subtitle, 1)
        header.addWidget(version)

        self.scan_panel = ScanPanel()
        self.dashboard = DashboardView()
        self.findings_view = FindingsView()
        self.history_view = HistoryView()

        self.tabs = QTabWidget()
        self.tabs.addTab(self.findings_view, "检测结果")
        self.tabs.addTab(self.history_view, "扫描历史")

        central = QWidget()
        layout = QVBoxLayout(central)
        layout.setContentsMargins(20, 16, 20, 12)
        layout.setSpacing(12)
        layout.addLayout(header)
        layout.addWidget(self.scan_panel)
        layout.addWidget(self.dashboard)
        layout.addWidget(self.tabs, 1)
        self.setCentralWidget(central)
        self.statusBar().showMessage("就绪")

    # ---------- 页面切换 ----------
    def show_results_tab(self) -> None:
        self.tabs.setCurrentIndex(self.RESULTS_TAB)

    def show_status_message(self, text: str) -> None:
        self.statusBar().showMessage(text)

    # ---------- 对话框（返回用户的选择，由 Controller 决定如何处理） ----------
    def ask_python_files(self, start_dir: str) -> list[str]:
        files, _ = QFileDialog.getOpenFileNames(self, "选择 Python 文件（可多选）", start_dir,
                                                "Python 源文件 (*.py)")
        return files

    def ask_directory(self, start_dir: str) -> str:
        return QFileDialog.getExistingDirectory(self, "选择项目目录", start_dir)

    def ask_save_path(self, title: str, default_path: str, file_filter: str) -> Optional[str]:
        path, _ = QFileDialog.getSaveFileName(self, title, default_path, file_filter)
        return path or None

    def show_info(self, title: str, text: str) -> None:
        QMessageBox.information(self, title, text)

    def show_warning(self, title: str, text: str) -> None:
        QMessageBox.warning(self, title, text)

    def show_error(self, title: str, text: str) -> None:
        QMessageBox.critical(self, title, text)

    def confirm(self, title: str, text: str) -> bool:
        answer = QMessageBox.question(self, title, text, QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                                      QMessageBox.StandardButton.No)
        return answer == QMessageBox.StandardButton.Yes

    def closeEvent(self, event: QCloseEvent) -> None:
        self.closing.emit()
        super().closeEvent(event)
