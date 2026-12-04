"""扫描区：选择目标、开始/停止扫描、进度条和状态信息。"""
from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (QFrame, QHBoxLayout, QLabel, QLineEdit, QProgressBar, QPushButton,
                               QVBoxLayout)


class ScanPanel(QFrame):
    """扫描区。只负责显示，按钮点击通过信号通知 Controller。"""

    select_files_clicked = Signal()
    select_directory_clicked = Signal()
    start_clicked = Signal()
    stop_clicked = Signal()
    failure_details_clicked = Signal()

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("Card")
        self._scanning = False

        title = QLabel("扫描目标")
        title.setObjectName("SectionTitle")

        self.target_edit = QLineEdit()
        self.target_edit.setReadOnly(True)
        self.target_edit.setPlaceholderText("尚未选择：请选择一个或多个 .py 文件，或选择项目目录")
        self.target_edit.setAccessibleName("扫描目标路径")

        self.select_files_button = QPushButton("选择 Python 文件")
        self.select_files_button.setToolTip("可以按住 Ctrl 一次选择多个 .py 文件")
        self.select_directory_button = QPushButton("选择项目目录")
        self.select_directory_button.setToolTip("递归扫描目录下所有 .py 文件（自动跳过 .git、venv 等目录）")
        self.start_button = QPushButton("开始扫描")
        self.start_button.setObjectName("PrimaryButton")
        self.start_button.setMinimumWidth(110)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 1)
        self.progress_bar.setValue(0)
        self.progress_bar.setAccessibleName("扫描进度")

        self.status_label = QLabel("就绪")
        self.status_label.setObjectName("Muted")
        self.failure_button = QPushButton("查看解析失败的文件")
        self.failure_button.setObjectName("LinkButton")
        self.failure_button.hide()

        row = QHBoxLayout()
        row.setSpacing(8)
        row.addWidget(self.target_edit, 1)
        row.addWidget(self.select_files_button)
        row.addWidget(self.select_directory_button)
        row.addWidget(self.start_button)

        status_row = QHBoxLayout()
        status_row.addWidget(self.progress_bar, 1)
        status_row.addSpacing(12)
        status_row.addWidget(self.status_label, 2)
        status_row.addWidget(self.failure_button)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(10)
        layout.addWidget(title)
        layout.addLayout(row)
        layout.addLayout(status_row)

        self.select_files_button.clicked.connect(self.select_files_clicked)
        self.select_directory_button.clicked.connect(self.select_directory_clicked)
        self.start_button.clicked.connect(self._on_start_button)
        self.failure_button.clicked.connect(self.failure_details_clicked)

    def _on_start_button(self) -> None:
        # 同一个按钮：空闲时是“开始扫描”，扫描中是“停止扫描”
        (self.stop_clicked if self._scanning else self.start_clicked).emit()

    def set_target_text(self, text: str) -> None:
        self.target_edit.setText(text)
        self.target_edit.setToolTip(text)
        self.target_edit.setCursorPosition(0)

    def set_scanning(self, scanning: bool) -> None:
        self._scanning = scanning
        self.start_button.setText("停止扫描" if scanning else "开始扫描")
        self.start_button.setObjectName("DangerButton" if scanning else "PrimaryButton")
        self.start_button.style().unpolish(self.start_button)
        self.start_button.style().polish(self.start_button)
        self.select_files_button.setEnabled(not scanning)
        self.select_directory_button.setEnabled(not scanning)
        if scanning:
            self.progress_bar.setRange(0, 0)  # 文件数未知前显示“忙碌”动画
            self.failure_button.hide()

    def set_progress(self, current: int, total: int) -> None:
        self.progress_bar.setRange(0, max(total, 1))
        self.progress_bar.setValue(current if total else 1)

    def set_status(self, text: str, level: str = "info") -> None:
        """level: info / success / error"""
        names = {"success": "StatusSuccess", "error": "StatusError"}
        self.status_label.setObjectName(names.get(level, "Muted"))
        self.status_label.style().unpolish(self.status_label)
        self.status_label.style().polish(self.status_label)
        self.status_label.setText(text)
        self.status_label.setToolTip(text)

    def set_failure_button_visible(self, visible: bool) -> None:
        self.failure_button.setVisible(visible)
