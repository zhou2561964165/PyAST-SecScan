"""扫描历史：显示数据库中保存的历次扫描记录。"""
from __future__ import annotations

from typing import Optional

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (QAbstractItemView, QHBoxLayout, QHeaderView, QLabel, QPushButton,
                               QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget)

from ..models.entities import ScanSession

HEADERS = ["扫描编号", "扫描时间", "扫描目标", "文件数", "解析成功", "解析失败", "风险数"]


class NumericItem(QTableWidgetItem):
    """按数值而不是按文本排序的单元格（否则 "10" 会排在 "9" 前面）。"""

    def __init__(self, value: int) -> None:
        super().__init__(str(value))
        self.setData(Qt.ItemDataRole.UserRole, value)
        self.setTextAlignment(Qt.AlignmentFlag.AlignCenter)

    def __lt__(self, other: QTableWidgetItem) -> bool:
        return self.data(Qt.ItemDataRole.UserRole) < other.data(Qt.ItemDataRole.UserRole)


class HistoryView(QWidget):
    """历史记录页。"""

    open_requested = Signal(int)
    delete_requested = Signal(int)
    refresh_requested = Signal()

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        hint = QLabel("双击一条记录，或选中后点击“打开所选记录”，即可查看当时的扫描结果。")
        hint.setObjectName("Muted")

        self.open_button = QPushButton("打开所选记录")
        self.open_button.setObjectName("PrimaryButton")
        self.delete_button = QPushButton("删除所选记录")
        self.delete_button.setObjectName("DangerButton")
        self.refresh_button = QPushButton("刷新")

        self.table = QTableWidget(0, len(HEADERS))
        self.table.setHorizontalHeaderLabels(HEADERS)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.setSortingEnabled(True)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)

        buttons = QHBoxLayout()
        buttons.addWidget(hint, 1)
        buttons.addWidget(self.refresh_button)
        buttons.addWidget(self.delete_button)
        buttons.addWidget(self.open_button)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 10, 0, 0)
        layout.addLayout(buttons)
        layout.addWidget(self.table, 1)

        self.open_button.clicked.connect(self._emit_open)
        self.table.itemDoubleClicked.connect(lambda _item: self._emit_open())
        self.delete_button.clicked.connect(self._emit_delete)
        self.refresh_button.clicked.connect(self.refresh_requested)
        self.table.itemSelectionChanged.connect(self._update_buttons)
        self._update_buttons()

    def show_sessions(self, sessions: list[ScanSession]) -> None:
        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(sessions))
        for row, s in enumerate(sessions):
            target = QTableWidgetItem(s.target_path)
            target.setToolTip(s.target_path)
            items = [NumericItem(s.scan_id), QTableWidgetItem(s.scan_time), target,
                     NumericItem(s.total_files), NumericItem(s.parsed_files),
                     NumericItem(s.failed_files), NumericItem(s.total_findings)]
            for column, item in enumerate(items):
                self.table.setItem(row, column, item)
        self.table.setSortingEnabled(True)
        self.table.sortItems(0, Qt.SortOrder.DescendingOrder)
        self._update_buttons()

    def selected_scan_id(self) -> Optional[int]:
        row = self.table.currentRow()
        if row < 0 or not self.table.selectionModel().hasSelection():
            return None
        return self.table.item(row, 0).data(Qt.ItemDataRole.UserRole)

    def _emit_open(self) -> None:
        scan_id = self.selected_scan_id()
        if scan_id is not None:
            self.open_requested.emit(scan_id)

    def _emit_delete(self) -> None:
        scan_id = self.selected_scan_id()
        if scan_id is not None:
            self.delete_requested.emit(scan_id)

    def _update_buttons(self) -> None:
        has_selection = self.selected_scan_id() is not None
        self.open_button.setEnabled(has_selection)
        self.delete_button.setEnabled(has_selection)
