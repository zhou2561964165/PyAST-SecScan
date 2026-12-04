"""检测结果页：筛选栏 + 结果表格 + 详情面板。"""
from __future__ import annotations

from pathlib import Path
from typing import Optional

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor, QFont, QTextCursor, QTextFormat
from PySide6.QtWidgets import (QAbstractItemView, QComboBox, QFrame, QGridLayout, QHBoxLayout,
                               QHeaderView, QLabel, QLineEdit, QPlainTextEdit, QPushButton,
                               QScrollArea, QSplitter, QStackedWidget, QTableWidget, QTableWidgetItem,
                               QTextEdit, QVBoxLayout, QWidget)

from ..models.entities import Finding, Severity
from .styles import CODE_FONT_FAMILIES, COLORS, SEVERITY_COLORS, severity_label

HEADERS = ["严重程度", "规则ID", "规则名称", "文件名", "行号", "列号", "扫描编号"]
INDEX_ROLE = Qt.ItemDataRole.UserRole       # 第一列保存该行对应的 Finding 下标
SORT_ROLE = Qt.ItemDataRole.UserRole + 1    # 排序用的值


class SortableItem(QTableWidgetItem):
    """可以指定排序值的单元格：严重程度按 高>中>低 排序，行号按数值排序。"""

    def __init__(self, text: str, sort_value) -> None:
        super().__init__(text)
        self.setData(SORT_ROLE, sort_value)

    def __lt__(self, other: QTableWidgetItem) -> bool:
        mine, theirs = self.data(SORT_ROLE), other.data(SORT_ROLE)
        if mine is None or theirs is None:
            return super().__lt__(other)
        return mine < theirs


def code_font() -> QFont:
    font = QFont()
    font.setFamilies(CODE_FONT_FAMILIES)
    font.setStyleHint(QFont.StyleHint.Monospace)
    font.setPointSize(10)
    return font


class FindingDetailPanel(QFrame):
    """右侧详情面板：规则信息、源码（高亮被标记的行）、风险说明、修复建议。"""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("Card")

        self.placeholder = QLabel("在左侧表格中选择一条检测结果，\n这里会显示对应的源代码和风险说明。")
        self.placeholder.setObjectName("EmptyState")
        self.placeholder.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self.title_label = QLabel()
        self.title_label.setObjectName("SectionTitle")
        self.title_label.setWordWrap(True)
        self.severity_badge = QLabel()

        self.rule_value = self._value_label()
        self.file_value = self._value_label()
        self.location_value = self._value_label()

        meta = QGridLayout()
        meta.setHorizontalSpacing(12)
        meta.setVerticalSpacing(6)
        for row, (name, value) in enumerate([("规则", self.rule_value), ("源文件", self.file_value),
                                             ("位置", self.location_value)]):
            meta.addWidget(self._field_name(name), row, 0, Qt.AlignmentFlag.AlignTop)
            meta.addWidget(value, row, 1)
        meta.setColumnStretch(1, 1)

        self.code_view = QPlainTextEdit()
        self.code_view.setObjectName("CodeView")
        self.code_view.setReadOnly(True)
        self.code_view.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.code_view.setFont(code_font())
        self.code_view.setMinimumHeight(190)
        self.code_view.setAccessibleName("源代码")
        self.code_note = QLabel()
        self.code_note.setObjectName("Muted")
        self.code_note.setWordWrap(True)

        self.risk_value = self._value_label()
        self.fix_value = self._value_label()
        disclaimer = QLabel("说明：以上为基于 AST 模式匹配发现的潜在风险，是否真正可被利用需要结合代码上下文人工确认。")
        disclaimer.setObjectName("Muted")
        disclaimer.setWordWrap(True)

        header = QHBoxLayout()
        header.addWidget(self.title_label, 1)
        header.addWidget(self.severity_badge, 0, Qt.AlignmentFlag.AlignTop)

        content = QWidget()
        body = QVBoxLayout(content)
        body.setContentsMargins(0, 0, 4, 0)
        body.setSpacing(10)
        body.addLayout(header)
        body.addLayout(meta)
        body.addWidget(self._field_name("源代码"))
        body.addWidget(self.code_view)
        body.addWidget(self.code_note)
        body.addWidget(self._field_name("为什么被标记"))
        body.addWidget(self.risk_value)
        body.addWidget(self._field_name("修复建议"))
        body.addWidget(self.fix_value)
        body.addWidget(disclaimer)
        body.addStretch(1)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(content)

        self.stack = QStackedWidget()
        self.stack.addWidget(self.placeholder)
        self.stack.addWidget(scroll)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 12, 14)
        layout.addWidget(self.stack)

    @staticmethod
    def _value_label() -> QLabel:
        label = QLabel()
        label.setWordWrap(True)
        label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        return label

    @staticmethod
    def _field_name(text: str) -> QLabel:
        label = QLabel(text)
        label.setObjectName("FieldName")
        return label

    def clear(self) -> None:
        self.stack.setCurrentIndex(0)

    def show_finding(self, finding: Finding, context: list[tuple[int, str]]) -> None:
        """显示一条结果。context 为 [(行号, 代码), ...]；为空表示源文件已无法读取。"""
        color = SEVERITY_COLORS.get(finding.severity, COLORS["text"])
        self.title_label.setText(finding.rule_name)
        self.severity_badge.setText(f" {severity_label(finding.severity)} · {finding.severity} ")
        self.severity_badge.setStyleSheet(
            f"color: {color}; border: 1px solid {color}; border-radius: 4px; padding: 2px 6px; font-weight: 700;")
        self.rule_value.setText(f"{finding.rule_id}　·　{finding.cwe}")
        self.file_value.setText(finding.file_path)
        self.location_value.setText(f"第 {finding.line} 行，第 {finding.column} 列")
        self.risk_value.setText(finding.description)
        self.fix_value.setText(finding.recommendation)

        if not context:
            context = [(finding.line, finding.snippet)]
            self.code_note.setText("源文件当前无法读取（可能已被移动或删除），显示的是扫描时保存的代码。")
        else:
            self.code_note.setText(f"高亮行为第 {finding.line} 行，前后各显示若干行上下文。")
        self._show_code(context, finding.line)
        self.stack.setCurrentIndex(1)

    def _show_code(self, context: list[tuple[int, str]], target_line: int) -> None:
        width = len(str(context[-1][0]))
        text = "\n".join(f"{'▶' if n == target_line else ' '} {n:>{width}} │ {line}" for n, line in context)
        self.code_view.setPlainText(text)

        target_index = next((i for i, (n, _) in enumerate(context) if n == target_line), 0)
        block = self.code_view.document().findBlockByNumber(target_index)
        selection = QTextEdit.ExtraSelection()
        selection.format.setBackground(QColor(COLORS["highlight_line"]))
        selection.format.setProperty(QTextFormat.Property.FullWidthSelection, True)
        selection.cursor = QTextCursor(block)
        self.code_view.setExtraSelections([selection])
        self.code_view.setTextCursor(QTextCursor(block))
        self.code_view.centerCursor()

    def highlighted_line_text(self) -> str:
        """返回当前高亮的那一行文本（供测试和调试使用）。"""
        selections = self.code_view.extraSelections()
        return selections[0].cursor.block().text() if selections else ""


class FindingsView(QWidget):
    """检测结果页。筛选条件变化、选中结果、导出按钮都通过信号交给 Controller 处理。"""

    filter_changed = Signal(str, str, str)  # (严重程度, 规则ID, 路径关键字)；空字符串表示全部
    finding_selected = Signal(object)        # Finding
    export_csv_clicked = Signal()
    export_json_clicked = Signal()

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._findings: list[Finding] = []

        self.severity_combo = QComboBox()
        self.severity_combo.addItem("全部严重程度", "")
        for level in Severity.ALL:
            self.severity_combo.addItem(f"{severity_label(level)}（{level}）", level)
        self.severity_combo.setAccessibleName("按严重程度筛选")

        self.rule_combo = QComboBox()
        self.rule_combo.addItem("全部规则", "")
        self.rule_combo.setAccessibleName("按规则筛选")

        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("按文件路径搜索…")
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.setAccessibleName("按文件路径搜索")

        self.count_label = QLabel()
        self.count_label.setObjectName("Muted")
        self.export_csv_button = QPushButton("导出 CSV")
        self.export_json_button = QPushButton("导出 JSON")

        toolbar = QHBoxLayout()
        toolbar.setSpacing(8)
        toolbar.addWidget(self.severity_combo)
        toolbar.addWidget(self.rule_combo)
        toolbar.addWidget(self.search_edit, 1)
        toolbar.addWidget(self.count_label)
        toolbar.addSpacing(8)
        toolbar.addWidget(self.export_csv_button)
        toolbar.addWidget(self.export_json_button)

        self.table = QTableWidget(0, len(HEADERS))
        self.table.setHorizontalHeaderLabels(HEADERS)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.setWordWrap(False)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)

        self.empty_label = QLabel()
        self.empty_label.setObjectName("EmptyState")
        self.empty_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty_label.setWordWrap(True)

        self.table_stack = QStackedWidget()
        self.table_stack.addWidget(self.empty_label)
        self.table_stack.addWidget(self.table)

        self.detail_panel = FindingDetailPanel()

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(self.table_stack)
        splitter.addWidget(self.detail_panel)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        splitter.setSizes([760, 520])
        splitter.setChildrenCollapsible(False)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 10, 0, 0)
        layout.setSpacing(10)
        layout.addLayout(toolbar)
        layout.addWidget(splitter, 1)

        self.severity_combo.currentIndexChanged.connect(self._emit_filter)
        self.rule_combo.currentIndexChanged.connect(self._emit_filter)
        self.search_edit.textChanged.connect(self._emit_filter)
        self.table.itemSelectionChanged.connect(self._emit_selection)
        self.export_csv_button.clicked.connect(self.export_csv_clicked)
        self.export_json_button.clicked.connect(self.export_json_clicked)

        self.show_findings([], None, 0, "暂无检测结果。\n请在上方选择 Python 文件或项目目录，然后点击“开始扫描”。")

    # ---------- 供 Controller 调用的方法 ----------
    def set_rule_options(self, rules: list[tuple[str, str]]) -> None:
        for rule_id, name in rules:
            self.rule_combo.addItem(f"{rule_id} {name}", rule_id)

    def current_filter(self) -> tuple[str, str, str]:
        return (self.severity_combo.currentData(), self.rule_combo.currentData(), self.search_edit.text())

    def reset_filters(self) -> None:
        """切换到新的扫描结果时清空筛选条件（不触发 filter_changed 信号）。"""
        for widget in (self.severity_combo, self.rule_combo, self.search_edit):
            widget.blockSignals(True)
        self.severity_combo.setCurrentIndex(0)
        self.rule_combo.setCurrentIndex(0)
        self.search_edit.clear()
        for widget in (self.severity_combo, self.rule_combo, self.search_edit):
            widget.blockSignals(False)

    def show_findings(self, findings: list[Finding], scan_id: Optional[int], total: int,
                      empty_message: str = "") -> None:
        """显示（已经筛选过的）结果列表；total 是筛选前的总数。"""
        self._findings = list(findings)
        self.count_label.setText(f"显示 {len(findings)} / {total} 条")

        # 重新填充表格期间屏蔽信号：否则 Qt 会保留原来的“当前行”，
        # 自动选中一条用户没有点击过的结果并显示它的详情
        self.table.blockSignals(True)
        self.table.selectionModel().blockSignals(True)
        self.table.setSortingEnabled(False)
        self.table.clearSelection()
        self.table.setRowCount(len(findings))
        scan_text = f"#{scan_id}" if scan_id is not None else "未保存"
        for row, f in enumerate(findings):
            severity_item = SortableItem(f"{severity_label(f.severity)}（{f.severity}）",
                                         Severity.ORDER.get(f.severity, 0))
            severity_item.setForeground(QColor(SEVERITY_COLORS.get(f.severity, COLORS["text"])))
            severity_item.setData(INDEX_ROLE, row)
            bold = severity_item.font()
            bold.setBold(True)
            severity_item.setFont(bold)

            file_item = SortableItem(Path(f.file_path).name, f.file_path.lower())
            file_item.setToolTip(f.file_path)
            items = [severity_item, QTableWidgetItem(f.rule_id), QTableWidgetItem(f.rule_name), file_item,
                     SortableItem(str(f.line), f.line), SortableItem(str(f.column), f.column),
                     QTableWidgetItem(scan_text)]
            for column in (4, 5, 6):
                items[column].setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            for column, item in enumerate(items):
                self.table.setItem(row, column, item)
        self.table.setSortingEnabled(True)
        # 默认按严重程度从高到低排列；Qt 使用稳定排序，同一级别内保持原来的文件、行号顺序
        self.table.sortItems(0, Qt.SortOrder.DescendingOrder)
        self.table.clearSelection()
        self.table.setCurrentCell(-1, -1)  # 清除“当前行”，下次点击任意一行都会触发选中
        self.table.selectionModel().blockSignals(False)
        self.table.blockSignals(False)
        self.detail_panel.clear()

        if findings:
            self.table_stack.setCurrentWidget(self.table)
        else:
            self.empty_label.setText(empty_message or "没有符合筛选条件的检测结果。")
            self.table_stack.setCurrentWidget(self.empty_label)

    def show_detail(self, finding: Finding, context: list[tuple[int, str]]) -> None:
        self.detail_panel.show_finding(finding, context)

    def select_row(self, row: int) -> None:
        self.table.selectRow(row)

    def row_count(self) -> int:
        return self.table.rowCount() if self.table_stack.currentWidget() is self.table else 0

    # ---------- 内部：把界面事件转换成信号 ----------
    def _emit_filter(self, *_args) -> None:
        self.filter_changed.emit(*self.current_filter())

    def _emit_selection(self) -> None:
        row = self.table.currentRow()
        if row < 0 or not self.table.selectionModel().hasSelection():
            return
        index = self.table.item(row, 0).data(INDEX_ROLE)
        self.finding_selected.emit(self._findings[index])
