"""仪表盘：显示文件数、解析成功数和各严重程度的风险数量。"""
from __future__ import annotations

from typing import Optional

from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QVBoxLayout, QWidget

from ..models.entities import Severity
from .styles import COLORS, SEVERITY_COLORS


class StatCard(QFrame):
    """一个统计卡片：标题 + 数值。"""

    def __init__(self, title: str, color: Optional[str] = None, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("Card")
        self.title_label = QLabel(title)
        self.title_label.setObjectName("CardTitle")
        self.value_label = QLabel("0")
        self.value_label.setObjectName("StatValue")
        if color:
            self.value_label.setStyleSheet(f"color: {color};")

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 12)
        layout.setSpacing(2)
        layout.addWidget(self.title_label)
        layout.addWidget(self.value_label)

    def set_value(self, value: int) -> None:
        self.value_label.setText(str(value))
        self.setAccessibleName(f"{self.title_label.text()}：{value}")


class DashboardView(QWidget):
    """仪表盘区域。"""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.caption_label = QLabel("当前没有扫描结果")
        self.caption_label.setObjectName("Muted")

        self.total_files_card = StatCard("扫描文件数")
        self.parsed_files_card = StatCard("解析成功", COLORS["primary"])
        self.findings_card = StatCard("潜在风险总数", COLORS["accent"])
        self.high_card = StatCard("高危", SEVERITY_COLORS[Severity.HIGH])
        self.medium_card = StatCard("中危", SEVERITY_COLORS[Severity.MEDIUM])
        self.low_card = StatCard("低危", SEVERITY_COLORS[Severity.LOW])

        cards = QHBoxLayout()
        cards.setSpacing(10)
        for card in (self.total_files_card, self.parsed_files_card, self.findings_card,
                     self.high_card, self.medium_card, self.low_card):
            cards.addWidget(card, 1)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)
        layout.addWidget(self.caption_label)
        layout.addLayout(cards)

    def update_stats(self, total_files: int, parsed_files: int, total_findings: int,
                     high: int, medium: int, low: int, caption: str) -> None:
        self.total_files_card.set_value(total_files)
        self.parsed_files_card.set_value(parsed_files)
        self.findings_card.set_value(total_findings)
        self.high_card.set_value(high)
        self.medium_card.set_value(medium)
        self.low_card.set_value(low)
        self.caption_label.setText(caption)
