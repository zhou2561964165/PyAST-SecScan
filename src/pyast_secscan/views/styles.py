"""界面配色与 Qt 样式表（QSS）。所有颜色集中定义在这里，组件中不直接写颜色值。"""
from __future__ import annotations

from ..models.entities import Severity

COLORS = {
    "background": "#0F172A",
    "surface": "#1B2336",
    "surface_alt": "#233047",
    "input": "#0B1222",
    "border": "#334155",
    "text": "#F8FAFC",
    "text_muted": "#94A3B8",
    "text_disabled": "#64748B",
    "primary": "#22C55E",
    "primary_hover": "#16A34A",
    "on_primary": "#0F172A",
    "accent": "#38BDF8",
    "danger": "#F87171",
    "selection": "#1E3A5F",
    "highlight_line": "#4C1D24",
}

# 严重程度颜色（深色背景上对比度足够）；界面同时显示文字标签，不只依赖颜色
SEVERITY_COLORS = {
    Severity.HIGH: "#F87171",
    Severity.MEDIUM: "#FBBF24",
    Severity.LOW: "#60A5FA",
}

UI_FONT_FAMILY = "Microsoft YaHei UI"
CODE_FONT_FAMILIES = ["Cascadia Mono", "Consolas", "Courier New"]


def severity_label(severity: str) -> str:
    """例如 "High" -> "高危"。"""
    return Severity.LABELS.get(severity, severity)


def build_stylesheet() -> str:
    c = COLORS
    return f"""
    QMainWindow, QDialog {{ background: {c['background']}; }}
    QWidget {{ color: {c['text']}; font-size: 10pt; }}
    QLabel {{ background: transparent; }}
    QToolTip {{ background: {c['surface_alt']}; color: {c['text']}; border: 1px solid {c['border']}; padding: 4px; }}

    QFrame#Card {{ background: {c['surface']}; border: 1px solid {c['border']}; border-radius: 10px; }}
    QLabel#AppTitle {{ font-size: 17pt; font-weight: 700; }}
    QLabel#AppSubtitle, QLabel#Muted, QLabel#CardTitle {{ color: {c['text_muted']}; }}
    QLabel#SectionTitle {{ font-size: 11pt; font-weight: 600; }}
    QLabel#StatValue {{ font-size: 20pt; font-weight: 700; }}
    QLabel#FieldName {{ color: {c['text_muted']}; font-weight: 600; }}
    QLabel#StatusError {{ color: {c['danger']}; }}
    QLabel#StatusSuccess {{ color: {c['primary']}; }}
    QLabel#EmptyState {{ color: {c['text_muted']}; font-size: 11pt; }}

    QPushButton {{
        background: {c['surface_alt']}; border: 1px solid {c['border']}; border-radius: 6px;
        padding: 7px 16px; min-height: 22px;
    }}
    QPushButton:hover {{ background: {c['border']}; }}
    QPushButton:pressed {{ background: {c['input']}; }}
    QPushButton:focus {{ border: 1px solid {c['accent']}; }}
    QPushButton:disabled {{ color: {c['text_disabled']}; background: {c['surface']}; border-color: {c['surface_alt']}; }}
    QPushButton#PrimaryButton {{ background: {c['primary']}; color: {c['on_primary']}; font-weight: 700; border: none; }}
    QPushButton#PrimaryButton:hover {{ background: {c['primary_hover']}; }}
    QPushButton#PrimaryButton:focus {{ border: 2px solid {c['text']}; }}
    QPushButton#PrimaryButton:disabled {{ background: {c['surface_alt']}; color: {c['text_disabled']}; }}
    QPushButton#DangerButton {{ color: {c['danger']}; }}
    QPushButton#LinkButton {{ background: transparent; border: none; color: {c['accent']}; padding: 2px 4px; text-decoration: underline; }}

    QLineEdit, QComboBox {{
        background: {c['input']}; border: 1px solid {c['border']}; border-radius: 6px; padding: 6px 8px;
        selection-background-color: {c['selection']};
    }}
    QLineEdit:focus, QComboBox:focus {{ border: 1px solid {c['accent']}; }}
    QLineEdit[readOnly="true"] {{ color: {c['text_muted']}; }}
    QComboBox::drop-down {{ border: none; width: 22px; }}
    QComboBox QAbstractItemView {{
        background: {c['surface']}; border: 1px solid {c['border']}; selection-background-color: {c['selection']};
    }}

    QTableWidget {{
        background: {c['surface']}; alternate-background-color: #1F2940; gridline-color: {c['surface_alt']};
        border: 1px solid {c['border']}; border-radius: 8px;
        selection-background-color: {c['selection']}; selection-color: {c['text']};
    }}
    QTableWidget::item {{ padding: 4px; }}
    QHeaderView::section {{
        background: {c['surface_alt']}; color: {c['text_muted']}; padding: 6px 8px; border: none;
        border-bottom: 1px solid {c['border']}; font-weight: 600;
    }}
    QTableCornerButton::section {{ background: {c['surface_alt']}; border: none; }}

    QTabWidget::pane {{ border: none; }}
    QTabBar::tab {{
        background: transparent; color: {c['text_muted']}; padding: 8px 20px; margin-right: 4px;
        border-bottom: 2px solid transparent; font-weight: 600;
    }}
    QTabBar::tab:hover {{ color: {c['text']}; }}
    QTabBar::tab:selected {{ color: {c['text']}; border-bottom: 2px solid {c['primary']}; }}

    QProgressBar {{
        background: {c['input']}; border: 1px solid {c['border']}; border-radius: 6px;
        min-height: 12px; max-height: 12px; text-align: center; color: transparent;
    }}
    QProgressBar::chunk {{ background: {c['primary']}; border-radius: 5px; }}

    QPlainTextEdit#CodeView {{
        background: {c['input']}; border: 1px solid {c['border']}; border-radius: 6px;
        selection-background-color: {c['selection']};
    }}
    QScrollArea {{ background: transparent; border: none; }}
    QScrollArea > QWidget > QWidget {{ background: transparent; }}
    QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
    QScrollBar:horizontal {{ background: transparent; height: 10px; margin: 2px; }}
    QScrollBar::handle {{ background: {c['border']}; border-radius: 4px; min-height: 24px; min-width: 24px; }}
    QScrollBar::handle:hover {{ background: {c['text_disabled']}; }}
    QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
    QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}
    QSplitter::handle {{ background: transparent; }}
    QStatusBar {{ background: {c['surface']}; color: {c['text_muted']}; border-top: 1px solid {c['border']}; }}
    QMessageBox QLabel {{ min-width: 320px; }}
    """
