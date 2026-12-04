"""应用程序启动：创建 Model（数据库）、View（主窗口）、Controller（主控制器）并把它们组装起来。"""
from __future__ import annotations

import sys
from pathlib import Path

from PySide6.QtGui import QColor, QFont, QPalette
from PySide6.QtWidgets import QApplication, QMessageBox

from . import APP_NAME
from .controllers.main_controller import MainController
from .models.database import Database, DatabaseError
from .views.main_window import MainWindow
from .views.styles import COLORS, UI_FONT_FAMILY, build_stylesheet


def _dark_palette() -> QPalette:
    """与样式表配套的深色调色板，让对话框等原生控件的颜色保持一致。"""
    c = COLORS
    palette = QPalette()
    roles = {
        QPalette.ColorRole.Window: c["background"],
        QPalette.ColorRole.WindowText: c["text"],
        QPalette.ColorRole.Base: c["input"],
        QPalette.ColorRole.AlternateBase: c["surface"],
        QPalette.ColorRole.Text: c["text"],
        QPalette.ColorRole.Button: c["surface_alt"],
        QPalette.ColorRole.ButtonText: c["text"],
        QPalette.ColorRole.Highlight: c["selection"],
        QPalette.ColorRole.HighlightedText: c["text"],
        QPalette.ColorRole.ToolTipBase: c["surface_alt"],
        QPalette.ColorRole.ToolTipText: c["text"],
        QPalette.ColorRole.PlaceholderText: c["text_disabled"],
    }
    for role, color in roles.items():
        palette.setColor(role, QColor(color))
    return palette


def run(project_root: Path) -> int:
    app = QApplication.instance() or QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setStyle("Fusion")  # Fusion 风格对样式表的支持最完整，各版本 Windows 上显示一致
    app.setPalette(_dark_palette())
    app.setFont(QFont(UI_FONT_FAMILY, 10))
    app.setStyleSheet(build_stylesheet())

    data_dir = project_root / "data"
    reports_dir = project_root / "reports"
    try:
        database = Database(data_dir / "pyast_secscan.db")       # Model
    except DatabaseError as error:
        QMessageBox.critical(None, "数据库错误",
                             f"{error}\n\n可以把该数据库文件改名或删除后重新启动程序（原有扫描历史将无法读取）。")
        return 1

    window = MainWindow()                                        # View
    controller = MainController(                                 # Controller
        window,
        database,
        reports_dir=reports_dir,
        start_dir=project_root / "samples",
        excluded_paths=[data_dir, reports_dir],  # 扫描本项目目录时，跳过程序自己的数据库和报告目录
    )
    window.show()
    exit_code = app.exec()
    del controller
    return exit_code
