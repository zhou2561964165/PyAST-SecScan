"""后台扫描任务：在 QThread 中运行，避免扫描大目录时界面卡死。

线程安全要点：
- 工作对象只调用 Model 层的 scan_targets()，不直接操作任何界面控件；
- 进度和结果通过 Qt 信号发出。接收方（MainController）属于主线程，
  Qt 会自动使用“队列连接”，把槽函数放到主线程执行，所以更新界面是安全的。
"""
from __future__ import annotations

from typing import Iterable

from PySide6.QtCore import QObject, Signal, Slot

from ..models.scanner import ScanTargetError, scan_targets


class ScanWorker(QObject):
    progress = Signal(int, int, str)  # (当前第几个, 总数, 文件路径)
    completed = Signal(object)        # ScanResult
    failed = Signal(str)              # 错误信息

    def __init__(self, targets: Iterable[str], excluded_paths: Iterable[str] = ()) -> None:
        super().__init__()
        self._targets = list(targets)
        self._excluded_paths = list(excluded_paths)
        self._cancel_requested = False

    def cancel(self) -> None:
        """请求停止。扫描会在处理完当前文件后停下。"""
        self._cancel_requested = True

    @Slot()
    def run(self) -> None:
        try:
            result = scan_targets(
                self._targets,
                progress_callback=self.progress.emit,
                excluded_paths=self._excluded_paths,
                should_cancel=lambda: self._cancel_requested,
            )
        except ScanTargetError as error:
            self.failed.emit(str(error))
        except Exception as error:  # 兜底：任何意外异常都要通知界面，不能让线程悄悄结束
            self.failed.emit(f"扫描过程中发生意外错误：{type(error).__name__}: {error}")
        else:
            self.completed.emit(result)
