from __future__ import annotations

import threading
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path

from PySide6.QtCore import QObject, QThread, Signal

from hookhunter.core.engine import Analyzer
from hookhunter.core.models import AnalysisCancelled, FileReport
from hookhunter.network.discord import DeletionStatus, Webhook, delete_webhook


class AnalysisThread(QThread):
    file_started = Signal(str)
    progress_changed = Signal(int)
    file_finished = Signal(object)

    def __init__(
        self, analyzer: Analyzer, paths: Sequence[Path], parent: QObject | None = None
    ) -> None:
        super().__init__(parent)
        self._analyzer = analyzer
        self._paths = list(paths)
        self._cancelled = threading.Event()

    def cancel(self) -> None:
        self._cancelled.set()

    @property
    def was_cancelled(self) -> bool:
        return self._cancelled.is_set()

    def _check_cancel(self) -> None:
        if self._cancelled.is_set():
            raise AnalysisCancelled

    def run(self) -> None:
        total = len(self._paths)
        for index, path in enumerate(self._paths):
            self.file_started.emit(path.name)

            def report_progress(percent: int, done: int = index) -> None:
                self.progress_changed.emit((done * 100 + percent) // total)

            try:
                report = self._analyzer.analyze(path, report_progress, self._check_cancel)
            except AnalysisCancelled:
                return
            except Exception as exc:  # One malformed file must not stop the queue.
                report = FileReport(
                    path.name,
                    str(path),
                    datetime.now(timezone.utc),
                    error=f"Unexpected analysis error ({type(exc).__name__})",
                )
            self.file_finished.emit(report)


class DeletionThread(QThread):
    completed = Signal(object)

    def __init__(self, webhook: Webhook, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._webhook = webhook

    def run(self) -> None:
        try:
            status = delete_webhook(self._webhook)
        except Exception:  # The outcome must always reach the user.
            status = DeletionStatus.UNEXPECTED
        self.completed.emit(status)
