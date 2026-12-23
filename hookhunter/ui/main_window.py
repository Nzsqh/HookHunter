from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from PySide6.QtCore import QModelIndex, QPoint, QSize, Qt
from PySide6.QtGui import QAction, QCloseEvent, QFontDatabase, QKeySequence
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSizePolicy,
    QSplitter,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from hookhunter import APP_NAME
from hookhunter.core.engine import Analyzer
from hookhunter.core.models import FileReport, IndicatorKind, Severity
from hookhunter.core.report import write_report
from hookhunter.network.discord import DeletionStatus, Webhook
from hookhunter.ui import findings_model as columns
from hookhunter.ui.delete_dialog import DeleteWebhookDialog
from hookhunter.ui.drop_area import DropArea
from hookhunter.ui.findings_model import FindingsFilter, FindingsModel, Row
from hookhunter.ui.workers import AnalysisThread, DeletionThread

_NOTICE = (
    "Static indicators only. A result shows that data is present in a file, "
    "not that a network connection was made."
)


class MainWindow(QMainWindow):
    def __init__(self, analyzer: Analyzer) -> None:
        super().__init__()
        self._analyzer = analyzer
        self._reports: dict[str, FileReport] = {}
        self._queue: list[Path] = []
        self._analysis: AnalysisThread | None = None
        self._deletion: DeletionThread | None = None

        self.setWindowTitle(APP_NAME)
        self.resize(1120, 720)
        self.setMinimumSize(720, 520)
        self._build_ui()
        self._update_actions()

    # Construction

    def _build_ui(self) -> None:
        self._drop_area = DropArea()
        self._drop_area.paths_dropped.connect(self.add_paths)
        self._drop_area.browse_requested.connect(self._browse)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setHandleWidth(12)
        splitter.setChildrenCollapsible(False)
        splitter.addWidget(self._build_file_panel())
        splitter.addWidget(self._build_result_panel())
        splitter.setStretchFactor(0, 0)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([230, 860])

        root = QWidget()
        layout = QVBoxLayout(root)
        layout.setContentsMargins(16, 16, 16, 12)
        layout.setSpacing(12)
        layout.addWidget(self._drop_area)
        layout.addWidget(splitter, 1)
        layout.addLayout(self._build_footer())
        self.setCentralWidget(root)

    def _build_file_panel(self) -> QWidget:
        heading = QLabel("Files")
        heading.setObjectName("heading")
        self._files = QListWidget()
        self._files.setAccessibleName("Analysed files")
        self._files.setTextElideMode(Qt.TextElideMode.ElideMiddle)
        self._files.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._files.currentItemChanged.connect(lambda *_: self._show_selected_file())

        panel = QWidget()
        panel.setMinimumWidth(170)
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(heading)
        layout.addWidget(self._files)
        return panel

    def _build_result_panel(self) -> QWidget:
        self._search = QLineEdit()
        self._search.setPlaceholderText("Filter by value, type or file")
        self._search.setClearButtonEnabled(True)
        self._severity = QComboBox()
        self._severity.setAccessibleName("Minimum severity")
        for label, severity in (
            ("All severities", Severity.INFO),
            ("Low and above", Severity.LOW),
            ("Medium and above", Severity.MEDIUM),
            ("High only", Severity.HIGH),
        ):
            self._severity.addItem(label, int(severity))
        filters = QHBoxLayout()
        filters.addWidget(self._search, 1)
        filters.addWidget(self._severity)

        self._model = FindingsModel(self)
        self._filter = FindingsFilter(self)
        self._filter.setSourceModel(self._model)
        self._search.textChanged.connect(self._filter.set_text)
        self._severity.currentIndexChanged.connect(
            lambda _index: self._filter.set_minimum_severity(
                Severity(self._severity.currentData())
            )
        )

        self._table = self._build_table()
        self._details = QPlainTextEdit()
        self._details.setReadOnly(True)
        self._details.setAccessibleName("Details")
        self._details.setPlaceholderText("Select a file or a result to see its details.")
        self._details.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        self._details.setMinimumHeight(90)

        vertical = QSplitter(Qt.Orientation.Vertical)
        vertical.setHandleWidth(10)
        vertical.setChildrenCollapsible(False)
        vertical.addWidget(self._table)
        vertical.addWidget(self._details)
        vertical.setStretchFactor(0, 3)
        vertical.setStretchFactor(1, 1)
        vertical.setSizes([300, 170])

        notice = QLabel(_NOTICE)
        notice.setObjectName("muted")
        notice.setWordWrap(True)

        panel = QWidget()
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addLayout(filters)
        layout.addWidget(notice)
        layout.addWidget(vertical, 1)
        return panel

    def _build_table(self) -> QTableView:
        table = QTableView()
        table.setAccessibleName("Indicators")
        table.setModel(self._filter)
        table.setSortingEnabled(True)
        table.sortByColumn(columns.SEVERITY, Qt.SortOrder.DescendingOrder)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        table.setAlternatingRowColors(True)
        table.setShowGrid(False)
        table.setWordWrap(False)
        table.verticalHeader().hide()
        table.verticalHeader().setDefaultSectionSize(30)
        header = table.horizontalHeader()
        header.setHighlightSections(False)
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        header.setSectionResizeMode(columns.VALUE, QHeaderView.ResizeMode.Stretch)
        for column, width in (
            (columns.SEVERITY, 90),
            (columns.KIND, 170),
            (columns.FILE, 150),
            (columns.COUNT, 70),
        ):
            table.setColumnWidth(column, width)
        table.selectionModel().selectionChanged.connect(lambda *_: self._selection_changed())

        copy = QAction("Copy value", table)
        copy.setShortcut(QKeySequence.StandardKey.Copy)
        copy.setShortcutContext(Qt.ShortcutContext.WidgetShortcut)
        copy.triggered.connect(self._copy_value)
        table.addAction(copy)
        table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        table.customContextMenuRequested.connect(self._open_context_menu)
        self._copy_action = copy
        return table

    def _build_footer(self) -> QVBoxLayout:
        self._progress = QProgressBar()
        self._progress.setRange(0, 100)
        self._status = QLabel("Ready")
        self._status.setTextFormat(Qt.TextFormat.PlainText)
        # Long file names must not force the window to grow.
        self._status.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)

        self._cancel_button = QPushButton("Cancel")
        self._cancel_button.clicked.connect(self._cancel)
        self._clear_button = QPushButton("Clear")
        self._clear_button.clicked.connect(self._clear)
        self._delete_button = QPushButton("Delete webhook...")
        self._delete_button.clicked.connect(self._delete_webhook)
        self._export_button = QPushButton("Export report...")
        self._export_button.clicked.connect(self._export)

        row = QHBoxLayout()
        row.addWidget(self._status, 1)
        for button in (
            self._cancel_button, self._clear_button, self._delete_button, self._export_button
        ):
            row.addWidget(button)
        layout = QVBoxLayout()
        layout.setSpacing(8)
        layout.addWidget(self._progress)
        layout.addLayout(row)
        return layout

    # Analysis

    def _browse(self) -> None:
        names, _ = QFileDialog.getOpenFileNames(self, "Select files to analyse")
        if names:
            self.add_paths([Path(name) for name in names])

    def add_paths(self, paths: Iterable[Path]) -> None:
        candidates = list(dict.fromkeys(paths))
        files = [path for path in candidates if not path.is_dir()]
        self._queue += [path for path in files if path not in self._queue]
        if len(files) < len(candidates):
            self._status.setText("Folders are not supported and were ignored.")
        if self._queue and self._analysis is None:
            self._start_analysis()

    def _start_analysis(self) -> None:
        thread = AnalysisThread(self._analyzer, self._queue, self)
        self._queue = []
        thread.file_started.connect(lambda name: self._status.setText(f"Analysing {name}"))
        thread.progress_changed.connect(self._progress.setValue)
        thread.file_finished.connect(self._add_report)
        thread.finished.connect(self._analysis_finished)
        self._analysis = thread
        self._progress.setValue(0)
        self._update_actions()
        thread.start()

    def _add_report(self, report: FileReport) -> None:
        if self._files.count() == 0:
            self._files.addItem("All files")
            self._files.setCurrentRow(0)
        is_new = report.path not in self._reports
        self._reports[report.path] = report
        if report.error:
            summary = "could not be analysed"
        elif not report.findings:
            summary = "no indicators"
        else:
            count = len(report.findings)
            summary = f"{count} indicator{'s' if count != 1 else ''}"

        item = self._find_item(report.path)
        if item is None:
            item = QListWidgetItem()
            item.setData(Qt.ItemDataRole.UserRole, report.path)
            item.setSizeHint(QSize(0, 2 * self.fontMetrics().height() + 14))
            self._files.addItem(item)
        item.setText(f"{report.name}\n{summary}")
        if self._files.currentRow() == 0 and is_new:
            self._model.append_report(report)
        elif self._files.currentItem() is item or self._files.currentRow() == 0:
            self._show_selected_file()

    def _find_item(self, path: str) -> QListWidgetItem | None:
        for index in range(self._files.count()):
            item = self._files.item(index)
            if item.data(Qt.ItemDataRole.UserRole) == path:
                return item
        return None

    def _analysis_finished(self) -> None:
        assert self._analysis is not None
        cancelled = self._analysis.was_cancelled
        self._analysis.deleteLater()
        self._analysis = None
        if self._queue:
            self._start_analysis()
            return
        failed = sum(1 for report in self._reports.values() if report.error)
        done = len(self._reports) - failed
        if cancelled:
            self._progress.setValue(0)
            self._status.setText("Analysis cancelled")
        else:
            text = f"{done} file{'s' if done != 1 else ''} analysed"
            self._status.setText(f"{text}, {failed} failed" if failed else text)
        self._update_actions()

    def _cancel(self) -> None:
        if self._analysis is not None:
            self._queue = []
            self._analysis.cancel()
            self._cancel_button.setEnabled(False)
            self._status.setText("Cancelling...")

    def _clear(self) -> None:
        self._reports.clear()
        self._files.clear()
        self._show_selected_file()
        self._progress.setValue(0)
        self._status.setText("Ready")
        self._update_actions()

    # Results

    def _selected_report(self) -> FileReport | None:
        item = self._files.currentItem()
        return self._reports.get(item.data(Qt.ItemDataRole.UserRole)) if item else None

    def _selected_row(self) -> Row | None:
        indexes = self._table.selectionModel().selectedRows()
        if not indexes:
            return None
        return self._model.row_at(self._filter.mapToSource(indexes[0]).row())

    def _show_selected_file(self) -> None:
        report = self._selected_report()
        self._model.set_reports([report] if report else list(self._reports.values()))
        self._selection_changed()

    def _selection_changed(self) -> None:
        row = self._selected_row()
        report = row.report if row else self._selected_report()
        lines = _describe_result(row) if row else []
        if report:
            lines += _describe_file(report)
        self._details.setPlainText("\n".join(lines))
        self._update_actions()

    def _open_context_menu(self, position: QPoint) -> None:
        index: QModelIndex = self._table.indexAt(position)
        if index.isValid():
            menu = QMenu(self)
            menu.addAction(self._copy_action)
            menu.exec(self._table.viewport().mapToGlobal(position))

    def _copy_value(self) -> None:
        row = self._selected_row()
        if row:
            QApplication.clipboard().setText(row.finding.display_value)

    def _update_actions(self) -> None:
        busy = self._analysis is not None
        row = self._selected_row()
        is_webhook = row is not None and row.finding.kind is IndicatorKind.DISCORD_WEBHOOK
        self._cancel_button.setEnabled(busy)
        self._clear_button.setEnabled(not busy and bool(self._reports))
        self._export_button.setEnabled(not busy and bool(self._reports))
        self._delete_button.setEnabled(is_webhook and self._deletion is None)

    # Export

    def _export(self) -> None:
        name, chosen = QFileDialog.getSaveFileName(
            self,
            "Export report",
            "hookhunter-report.json",
            "JSON report (*.json);;Text report (*.txt)",
        )
        if not name:
            return
        path = Path(name)
        if path.suffix.lower() not in {".json", ".txt"}:
            path = path.with_name(path.name + (".txt" if "*.txt" in chosen else ".json"))
            if path.exists() and not self._confirm_overwrite(path):
                return
        if str(path.resolve()) in {str(Path(key).resolve()) for key in self._reports}:
            self._message("The report cannot replace an analysed file.")
            return
        try:
            write_report(path, list(self._reports.values()))
        except OSError as exc:
            self._message(f"The report could not be saved: {exc.strerror or exc}")
            return
        self._status.setText(f"Report saved as {path.name}")

    def _confirm_overwrite(self, path: Path) -> bool:
        box = self._message_box(f"{path.name} already exists. Replace it?")
        box.setStandardButtons(
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        box.setDefaultButton(QMessageBox.StandardButton.No)
        return box.exec() == QMessageBox.StandardButton.Yes

    # Webhook deletion

    def _delete_webhook(self) -> None:
        row = self._selected_row()
        if row is None or row.finding.kind is not IndicatorKind.DISCORD_WEBHOOK:
            return
        webhook = Webhook.parse(row.finding.secret_value)
        if DeleteWebhookDialog(webhook, self).exec() != DeleteWebhookDialog.DialogCode.Accepted:
            return
        self._deletion = DeletionThread(webhook, self)
        self._deletion.completed.connect(self._deletion_completed)
        self._deletion.finished.connect(self._deletion_finished)
        self._status.setText("Sending the deletion request to Discord")
        self._update_actions()
        self._deletion.start()

    def _deletion_completed(self, status: DeletionStatus) -> None:
        self._status.setText(status.value)
        self._message(status.value)

    def _deletion_finished(self) -> None:
        if self._deletion is not None:
            self._deletion.deleteLater()
            self._deletion = None
        self._update_actions()

    # Helpers

    def _message_box(self, text: str) -> QMessageBox:
        box = QMessageBox(self)
        box.setWindowTitle(APP_NAME)
        box.setTextFormat(Qt.TextFormat.PlainText)
        box.setText(text)
        return box

    def _message(self, text: str) -> None:
        self._message_box(text).exec()

    def closeEvent(self, event: QCloseEvent) -> None:
        self._queue = []
        self.hide()
        if self._analysis is not None:
            self._analysis.cancel()
            self._analysis.wait()
        if self._deletion is not None:
            self._deletion.wait()
        event.accept()


def _describe_result(row: Row) -> list[str]:
    finding = row.finding
    offsets = ", ".join(f"0x{offset:X}" for offset in finding.offsets) or "n/a"
    return [
        f"Value      {finding.display_value}",
        f"Severity   {finding.severity.label} - {finding.reason}",
        "Evidence   Static indicator, network communication not confirmed",
        f"Source     {', '.join(finding.sources)}",
        f"Offsets    {offsets}",
        "",
    ]


def _describe_file(report: FileReport) -> list[str]:
    lines = [f"File       {report.name}"]
    if report.size is not None:
        lines.append(f"Size       {report.size:,} bytes")
    if report.hashes:
        lines += [
            f"MD5        {report.hashes.md5}",
            f"SHA-1      {report.hashes.sha1}",
            f"SHA-256    {report.hashes.sha256}",
        ]
    if report.error:
        lines.append(f"Error      {report.error}")
    lines += [f"Warning    {warning}" for warning in report.warnings]
    return lines
