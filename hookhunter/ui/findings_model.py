from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from PySide6.QtCore import (
    QAbstractTableModel,
    QModelIndex,
    QObject,
    QPersistentModelIndex,
    QSortFilterProxyModel,
    Qt,
)

from hookhunter.core.models import FileReport, Finding, Severity
from hookhunter.ui.theme import SEVERITY_COLORS

Index = QModelIndex | QPersistentModelIndex

COLUMNS = ("Severity", "Type", "Value", "File", "Count")
SEVERITY, KIND, VALUE, FILE, COUNT = range(len(COLUMNS))
_ROOT = QModelIndex()
SORT_ROLE = Qt.ItemDataRole.UserRole


@dataclass(frozen=True)
class Row:
    report: FileReport
    finding: Finding


class FindingsModel(QAbstractTableModel):
    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._rows: list[Row] = []

    def set_reports(self, reports: Sequence[FileReport]) -> None:
        self.beginResetModel()
        self._rows = [Row(report, finding) for report in reports for finding in report.findings]
        self.endResetModel()

    def append_report(self, report: FileReport) -> None:
        if report.findings:
            first = len(self._rows)
            self.beginInsertRows(QModelIndex(), first, first + len(report.findings) - 1)
            self._rows += [Row(report, finding) for finding in report.findings]
            self.endInsertRows()

    def row_at(self, index: int) -> Row:
        return self._rows[index]

    def rowCount(self, parent: Index = _ROOT) -> int:
        return 0 if parent.isValid() else len(self._rows)

    def columnCount(self, parent: Index = _ROOT) -> int:
        return 0 if parent.isValid() else len(COLUMNS)

    def headerData(
        self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole
    ) -> Any:
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return COLUMNS[section]
        return None

    def data(self, index: Index, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid():
            return None
        row, column = self._rows[index.row()], index.column()
        finding = row.finding
        if role in (Qt.ItemDataRole.DisplayRole, SORT_ROLE):
            if column == SEVERITY and role == SORT_ROLE:
                return int(finding.severity)
            return (
                finding.severity.label,
                finding.kind.label,
                finding.display_value,
                row.report.name,
                finding.count,
            )[column]
        if role == Qt.ItemDataRole.ForegroundRole and column == SEVERITY:
            return SEVERITY_COLORS[finding.severity]
        if role == Qt.ItemDataRole.TextAlignmentRole and column == COUNT:
            return int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        return None


class FindingsFilter(QSortFilterProxyModel):
    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._text = ""
        self._minimum = Severity.INFO
        self.setSortRole(SORT_ROLE)
        self.setSortCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)

    def set_text(self, text: str) -> None:
        self._text = text.strip().casefold()
        self.invalidate()

    def set_minimum_severity(self, severity: Severity) -> None:
        self._minimum = severity
        self.invalidate()

    def filterAcceptsRow(self, source_row: int, source_parent: Index) -> bool:
        model = self.sourceModel()
        assert isinstance(model, FindingsModel)
        row = model.row_at(source_row)
        finding = row.finding
        if finding.severity < self._minimum:
            return False
        if not self._text:
            return True
        haystack = f"{finding.kind.label}\n{finding.display_value}\n{row.report.name}"
        return self._text in haystack.casefold()
