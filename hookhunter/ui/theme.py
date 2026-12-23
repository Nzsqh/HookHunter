from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import QApplication

from hookhunter.core.models import Severity

_BACKGROUND = "#1b1d21"
_SURFACE = "#212429"
_RAISED = "#2a2e34"
_BORDER = "#363b43"
_TEXT = "#d9dce1"
_MUTED = "#969da8"
_ACCENT = "#6b9ac4"
_SELECTION = "#34485c"

SEVERITY_COLORS = {
    Severity.HIGH: QColor("#dc7f78"),
    Severity.MEDIUM: QColor("#d1aa67"),
    Severity.LOW: QColor("#8fb0cf"),
    Severity.INFO: QColor(_MUTED),
}

_STYLESHEET = f"""
QWidget {{ color: {_TEXT}; }}
QMainWindow, QDialog, QMessageBox {{ background: {_BACKGROUND}; }}
QLabel#muted {{ color: {_MUTED}; }}
QLabel#heading {{ font-weight: 600; }}
QFrame#dropArea {{
    background: {_SURFACE}; border: 1px dashed {_BORDER}; border-radius: 6px;
}}
QFrame#dropArea[active="true"] {{ border-color: {_ACCENT}; background: {_RAISED}; }}
QPushButton {{
    background: {_RAISED}; border: 1px solid {_BORDER}; border-radius: 4px; padding: 6px 14px;
}}
QPushButton:hover {{ border-color: {_ACCENT}; }}
QPushButton:focus {{ border-color: {_ACCENT}; }}
QPushButton:pressed {{ background: {_SURFACE}; }}
QPushButton:disabled {{ color: #666d77; background: {_SURFACE}; border-color: #2b2f35; }}
QLineEdit, QComboBox, QPlainTextEdit, QListWidget, QTableView {{
    background: {_SURFACE}; border: 1px solid {_BORDER}; border-radius: 4px;
    selection-background-color: {_SELECTION}; selection-color: {_TEXT};
}}
QLineEdit, QComboBox {{ padding: 5px 8px; }}
QLineEdit:focus, QComboBox:focus, QPlainTextEdit:focus,
QListWidget:focus, QTableView:focus {{ border-color: {_ACCENT}; }}
QComboBox QAbstractItemView {{
    background: {_RAISED}; border: 1px solid {_BORDER}; selection-background-color: {_SELECTION};
}}
QListWidget, QTableView {{ outline: 0; }}
QListWidget::item {{ padding: 6px 8px; }}
QListWidget::item:selected, QTableView::item:selected {{ background: {_SELECTION}; }}
QTableView {{ alternate-background-color: #24282d; }}
QTableView::item {{ padding: 0 8px; border: 0; }}
QHeaderView {{ background: {_SURFACE}; }}
QHeaderView::section {{
    background: {_SURFACE}; color: {_MUTED}; border: 0;
    border-bottom: 1px solid {_BORDER}; padding: 6px 8px;
}}
QProgressBar {{
    background: {_SURFACE}; border: 1px solid {_BORDER}; border-radius: 4px;
    text-align: center; min-height: 18px; max-height: 18px;
}}
QProgressBar::chunk {{ background: #3f6385; border-radius: 3px; }}
QCheckBox::indicator {{
    width: 14px; height: 14px; border: 1px solid {_MUTED}; border-radius: 3px;
    background: {_SURFACE};
}}
QCheckBox::indicator:focus {{ border-color: {_ACCENT}; }}
QCheckBox::indicator:checked {{ background: {_ACCENT}; border-color: {_TEXT}; }}
QSplitter::handle {{ background: transparent; }}
QToolTip {{ background: {_RAISED}; color: {_TEXT}; border: 1px solid {_BORDER}; padding: 4px; }}
"""


def apply_theme(app: QApplication) -> None:
    app.styleHints().setColorScheme(Qt.ColorScheme.Dark)
    app.setStyle("Fusion")
    palette = QPalette()
    for role, color in (
        (QPalette.ColorRole.Window, _BACKGROUND),
        (QPalette.ColorRole.Base, _SURFACE),
        (QPalette.ColorRole.AlternateBase, _RAISED),
        (QPalette.ColorRole.Button, _RAISED),
        (QPalette.ColorRole.Text, _TEXT),
        (QPalette.ColorRole.WindowText, _TEXT),
        (QPalette.ColorRole.ButtonText, _TEXT),
        (QPalette.ColorRole.PlaceholderText, _MUTED),
        (QPalette.ColorRole.Highlight, _SELECTION),
        (QPalette.ColorRole.HighlightedText, _TEXT),
        (QPalette.ColorRole.Link, _ACCENT),
    ):
        palette.setColor(role, QColor(color))
    app.setPalette(palette)
    app.setStyleSheet(_STYLESHEET)
