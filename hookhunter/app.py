from __future__ import annotations

from collections.abc import Sequence

from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication

from hookhunter import APP_NAME, __version__
from hookhunter.core.engine import Analyzer
from hookhunter.core.yara_scan import RuleSet
from hookhunter.paths import asset, rule_directories
from hookhunter.ui.main_window import MainWindow
from hookhunter.ui.theme import apply_theme


def run(argv: Sequence[str]) -> int:
    app = QApplication(list(argv))
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(__version__)
    app.setWindowIcon(QIcon(str(asset("hookhunter.ico"))))
    apply_theme(app)

    window = MainWindow(Analyzer(RuleSet.load(rule_directories())))
    window.show()
    return app.exec()
