from __future__ import annotations

import time
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from PySide6.QtCore import QMimeData, QPointF, Qt, QUrl
from PySide6.QtGui import QDropEvent
from PySide6.QtWidgets import QApplication

from hookhunter.core.engine import Analyzer
from hookhunter.core.models import IndicatorKind, Severity
from hookhunter.network.discord import DeletionStatus, Webhook
from hookhunter.paths import asset
from hookhunter.ui import main_window, workers
from hookhunter.ui.delete_dialog import DeleteWebhookDialog
from hookhunter.ui.main_window import MainWindow
from hookhunter.ui.theme import apply_theme
from tests.conftest import WEBHOOK_ID, WEBHOOK_TOKEN, WEBHOOK_URL


@pytest.fixture(scope="session")
def app() -> QApplication:
    instance = QApplication.instance() or QApplication([])
    assert isinstance(instance, QApplication)
    apply_theme(instance)
    return instance


@pytest.fixture
def window(app: QApplication, analyzer: Analyzer) -> Iterator[MainWindow]:
    instance = MainWindow(analyzer)
    instance.show()
    yield instance
    instance.close()


def _wait(app: QApplication, condition: Callable[[], bool], timeout: float = 20) -> None:
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        app.processEvents()
        time.sleep(0.005)
    app.processEvents()


def _select_webhook(window: MainWindow) -> None:
    for index in range(window._filter.rowCount()):
        window._table.selectRow(index)
        row = window._selected_row()
        if row and row.finding.kind is IndicatorKind.DISCORD_WEBHOOK:
            return
    raise AssertionError("no webhook in the table")


def test_drop_analyse_filter_and_clear(
    app: QApplication, window: MainWindow, tmp_path: Path
) -> None:
    first, second = tmp_path / "first file.txt", tmp_path / "second.txt"
    first.write_text(f"{WEBHOOK_URL}\nplain.example.com")
    second.write_text("nothing here")
    mime = QMimeData()
    mime.setUrls([QUrl.fromLocalFile(str(path)) for path in (first, second, tmp_path)])
    event = QDropEvent(
        QPointF(5, 5), Qt.DropAction.CopyAction, mime,
        Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier,
    )
    window._drop_area.dropEvent(event)
    _wait(app, lambda: window._analysis is None)

    assert window._status.text() == "2 files analysed"
    assert window._progress.value() == 100
    assert window._files.count() == 3
    assert window._filter.rowCount() == 3

    window._severity.setCurrentIndex(window._severity.findData(int(Severity.HIGH)))
    assert window._filter.rowCount() == 2
    window._search.setText("webhook_url")
    assert window._filter.rowCount() == 1
    window._search.clear()
    _select_webhook(window)
    assert WEBHOOK_TOKEN not in window._details.toPlainText()
    window._copy_action.trigger()
    assert "[redacted" in app.clipboard().text()

    window._files.setCurrentRow(2)
    assert window._filter.rowCount() == 0
    assert "SHA-256" in window._details.toPlainText()
    window._clear()
    assert window._files.count() == 0 and not window._export_button.isEnabled()


def test_files_added_during_an_analysis_are_queued(
    app: QApplication, window: MainWindow, tmp_path: Path
) -> None:
    paths = [tmp_path / f"{index}.txt" for index in range(3)]
    for path in paths:
        path.write_text("a.example.com")
    for path in paths:
        window.add_paths([path])
    _wait(app, lambda: window._analysis is None)
    assert len(window._reports) == 3
    window.add_paths([paths[0]])
    _wait(app, lambda: window._analysis is None)
    assert len(window._reports) == 3 and window._model.rowCount() == 3


def test_interface_stays_responsive_and_cancels(
    app: QApplication, window: MainWindow, tmp_path: Path
) -> None:
    path = tmp_path / "large.bin"
    path.write_bytes(bytes(range(256)) * (128 * 1024 * 4))
    window.add_paths([path])
    longest = 0.0
    started = time.monotonic()
    while window._analysis is not None and time.monotonic() - started < 1.5:
        before = time.monotonic()
        app.processEvents()
        time.sleep(0.001)
        longest = max(longest, time.monotonic() - before)
    assert longest < 0.5
    window._cancel()
    _wait(app, lambda: window._analysis is None)
    assert window._status.text() == "Analysis cancelled"


def test_dialog_requires_both_confirmations(app: QApplication) -> None:
    dialog = DeleteWebhookDialog(Webhook.parse(WEBHOOK_URL))
    dialog.accept()
    assert dialog.result() != DeleteWebhookDialog.DialogCode.Accepted
    dialog.confirmation.setText(WEBHOOK_ID)
    assert not dialog.delete_button.isEnabled()
    dialog.ownership.setChecked(True)
    assert dialog.delete_button.isEnabled()
    dialog.confirmation.setText("123")
    assert not dialog.delete_button.isEnabled()


@pytest.mark.parametrize("confirmed", [True, False])
def test_deletion_only_happens_after_confirmation(
    app: QApplication,
    window: MainWindow,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    confirmed: bool,
) -> None:
    path = tmp_path / "webhook.txt"
    path.write_text(WEBHOOK_URL)
    window.add_paths([path])
    _wait(app, lambda: window._analysis is None)
    assert not window._delete_button.isEnabled()
    _select_webhook(window)
    assert window._delete_button.isEnabled()

    calls: list[Webhook] = []

    def fake_delete(webhook: Webhook) -> DeletionStatus:
        calls.append(webhook)
        return DeletionStatus.DELETED

    codes = DeleteWebhookDialog.DialogCode
    monkeypatch.setattr(workers, "delete_webhook", fake_delete)
    monkeypatch.setattr(
        main_window.DeleteWebhookDialog,
        "exec",
        lambda _self: codes.Accepted if confirmed else codes.Rejected,
    )
    monkeypatch.setattr(window, "_message", lambda _text: None)
    window._delete_button.click()
    _wait(app, lambda: window._deletion is None)
    assert calls == ([Webhook(WEBHOOK_ID, WEBHOOK_TOKEN)] if confirmed else [])


def test_export(
    app: QApplication, window: MainWindow, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "source.txt"
    source.write_text(WEBHOOK_URL)
    window.add_paths([source])
    _wait(app, lambda: window._analysis is None)

    messages: list[str] = []
    monkeypatch.setattr(window, "_message", messages.append)
    dialog = main_window.QFileDialog
    target = tmp_path / "result"
    monkeypatch.setattr(
        dialog, "getSaveFileName", lambda *_: (str(target), "Text report (*.txt)")
    )
    window._export()
    assert "static analysis" in target.with_suffix(".txt").read_text()

    monkeypatch.setattr(dialog, "getSaveFileName", lambda *_: (str(source), ""))
    window._export()
    assert source.read_text() == WEBHOOK_URL
    assert messages == ["The report cannot replace an analysed file."]


def test_assets_exist() -> None:
    assert asset("hookhunter.ico").is_file()
