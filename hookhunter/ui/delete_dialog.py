from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QLabel,
    QLineEdit,
    QVBoxLayout,
    QWidget,
)

from hookhunter.network.discord import Webhook


class DeleteWebhookDialog(QDialog):
    """Collects explicit confirmation. The dialog itself never contacts Discord."""

    def __init__(self, webhook: Webhook, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._webhook = webhook
        self.setWindowTitle("Delete Discord webhook")
        self.setMinimumWidth(480)

        summary = QLabel(
            "This sends one deletion request to discord.com from this computer. "
            "Discord will see your IP address. Deletion is permanent."
        )
        summary.setWordWrap(True)
        authority = QLabel(
            "Only continue if the webhook is yours, or if you administer the server it belongs "
            "to and are authorised to remove it. If it belongs to someone else, report it to "
            "Discord instead."
        )
        authority.setWordWrap(True)
        identifier = QLabel(f"Webhook ID: {webhook.webhook_id}")
        identifier.setTextFormat(Qt.TextFormat.PlainText)
        identifier.setObjectName("heading")

        self.ownership = QCheckBox("I own this webhook or I am authorised to delete it")
        prompt = QLabel("Type the webhook ID to confirm:")
        self.confirmation = QLineEdit()
        self.confirmation.setAccessibleName("Webhook ID confirmation")
        prompt.setBuddy(self.confirmation)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Cancel)
        self.delete_button = buttons.addButton(
            "Delete webhook", QDialogButtonBox.ButtonRole.AcceptRole
        )
        self.delete_button.setEnabled(False)
        self.delete_button.setAutoDefault(False)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        self.ownership.toggled.connect(self._update_state)
        self.confirmation.textChanged.connect(self._update_state)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(12)
        for widget in (
            identifier, summary, authority, self.ownership, prompt, self.confirmation, buttons
        ):
            layout.addWidget(widget)

    def is_confirmed(self) -> bool:
        typed = self.confirmation.text().strip()
        return self.ownership.isChecked() and typed == self._webhook.webhook_id

    def _update_state(self) -> None:
        self.delete_button.setEnabled(self.is_confirmed())

    def accept(self) -> None:
        if self.is_confirmed():
            super().accept()
