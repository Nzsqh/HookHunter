from __future__ import annotations

import os
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from hookhunter.core.engine import Analyzer
from hookhunter.core.yara_scan import RuleSet

# Synthetic values with the right shape. They are assembled here so that secret scanners
# do not mistake them for real credentials.
WEBHOOK_ID = "1" * 18
WEBHOOK_TOKEN = "Fake" * 17
WEBHOOK_URL = "https://discord.com/api/" + f"webhooks/{WEBHOOK_ID}/{WEBHOOK_TOKEN}"
TELEGRAM_SECRET = "AA" + "x" * 33
TELEGRAM_TOKEN = "1234567890" + ":" + TELEGRAM_SECRET

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"


@pytest.fixture(scope="session")
def rules() -> RuleSet:
    return RuleSet.load([RULES_DIR])


@pytest.fixture(scope="session")
def analyzer(rules: RuleSet) -> Analyzer:
    return Analyzer(rules)
