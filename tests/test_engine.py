from __future__ import annotations

import base64
import hashlib
import json
import socket
from pathlib import Path

import pytest

from hookhunter.core import engine
from hookhunter.core.engine import Analyzer
from hookhunter.core.models import AnalysisCancelled, IndicatorKind, Severity
from hookhunter.core.redaction import redact
from hookhunter.core.report import to_json, to_text, write_report
from hookhunter.core.yara_scan import RuleSet
from tests.conftest import (
    RULES_DIR,
    TELEGRAM_SECRET,
    TELEGRAM_TOKEN,
    WEBHOOK_TOKEN,
    WEBHOOK_URL,
)


@pytest.fixture
def sample(tmp_path: Path) -> Path:
    path = tmp_path / "sample file.bin"
    path.write_bytes(
        b"\x00\x01plain " + WEBHOOK_URL.encode() + b"\x00\xff"
        + f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendDocument".encode("utf-16-le")
        + b"\x00\x00\x07"
        + base64.b64encode(f"hidden {WEBHOOK_URL} http://8.8.8.8/gate?token=abc123".encode())
        + b"\x00https://user:hunter2@files.example.com/a\x00"
    )
    return path


def test_full_analysis(analyzer: Analyzer, sample: Path) -> None:
    percentages: list[int] = []
    report = analyzer.analyze(sample, percentages.append)
    data = sample.read_bytes()

    assert report.error is None and report.warnings == []
    assert report.size == len(data)
    assert report.hashes is not None
    assert report.hashes.md5 == hashlib.md5(data).hexdigest()
    assert report.hashes.sha1 == hashlib.sha1(data).hexdigest()
    assert report.hashes.sha256 == hashlib.sha256(data).hexdigest()
    assert percentages == sorted(percentages) and percentages[-1] == 100

    by_kind = {finding.kind: finding for finding in report.findings}
    webhook = by_kind[IndicatorKind.DISCORD_WEBHOOK]
    assert webhook.count == 2
    assert webhook.sources == ["ASCII", "Base64 in ASCII"]
    assert webhook.offsets[0] == data.index(b"https://")
    assert by_kind[IndicatorKind.TELEGRAM_BOT_TOKEN].sources == ["UTF-16LE"]
    rules = {f.display_value for f in report.findings if f.kind is IndicatorKind.YARA_MATCH}
    assert rules == {"Discord_Webhook_URL", "Telegram_Bot_Send_Method"}
    assert report.highest_severity is Severity.HIGH


def test_reports_never_contain_secrets(analyzer: Analyzer, sample: Path, tmp_path: Path) -> None:
    report = analyzer.analyze(sample)
    document = json.loads(to_json([report]))
    assert document["analysis"]["network_traffic_observed"] is False
    indicators = document["files"][0]["indicators"]
    assert indicators
    assert all(item["evidence"] == "static_indicator" for item in indicators)
    assert not any(item["network_communication_confirmed"] for item in indicators)

    encoded_secret = base64.b64encode(WEBHOOK_URL.encode()).decode()[8:40]
    for suffix in (".json", ".txt"):
        target = tmp_path / f"report{suffix}"
        write_report(target, [report])
        content = target.read_text(encoding="utf-8")
        for secret in (WEBHOOK_TOKEN, TELEGRAM_SECRET, "hunter2", "abc123", encoded_secret):
            assert secret not in content
        assert "[redacted" in content
        assert str(tmp_path) not in content
    assert WEBHOOK_TOKEN not in repr(report)
    assert "Confirmed network communications: not assessed" in to_text([report])


def test_report_failure_keeps_the_existing_file(
    analyzer: Analyzer, sample: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "report.json"
    target.write_text("previous")

    def fail(*_args: object) -> None:
        raise OSError("disk error")

    monkeypatch.setattr("os.replace", fail)
    with pytest.raises(OSError):
        write_report(target, [analyzer.analyze(sample)])
    assert target.read_text() == "previous"
    assert not list(tmp_path.glob(".hookhunter-*"))
    with pytest.raises(ValueError):
        write_report(tmp_path / "report.html", [])


def test_redaction_is_correlatable_and_covers_partial_context() -> None:
    masked = redact(f"a {WEBHOOK_URL} b {TELEGRAM_TOKEN}")
    assert WEBHOOK_TOKEN not in masked and TELEGRAM_SECRET not in masked
    assert masked == redact(f"a {WEBHOOK_URL} b {TELEGRAM_TOKEN}")
    assert redact("https://example.com/?page=2") == "https://example.com/?page=2"


def test_analysis_opens_no_socket(
    analyzer: Analyzer, sample: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("network access during analysis")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    assert analyzer.analyze(sample).error is None


def test_rejected_files(
    analyzer: Analyzer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert "could not be read" in (analyzer.analyze(tmp_path / "missing").error or "")
    assert analyzer.analyze(tmp_path).error == "Not a regular file"

    empty = tmp_path / "empty"
    empty.touch()
    report = analyzer.analyze(empty)
    assert report.error is None and report.findings == []

    monkeypatch.setattr(engine, "MAX_FILE_SIZE", 10)
    big = tmp_path / "big"
    big.write_bytes(b"a" * 11)
    assert "exceeds" in (analyzer.analyze(big).error or "")


def test_cancellation(analyzer: Analyzer, sample: Path) -> None:
    def cancel() -> None:
        raise AnalysisCancelled

    with pytest.raises(AnalysisCancelled):
        analyzer.analyze(sample, check_cancel=cancel)


def test_finding_limit_is_reported(
    analyzer: Analyzer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(engine, "MAX_FINDINGS", 3)
    path = tmp_path / "many"
    path.write_text("\n".join(f"host{n}.example.com" for n in range(10)))
    report = analyzer.analyze(path)
    assert len(report.findings) == 3
    assert any("Only the first 3" in warning for warning in report.warnings)


def test_bundled_rules_compile() -> None:
    rules = RuleSet.load([RULES_DIR])
    assert rules.errors == []
    assert len(rules.compiled) == 3


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        (b"Login Data|Local State|encrypted_key", "Browser_Credential_Stores"),
        (b"discord Local Storage\\leveldb", "Discord_Token_Storage"),
        (b"exodus.wallet wallet.dat", "Cryptocurrency_Wallets"),
        (b"xx/skoohbew/ipa/moc.drocsid//", "Reversed_Webhook_URL"),
        (b"_MEIPASS", "PyInstaller_Bundle"),
        (b"MZ UPX0 UPX1", "UPX_Packed"),
        (b"Login Data", None),
    ],
)
def test_rule_matches(rules: RuleSet, content: bytes, expected: str | None) -> None:
    assert [hit.rule for hit in rules.scan(content)] == ([expected] if expected else [])


def test_broken_rule_does_not_disable_the_others(tmp_path: Path) -> None:
    (tmp_path / "bad.yar").write_text("rule broken {")
    (tmp_path / "good.yar").write_text('rule ok { strings: $a = "abc" condition: $a }')
    rules = RuleSet.load([tmp_path, tmp_path / "missing"])
    assert len(rules.errors) == 1 and "bad.yar" in rules.errors[0]
    assert [hit.rule for hit in rules.scan(b"abc")] == ["ok"]
    assert Analyzer(rules).analyze(tmp_path / "good.yar").warnings == rules.errors
