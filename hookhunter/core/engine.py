from __future__ import annotations

import stat
from collections.abc import Callable, Iterator
from datetime import datetime, timezone
from functools import partial
from pathlib import Path

from hookhunter.core.classifier import classify
from hookhunter.core.detectors import find_indicators
from hookhunter.core.encoded import find_base64
from hookhunter.core.hashing import compute_hashes
from hookhunter.core.models import (
    CancelCheck,
    FileReport,
    Finding,
    IndicatorKind,
    RawIndicator,
    never_cancel,
)
from hookhunter.core.redaction import redact
from hookhunter.core.strings import extract_text
from hookhunter.core.yara_scan import RuleSet, YaraHit, YaraScanError

MAX_FILE_SIZE = 256 * 1024 * 1024
MAX_FINDINGS = 5000
MAX_OFFSETS = 20
MAX_BASE64_DEPTH = 2
PREVIEW_LENGTH = 300

Progress = Callable[[int], None]


class FileRejected(Exception):
    """The file cannot be analysed; the message is suitable for display."""


def _read_file(path: Path) -> bytes:
    info = path.stat()
    if not stat.S_ISREG(info.st_mode):
        raise FileRejected("Not a regular file")
    limit = FileRejected(f"File exceeds the {MAX_FILE_SIZE // (1024 * 1024)} MB limit")
    if info.st_size > MAX_FILE_SIZE:
        raise limit
    with path.open("rb") as handle:
        data = handle.read(MAX_FILE_SIZE + 1)
    if len(data) > MAX_FILE_SIZE:
        raise limit
    return data


def _preview(text: str) -> str:
    # Mask before truncating, so that a cut token cannot escape redaction.
    text = " ".join(redact(text).split())
    return text if len(text) <= PREVIEW_LENGTH else text[:PREVIEW_LENGTH] + "..."


def _constant(offset: int, _position: int) -> int:
    return offset


def _scan_text(
    text: str,
    source: str,
    locate: Callable[[int], int],
    check_cancel: CancelCheck,
    depth: int = 0,
) -> Iterator[RawIndicator]:
    for kind, value, position in find_indicators(text, check_cancel):
        yield RawIndicator(kind, value, locate(position), source)
    if depth >= MAX_BASE64_DEPTH:
        return
    for blob in find_base64(text, check_cancel):
        offset = locate(blob.position)
        if blob.is_executable:
            yield RawIndicator(
                IndicatorKind.BASE64_EXECUTABLE, "Encoded PE executable", offset, source
            )
            continue
        yield RawIndicator(IndicatorKind.BASE64_TEXT, blob.text, offset, source)
        # Everything found in the decoded text is located at the start of the encoded string.
        locate_blob = partial(_constant, offset)
        yield from _scan_text(
            blob.text, f"Base64 in {source}", locate_blob, check_cancel, depth + 1
        )


class _FindingCollector:
    def __init__(self) -> None:
        self._findings: dict[tuple[IndicatorKind, str], Finding] = {}
        self.truncated = False

    def add(self, raw: RawIndicator) -> None:
        severity, reason = classify(raw.kind, raw.value, raw.source.startswith("Base64"))
        key = (raw.kind, raw.value)
        finding = self._findings.get(key)
        if finding is None:
            if len(self._findings) >= MAX_FINDINGS:
                self.truncated = True
                return
            finding = Finding(raw.kind, _preview(raw.value), severity, reason, raw.value)
            self._findings[key] = finding
        elif severity > finding.severity:
            finding.severity, finding.reason = severity, reason
        finding.count += 1
        if len(finding.offsets) < MAX_OFFSETS and raw.offset not in finding.offsets:
            finding.offsets.append(raw.offset)
        if raw.source not in finding.sources:
            finding.sources.append(raw.source)

    def result(self, yara_hits: list[YaraHit]) -> list[Finding]:
        findings = list(self._findings.values())
        for hit in yara_hits:
            findings.append(
                Finding(
                    IndicatorKind.YARA_MATCH,
                    hit.rule,
                    hit.severity,
                    redact(hit.description),
                    hit.rule,
                    max(1, len(hit.offsets)),
                    list(hit.offsets[:MAX_OFFSETS]),
                    ["YARA"],
                )
            )
        for finding in findings:
            finding.offsets.sort()
        findings.sort(key=lambda f: (-f.severity, f.kind.value, f.display_value))
        return findings


class Analyzer:
    """Read-only analysis: files are read as bytes, never executed or unpacked to disk."""

    def __init__(self, rules: RuleSet) -> None:
        self._rules = rules

    def analyze(
        self,
        path: Path,
        progress: Progress = lambda _percent: None,
        check_cancel: CancelCheck = never_cancel,
    ) -> FileReport:
        report = FileReport(path.name, str(path), datetime.now(timezone.utc))
        try:
            self._run(path, report, progress, check_cancel)
        except FileRejected as exc:
            report.error = str(exc)
        except OSError as exc:
            report.error = f"The file could not be read: {exc.strerror or type(exc).__name__}"
        except MemoryError:
            report.error = "Not enough memory to analyse this file"
        progress(100)
        return report

    def _run(
        self, path: Path, report: FileReport, progress: Progress, check_cancel: CancelCheck
    ) -> None:
        check_cancel()
        data = _read_file(path)
        report.size = len(data)
        progress(10)

        report.hashes = compute_hashes(data, check_cancel)
        progress(20)

        report.warnings.extend(self._rules.errors)
        hits: list[YaraHit] = []
        try:
            hits = self._rules.scan(data)
        except YaraScanError as exc:
            report.warnings.append(f"The YARA scan did not complete: {exc}")
        progress(35)

        collector = _FindingCollector()
        passes = {"ASCII": (35, 40), "UTF-16LE": (75, 12), "UTF-16BE": (87, 12)}
        for block in extract_text(data, check_cancel):
            for raw in _scan_text(block.text, block.encoding, block.file_offset, check_cancel):
                collector.add(raw)
            start, span = passes[block.encoding]
            position = block.file_offset(len(block.text) - 1)
            progress(start + span * position // len(data))
        if collector.truncated:
            report.warnings.append(
                f"Only the first {MAX_FINDINGS} distinct indicators were kept"
            )
        report.findings = collector.result(hits)
