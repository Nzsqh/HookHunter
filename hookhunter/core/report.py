from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from hookhunter import APP_NAME, __version__
from hookhunter.core.models import FileReport, Finding
from hookhunter.core.redaction import redact

SCHEMA_VERSION = 1

STATIC_NOTICE = (
    "Indicators were extracted by static analysis. They show that data is present in a file, "
    "not that a connection was made. This tool does not observe network traffic, so no "
    "communication is confirmed by this report."
)


def _finding_to_dict(finding: Finding) -> dict[str, Any]:
    return {
        "type": finding.kind.value,
        "value": finding.display_value,
        "severity": finding.severity.name.lower(),
        "reason": finding.reason,
        "evidence": "static_indicator",
        "network_communication_confirmed": False,
        "occurrences": finding.count,
        "offsets": finding.offsets,
        "sources": finding.sources,
    }


def _file_to_dict(report: FileReport) -> dict[str, Any]:
    hashes = report.hashes
    return {
        "name": redact(report.name),
        "size": report.size,
        "analyzed_at": report.analyzed_at.isoformat(timespec="seconds"),
        "status": "error" if report.error else "completed",
        "error": report.error,
        "warnings": report.warnings,
        "hashes": (
            {"md5": hashes.md5, "sha1": hashes.sha1, "sha256": hashes.sha256} if hashes else None
        ),
        "indicators": [_finding_to_dict(finding) for finding in report.findings],
    }


def to_json(reports: Sequence[FileReport]) -> str:
    document = {
        "schema_version": SCHEMA_VERSION,
        "generator": {"name": APP_NAME, "version": __version__},
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "analysis": {
            "method": "static",
            "network_traffic_observed": False,
            "notice": STATIC_NOTICE,
        },
        "files": [_file_to_dict(report) for report in reports],
    }
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"


def _file_to_lines(report: FileReport) -> list[str]:
    size = f"{report.size} bytes" if report.size is not None else "unknown"
    lines = [
        "-" * 72,
        f"File:      {redact(report.name)}",
        f"Size:      {size}",
        f"Analysed:  {report.analyzed_at.isoformat(timespec='seconds')}",
    ]
    if report.hashes:
        lines += [
            f"MD5:       {report.hashes.md5}",
            f"SHA-1:     {report.hashes.sha1}",
            f"SHA-256:   {report.hashes.sha256}",
        ]
    if report.error:
        lines.append(f"Error:     {report.error}")
    lines += [f"Warning:   {warning}" for warning in report.warnings]
    lines.append("")
    if report.error:
        return lines
    lines += [f"Indicators ({len(report.findings)})", ""]
    for finding in report.findings:
        offsets = ", ".join(f"0x{offset:X}" for offset in finding.offsets) or "n/a"
        lines += [
            f"[{finding.severity.name}] {finding.kind.label}: {finding.display_value}",
            f"    Reason:      {finding.reason}",
            f"    Occurrences: {finding.count}",
            f"    Source:      {', '.join(finding.sources)}",
            f"    Offsets:     {offsets}",
            "",
        ]
    return lines


def to_text(reports: Sequence[FileReport]) -> str:
    generated = datetime.now(timezone.utc).isoformat(timespec="seconds")
    lines = [
        f"{APP_NAME} {__version__} - static analysis report",
        f"Generated: {generated}",
        "",
        STATIC_NOTICE,
        "",
        "Confirmed network communications: not assessed",
        "",
    ]
    for report in reports:
        lines += _file_to_lines(report)
    return "\n".join(lines).rstrip() + "\n"


def write_report(path: Path, reports: Sequence[FileReport]) -> None:
    """Write a .json or .txt report, replacing the target only once it is complete."""
    renderers = {".json": to_json, ".txt": to_text}
    renderer = renderers.get(path.suffix.lower())
    if renderer is None:
        raise ValueError("The report file must end in .json or .txt")
    content = renderer(reports)
    descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=".hookhunter-")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", errors="replace") as handle:
            handle.write(content)
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
