from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

import yara

from hookhunter.core.models import Severity

SCAN_TIMEOUT_SECONDS = 60


class YaraScanError(Exception):
    pass


@dataclass(frozen=True)
class YaraHit:
    rule: str
    description: str
    severity: Severity
    offsets: tuple[int, ...]


@dataclass
class RuleSet:
    """Compiled rule files, plus the errors raised by those that did not compile."""

    compiled: list[yara.Rules] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @classmethod
    def load(cls, directories: Iterable[Path]) -> RuleSet:
        rules = cls()
        seen: set[Path] = set()
        for directory in directories:
            if not directory.is_dir() or directory.resolve() in seen:
                continue
            seen.add(directory.resolve())
            for path in sorted(directory.iterdir()):
                if path.suffix.lower() in {".yar", ".yara"} and path.is_file():
                    rules._compile(path)
        if not rules.compiled:
            rules.errors.append("No YARA rules were loaded")
        return rules

    def _compile(self, path: Path) -> None:
        try:
            source = path.read_text(encoding="utf-8")
            self.compiled.append(yara.compile(source=source, includes=False))
        except (OSError, UnicodeDecodeError, yara.Error) as exc:
            self.errors.append(f"YARA rule file {path.name} was ignored: {exc}")

    def scan(self, data: bytes) -> list[YaraHit]:
        hits: list[YaraHit] = []
        for rules in self.compiled:
            try:
                matches = rules.match(data=data, timeout=SCAN_TIMEOUT_SECONDS)
            except yara.Error as exc:
                raise YaraScanError(str(exc)) from exc
            hits.extend(self._to_hit(match) for match in matches)
        return hits

    @staticmethod
    def _to_hit(match: yara.Match) -> YaraHit:
        name = str(match.meta.get("severity", "medium")).upper()
        severity = Severity.__members__.get(name, Severity.MEDIUM)
        offsets = sorted(
            instance.offset for string in match.strings for instance in string.instances
        )
        description = str(match.meta.get("description", "Matched a YARA rule"))
        return YaraHit(match.rule, description, severity, tuple(offsets))
