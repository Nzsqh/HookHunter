from __future__ import annotations

import sys
from pathlib import Path


def _is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def resource_root() -> Path:
    """Directory that holds assets/ and rules/, from source or in a PyInstaller build."""
    if _is_frozen():
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
    return Path(__file__).resolve().parent.parent


def asset(name: str) -> Path:
    return resource_root() / "assets" / name


def rule_directories() -> list[Path]:
    """Bundled rules, then an optional rules/ folder placed next to the executable."""
    directories = [resource_root() / "rules"]
    if _is_frozen():
        directories.append(Path(sys.executable).resolve().parent / "rules")
    return directories
