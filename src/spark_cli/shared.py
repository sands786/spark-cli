"""Shared utilities used across spark-cli subsystems."""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path
from typing import Any


def utc_timestamp() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def os_family(platform: str | None = None) -> str:
    """Classify the OS into macos / windows / linux / unknown."""
    value = platform or sys.platform
    if value == "darwin":
        return "macos"
    if value.startswith("win"):
        return "windows"
    if value.startswith("linux"):
        return "linux"
    return "unknown"


def make_doctor_check(
    name: str,
    ok: bool,
    detail: str,
    *,
    repair: str = "",
    level: str | None = None,
) -> dict[str, object]:
    """Build a standard doctor-check dict used by all sandbox backends."""
    return {
        "name": name,
        "ok": ok,
        "detail": detail,
        "repair": "" if ok else repair,
        "level": level or ("info" if ok else "error"),
    }


def read_env_file(path: Path) -> dict[str, str]:
    """Parse a KEY=VALUE env file, skipping blanks and comments."""
    values: dict[str, str] = {}
    if not path.exists():
        return values
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        values[key.strip().lstrip("\ufeff")] = value
    return values


def write_env_file(path: Path, values: dict[str, str]) -> None:
    """Write a KEY=VALUE env file, creating parent dirs as needed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "\n".join(f"{key}={value}" for key, value in values.items()) + "\n",
        encoding="utf-8",
    )


def filter_subprocess_env(
    allowlist: set[str],
    env: dict[str, str] | None = None,
) -> dict[str, str]:
    """Return only the env vars whose uppercased keys are in *allowlist*."""
    source = os.environ if env is None else env
    return {
        key: value
        for key, value in source.items()
        if key.upper() in allowlist
    }
