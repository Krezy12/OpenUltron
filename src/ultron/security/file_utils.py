"""Secure file and directory creation helpers."""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any


def _run_icacls(path: Path, *arguments: str) -> None:
    """Run icacls and raise if the ACL operation fails."""
    result = subprocess.run(
        ["icacls", str(path), *arguments],
        capture_output=True,
        text=True,
        encoding="mbcs",
        errors="replace",
        check=False,
    )
    if result.returncode != 0:
        details = (result.stderr or result.stdout).strip()
        raise PermissionError(
            f"Failed to secure Windows ACL for {path}: {details}"
        )


def _windows_user_sid() -> str:
    """Get the current Windows user's SID."""
    result = subprocess.run(
        ["whoami", "/user", "/fo", "csv", "/nh"],
        capture_output=True,
        text=True,
        encoding="mbcs",
        errors="replace",
        check=True,
    )
    match = re.search(r"S-\d-\d+(?:-\d+)+", result.stdout)
    if not match:
        raise RuntimeError("Could not determine current Windows user SID")
    return match.group(0)


def _secure_windows_acl(path: Path, *, directory: bool) -> None:
    """Restrict access to the current user, SYSTEM, and local administrators."""
    user_sid = _windows_user_sid()

    # Start from inherited defaults, then remove inheritance completely.
    _run_icacls(path, "/reset")
    _run_icacls(path, "/inheritance:r")

    inheritance = "(OI)(CI)" if directory else ""
    principals = [
        f"*{user_sid}:{inheritance}F",
        f"*S-1-5-18:{inheritance}F",       # Local SYSTEM
        f"*S-1-5-32-544:{inheritance}F",   # Built-in Administrators
    ]
    _run_icacls(path, "/grant:r", *principals)


def secure_mkdir(path: Path, mode: int = 0o700) -> Path:
    """Create a directory with restrictive platform-specific permissions."""
    path.mkdir(parents=True, exist_ok=True)

    if os.name == "nt":
        _secure_windows_acl(path, directory=True)
    else:
        os.chmod(path, mode)

    return path


def secure_create(path: Path, mode: int = 0o600) -> Path:
    """Ensure a file exists with restrictive platform-specific permissions."""
    secure_mkdir(path.parent, mode=0o700)
    if not path.exists():
        path.touch()

    if os.name == "nt":
        _secure_windows_acl(path, directory=False)
    else:
        os.chmod(path, mode)

    return path


def secure_write_text(
    path: Path,
    content: str,
    *,
    mode: int = 0o600,
    encoding: str = "utf-8",
) -> Path:
    """Atomically replace a file while restricting access before writing."""
    secure_mkdir(path.parent, mode=0o700)
    fd, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=str(path.parent),
    )
    temporary_path = Path(temporary_name)

    try:
        if os.name == "nt":
            _secure_windows_acl(temporary_path, directory=False)
        elif hasattr(os, "fchmod"):
            os.fchmod(fd, mode)

        with os.fdopen(fd, "w", encoding=encoding) as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())

        os.replace(temporary_path, path)

        if os.name == "nt":
            _secure_windows_acl(path, directory=False)
        else:
            os.chmod(path, mode)

    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        temporary_path.unlink(missing_ok=True)
        raise

    return path


def secure_write_json(path: Path, payload: Any, *, mode: int = 0o600) -> Path:
    """Atomically persist JSON with restrictive permissions."""
    return secure_write_text(
        path,
        json.dumps(payload, indent=2),
        mode=mode,
        encoding="utf-8",
    )


__all__ = [
    "secure_mkdir",
    "secure_create",
    "secure_write_text",
    "secure_write_json",
]
