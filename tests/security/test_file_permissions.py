from __future__ import annotations

import os
import re
import stat
import subprocess
import tempfile
from pathlib import Path


def assert_secure_permissions(path: Path, expected_mode: int) -> None:
    """Check POSIX mode or restrictive Windows ACL entries."""
    if os.name != "nt":
        mode = stat.S_IMODE(os.stat(path).st_mode)
        assert mode == expected_mode
        return

    result = subprocess.run(
        ["icacls", str(path)],
        capture_output=True,
        text=True,
        encoding="mbcs",
        errors="replace",
        check=True,
    )

    entries = []
    for line in result.stdout.splitlines():
        match = re.search(r"((?:\([A-Z]+\))+$)", line.strip())
        if match:
            entries.append(match.group(1))

    expected_entry = "(OI)(CI)(F)" if path.is_dir() else "(F)"
    assert len(entries) == 3, (
        f"Expected exactly 3 ACL entries, got {len(entries)}: "
        f"{result.stdout}"
    )
    assert all(entry == expected_entry for entry in entries), (
        f"Unexpected ACL permissions: {entries}; "
        f"expected three entries of {expected_entry}"
    )


class TestSecureMkdir:
    def test_creates_directory_with_700(self) -> None:
        from ultron.security.file_utils import secure_mkdir

        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "secure_dir"
            result = secure_mkdir(target)
            assert result.is_dir()
            assert_secure_permissions(target, 0o700)

    def test_creates_parent_directories(self) -> None:
        from ultron.security.file_utils import secure_mkdir

        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "a" / "b" / "c"
            result = secure_mkdir(target)
            assert result.is_dir()

    def test_existing_directory_gets_permission_fix(self) -> None:
        from ultron.security.file_utils import secure_mkdir

        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "existing"
            target.mkdir(mode=0o755)
            secure_mkdir(target)
            assert_secure_permissions(target, 0o700)


class TestSecureCreate:
    def test_creates_file_with_600(self) -> None:
        from ultron.security.file_utils import secure_create

        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "secure_file.db"
            result = secure_create(target)
            assert result.exists()
            assert_secure_permissions(target, 0o600)

    def test_existing_file_gets_permission_fix(self) -> None:
        from ultron.security.file_utils import secure_create

        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "existing.db"
            target.write_text("data")
            os.chmod(target, 0o644)
            secure_create(target)
            assert_secure_permissions(target, 0o600)

    def test_creates_parent_directory_with_700(self) -> None:
        from ultron.security.file_utils import secure_create

        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "sub" / "file.db"
            secure_create(target)
            assert_secure_permissions(target.parent, 0o700)
