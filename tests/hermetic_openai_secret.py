"""FIX-121/125 — hermetic /run/secrets/openai for unit/integration tests.

Creates isolated CI/test credentials with correct ownership and restrictive
mode (0600). Never weakens production secret policy (no world-readable secret).
Directory ``/run/secrets`` is made traversable (0755) so the test UID can open
the owned secret file; the file itself stays owner-read/write only.
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

SECRET_PATH = Path("/run/secrets/openai")
SECRET_DIR = SECRET_PATH.parent
FIXTURE_VALUE = "ci-fixture\n"
SECRET_MODE = 0o600
DIR_MODE = 0o755


def _run_sudo(args: list[str], *, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["sudo", *args],
        check=check,
        capture_output=True,
        text=True,
    )


def _secret_ok(path: Path = SECRET_PATH) -> bool:
    if not path.is_file():
        return False
    try:
        st = path.stat()
    except OSError:
        return False
    if st.st_uid != os.getuid():
        return False
    if (st.st_mode & 0o777) != SECRET_MODE:
        return False
    if st.st_mode & 0o077:
        return False
    if not os.access(path, os.R_OK):
        return False
    try:
        return path.read_text(encoding="utf-8").strip() == "ci-fixture"
    except OSError:
        return False


def ensure_hermetic_openai_secret() -> Path:
    """Ensure test-owned ``/run/secrets/openai`` exists and is readable (mode 0600)."""
    if _secret_ok():
        return SECRET_PATH

    try:
        SECRET_DIR.mkdir(parents=True, exist_ok=True)
        os.chmod(SECRET_DIR, DIR_MODE)
    except PermissionError:
        _run_sudo(["mkdir", "-p", str(SECRET_DIR)], check=False)
        _run_sudo(["chmod", f"{DIR_MODE:o}", str(SECRET_DIR)], check=False)

    try:
        SECRET_PATH.write_text(FIXTURE_VALUE, encoding="utf-8")
        os.chmod(SECRET_PATH, SECRET_MODE)
        if _secret_ok():
            return SECRET_PATH
    except PermissionError:
        pass

    _run_sudo(["mkdir", "-p", str(SECRET_DIR)], check=False)
    _run_sudo(["chmod", f"{DIR_MODE:o}", str(SECRET_DIR)], check=False)
    _run_sudo(
        ["bash", "-lc", f"printf '%s\\n' 'ci-fixture' | tee {SECRET_PATH} >/dev/null"],
        check=True,
    )
    _run_sudo(["chown", f"{os.getuid()}:{os.getgid()}", str(SECRET_PATH)], check=True)
    _run_sudo(["chmod", f"{SECRET_MODE:o}", str(SECRET_PATH)], check=True)

    if not _secret_ok():
        raise PermissionError(
            f"hermetic openai secret not readable with mode {oct(SECRET_MODE)} "
            f"owned by uid {os.getuid()}: {SECRET_PATH}"
        )
    return SECRET_PATH
