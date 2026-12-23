"""Protected staging for verification and subsequent authorized import.

Trust boundary: local verifier account, root-controlled ancestors and a
pre-provisioned private directory. No Docker or deployment operations here.
"""
from __future__ import annotations

import hashlib
import os
import re
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path


def require_protected_directory(path: Path) -> None:
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("absolute_staging_directory_required")
    uid = os.geteuid()
    for entry in (path, *path.parents):
        info = entry.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, uid)
                or info.st_mode & 0o022):
            raise ValueError("staging_directory_untrusted")
    info = path.lstat()
    if info.st_uid != uid or info.st_mode & 0o077:
        raise ValueError("staging_directory_not_private")


@contextmanager
def stage_archive(source: Path, *, staging_root: Path, expected_sha256: str):
    """Yield a private, read-only snapshot; remove it on every exit.

    Callers must perform all attestations, validation and eventual import
    within this context. A failed copy never exposes an admitted archive.
    """
    if not isinstance(expected_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
        raise ValueError("archive_digest_invalid")
    source = Path(source)
    if not source.is_absolute():
        raise ValueError("archive_path_invalid")
    require_protected_directory(staging_root)
    with tempfile.TemporaryDirectory(prefix="release-", dir=staging_root) as tmp:
        snapshot = Path(tmp) / "release.tar.gz"
        digest = hashlib.sha256()
        fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as reader:
            before = os.fstat(reader.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise ValueError("archive_not_regular_file")
            with snapshot.open("xb") as writer:
                os.fchmod(writer.fileno(), 0o600)
                remaining = before.st_size
                while remaining:
                    chunk = reader.read(min(1024 * 1024, remaining))
                    if not chunk:
                        raise ValueError("archive_changed_during_copy")
                    remaining -= len(chunk)
                    digest.update(chunk)
                    writer.write(chunk)
                if reader.read(1):
                    raise ValueError("archive_changed_during_copy")
                writer.flush()
                os.fchmod(writer.fileno(), 0o400)
                os.fsync(writer.fileno())
            after = os.fstat(reader.fileno())
            if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                    after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                raise ValueError("archive_changed_during_copy")
        if digest.hexdigest() != expected_sha256:
            raise ValueError("archive_digest_mismatch")
        yield snapshot
