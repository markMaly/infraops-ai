#!/usr/bin/env python3
"""Operator-invoked online SQLite backup; never restore or modify the source."""
import argparse
from contextlib import closing
import hashlib
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import time


def online_backup(source, destination, timeout=60):
    source, destination = Path(source), Path(destination)
    if timeout <= 0 or timeout > 3600:
        raise ValueError("Invalid backup timeout")
    if not stat.S_ISREG(source.lstat().st_mode):
        raise ValueError("Source must be a regular database file")
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(destination)
    folder = destination.parent
    info = folder.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("Backup directory must be private and operator-owned")
    fd, name = tempfile.mkstemp(prefix=".sqlite-backup-", dir=folder)
    os.close(fd)
    temporary = Path(name)
    deadline = time.monotonic() + timeout
    def progress(status, remaining, total):
        if time.monotonic() >= deadline:
            raise TimeoutError("SQLite backup deadline exceeded")
    try:
        with closing(sqlite3.connect(source.absolute().as_uri()+"?mode=ro", uri=True, timeout=1)) as src:
            with closing(sqlite3.connect(temporary, timeout=1)) as dst:
                src.backup(dst, pages=128, progress=progress, sleep=0.1)
                dst.execute("PRAGMA journal_mode=DELETE")
                dst.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
                if dst.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                    raise ValueError("Backup failed SQLite integrity check")
        digest = hashlib.sha256()
        with temporary.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024*1024), b""):
                digest.update(chunk)
            os.fsync(stream.fileno())
        # Atomic publication without replacing even a concurrently created file.
        os.link(temporary, destination)
        dirfd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
        return digest.hexdigest()
    finally:
        temporary.unlink(missing_ok=True)
        for suffix in ("-journal", "-wal", "-shm"):
            Path(str(temporary)+suffix).unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    print("Verified backup SHA256:", online_backup(args.source, args.destination))


if __name__ == "__main__":
    main()
