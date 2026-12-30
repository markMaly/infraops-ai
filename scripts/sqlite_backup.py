#!/usr/bin/env python3
"""Online SQLite backup and verified recovery staging; never overwrite live data."""
import argparse
from contextlib import closing
import hashlib
import hmac
import math
import re
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import time
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from resolver.infrastructure.persistence.private_file_security import (
    open_windows_private_file,
    windows_private_acl,
)


def _require_private_directory(folder, message):
    info = folder.lstat()
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError(message)
    if os.name == "nt":
        if getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400):
            raise ValueError(message)
        windows_private_acl(folder)
    elif info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError(message)


def _publish_exclusive(temporary, destination, folder):
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.MoveFileExW.argtypes = (wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD)
        kernel.MoveFileExW.restype = wintypes.BOOL
        if not kernel.MoveFileExW(str(temporary), str(destination), 0x00000008):
            error = ctypes.get_last_error()
            if error in (80, 183):
                raise FileExistsError(error, "Destination already exists", str(destination))
            raise ctypes.WinError(error)
        return
    os.link(temporary, destination)
    dirfd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dirfd)
    finally:
        os.close(dirfd)


def online_backup(source, destination, timeout=60):
    source, destination = Path(source), Path(destination)
    if type(timeout) not in (int,float) or not math.isfinite(timeout) or not 0 < timeout <= 3600:
        raise ValueError("Invalid backup timeout")
    if not stat.S_ISREG(source.lstat().st_mode):
        raise ValueError("Source must be a regular database file")
    for suffix in ("","-wal","-shm","-journal"):
        candidate=Path(str(destination)+suffix)
        if candidate.exists() or candidate.is_symlink():
            raise FileExistsError(candidate)
    folder = destination.parent
    _require_private_directory(folder, "Backup directory must be private and operator-owned")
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
        if os.name == "nt":
            info = temporary.lstat()
            if getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400):
                raise ValueError("Backup temporary file is a reparse point")
            windows_private_acl(temporary)
        digest = hashlib.sha256()
        with temporary.open("rb+") as stream:
            for chunk in iter(lambda: stream.read(1024*1024), b""):
                if time.monotonic() >= deadline:
                    raise TimeoutError("SQLite backup deadline exceeded")
                digest.update(chunk)
            os.fsync(stream.fileno())
        # A stale sidecar would make the published snapshot unsafe to open.
        for suffix in ("-wal","-shm","-journal"):
            candidate=Path(str(destination)+suffix)
            if candidate.exists() or candidate.is_symlink():
                raise FileExistsError(candidate)
        # Atomic publication without replacing even a concurrently created file.
        _publish_exclusive(temporary, destination, folder)
        return digest.hexdigest()
    finally:
        temporary.unlink(missing_ok=True)
        for suffix in ("-journal", "-wal", "-shm"):
            Path(str(temporary)+suffix).unlink(missing_ok=True)


def verify_backup(path, expected_sha256, timeout=60):
    """Verify a standalone snapshot against an independently retained digest."""
    path = Path(path)
    if type(timeout) not in (int,float) or not math.isfinite(timeout) or not 0 < timeout <= 3600:
        raise ValueError("Invalid verification timeout")
    if not isinstance(expected_sha256,str) or not re.fullmatch(r"[a-fA-F0-9]{64}",expected_sha256):
        raise ValueError("Expected SHA256 must contain exactly 64 hex digits")
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("Expected private operator-owned backup file")
    if os.name == "nt":
        if getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400):
            raise ValueError("Expected private operator-owned backup file")
        windows_private_acl(path)
        open_file = open_windows_private_file
    else:
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError("Expected private operator-owned backup file")
        open_file = lambda candidate: os.open(candidate, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    for suffix in ("-wal","-shm","-journal"):
        sidecar=Path(str(path)+suffix)
        if sidecar.exists() or sidecar.is_symlink():
            raise ValueError("Backup is not a standalone snapshot")
    deadline=time.monotonic()+timeout
    path_identity=(info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns)
    def checksum():
        digest=hashlib.sha256()
        fd=open_file(path)
        with os.fdopen(fd,"rb") as stream:
            before=os.fstat(stream.fileno())
            before_identity=(before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)
            if ((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns)!=path_identity
                    or before.st_nlink!=1):
                raise ValueError("Backup identity changed during verification")
            for chunk in iter(lambda:stream.read(1024*1024),b""):
                if time.monotonic()>=deadline:
                    raise TimeoutError("Backup verification deadline exceeded")
                digest.update(chunk)
            after=os.fstat(stream.fileno())
            after_identity=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
            if after_identity!=before_identity or after.st_nlink!=1:
                raise ValueError("Backup identity changed during verification")
        return digest.hexdigest()
    actual=checksum()
    if not hmac.compare_digest(actual,expected_sha256.lower()):
        raise ValueError("Backup checksum mismatch")
    with closing(sqlite3.connect(path.absolute().as_uri()+"?mode=ro&immutable=1",uri=True,timeout=1)) as db:
        db.set_progress_handler(lambda:int(time.monotonic()>=deadline),1000)
        if db.execute("PRAGMA integrity_check").fetchall()!=[("ok",)]:
            raise ValueError("Backup failed SQLite integrity check")
    if not hmac.compare_digest(checksum(),actual):
        raise ValueError("Backup changed during verification")
    current=path.lstat()
    if (current.st_dev,current.st_ino,current.st_size,current.st_mtime_ns)!=path_identity or current.st_nlink!=1:
        raise ValueError("Backup identity changed during verification")
    for suffix in ("-wal","-shm","-journal"):
        sidecar=Path(str(path)+suffix)
        if sidecar.exists() or sidecar.is_symlink():
            raise ValueError("Backup is not a standalone snapshot")
    return actual


def stage_recovery(source, destination, expected_sha256, timeout=60):
    """Publish a verified, byte-identical recovery candidate at a new path only."""
    source, destination = Path(source), Path(destination)
    if type(timeout) not in (int,float) or not math.isfinite(timeout) or not 0 < timeout <= 3600:
        raise ValueError("Invalid recovery timeout")
    deadline = time.monotonic() + timeout
    expected = verify_backup(source, expected_sha256, timeout)
    folder = destination.parent
    _require_private_directory(folder, "Recovery directory must be private and operator-owned")
    for suffix in ("", "-wal", "-shm", "-journal"):
        path = Path(str(destination)+suffix)
        if path.exists() or path.is_symlink():
            raise FileExistsError(path)
    fd, name = tempfile.mkstemp(prefix=".sqlite-recovery-", dir=folder)
    temporary = Path(name)
    try:
        with os.fdopen(fd,"wb") as out, source.open("rb") as inp:
            for chunk in iter(lambda:inp.read(1024*1024),b""):
                if time.monotonic() >= deadline:
                    raise TimeoutError("Recovery staging deadline exceeded")
                out.write(chunk)
            out.flush()
            os.fsync(out.fileno())
        remaining = deadline-time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Recovery staging deadline exceeded")
        verify_backup(temporary, expected, remaining)
        # Recheck sidecars; publication never replaces an existing destination.
        for suffix in ("-wal","-shm","-journal"):
            path=Path(str(destination)+suffix)
            if path.exists() or path.is_symlink():
                raise FileExistsError(path)
        _publish_exclusive(temporary, destination, folder)
        return expected
    finally:
        temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path, nargs="?")
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument("--verify-sha256")
    mode.add_argument("--stage-recovery-sha256")
    args = parser.parse_args()
    if args.stage_recovery_sha256 is not None:
        if args.destination is None:
            parser.error("Recovery staging requires a new destination")
        print("Verified recovery candidate SHA256:",stage_recovery(args.source,args.destination,args.stage_recovery_sha256))
    elif args.verify_sha256 is not None:
        if args.destination is not None:
            parser.error("Verification does not accept a destination")
        print("Verified backup SHA256:", verify_backup(args.source,args.verify_sha256))
    else:
        if args.destination is None:
            parser.error("Backup requires a destination")
        print("Verified backup SHA256:", online_backup(args.source,args.destination))


if __name__ == "__main__":
    main()
