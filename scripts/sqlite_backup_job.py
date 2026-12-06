#!/usr/bin/env python3
"""Run one backup job for one explicitly configured database."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile
import time
import uuid

from sqlite_backup import online_backup, verify_backup

NAME = re.compile(r"snapshot-[0-9]{20}-[0-9a-f]{32}\.db")


def atomic_text(path, value, mode=0o600):
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".job-")
    try:
        with os.fdopen(fd, "w") as stream:
            stream.write(value)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
        os.replace(name, path)
        sync_dir(path.parent)
    finally:
        Path(name).unlink(missing_ok=True)


def sync_dir(folder):
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def private_directory(folder):
    info = folder.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("Expected private operator-owned backup directory")


def valid_snapshots(folder):
    rows = []
    for path in folder.glob("snapshot-*.db"):
        if not NAME.fullmatch(path.name):
            continue
        manifest = path.with_suffix(".json")
        try:
            for item in (path, manifest):
                info = item.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                    raise ValueError("Unsafe snapshot")
            with manifest.open() as stream:
                raw = stream.read(4097)
            if len(raw) > 4096:
                continue
            data = json.loads(raw)
            if data["name"] != path.name or not re.fullmatch(r"[a-f0-9]{64}", data["sha256"]):
                continue
            rows.append((path, manifest, data))
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return sorted(rows, key=lambda row: row[0].name, reverse=True)


def run_job(source, folder, metrics, keep=14):
    source, folder, metrics = Path(source), Path(folder), Path(metrics)
    if type(keep) is not int or not 2 <= keep <= 365:
        raise ValueError("Retention must be between 2 and 365 snapshots")
    private_directory(folder)
    source_real, folder_real, metrics_real = source.resolve(), folder.resolve(), metrics.resolve()
    # Metrics publication is an atomic replace, not a harmless append. Never
    # allow it to overwrite the database, its sidecars or a managed backup.
    if source_real.is_relative_to(folder_real) or metrics_real.is_relative_to(folder_real):
        raise ValueError("Source and metrics must be outside the backup directory")
    protected = {Path(str(source_real)+suffix) for suffix in ("","-wal","-shm","-journal")}
    if metrics_real in protected or metrics.suffix!=".prom" or metrics.is_symlink():
        raise ValueError("Unsafe metrics destination")
    if metrics.exists() and any(p.exists() and os.path.samefile(metrics,p) for p in protected):
        raise ValueError("Metrics aliases the live database")
    fd = os.open(folder/".job.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, "r+") as lock:
        info=os.fstat(lock.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:
            raise ValueError("Unsafe backup lock")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        start = time.monotonic()
        success = 0
        last_success = 0
        try:
            rows = valid_snapshots(folder)
            if rows:
                last_success = int(rows[0][0].name.split("-")[1]) / 1e9
            stamp = time.time_ns()
            path = folder / f"snapshot-{stamp:020d}-{uuid.uuid4().hex}.db"
            digest = online_backup(source, path)
            verify_backup(path, digest)
            atomic_text(path.with_suffix(".json"), json.dumps({"name":path.name,"sha256":digest})+"\n")
            last_success = stamp / 1e9
            # Verify the retained set before deleting any older managed snapshot.
            rows = valid_snapshots(folder)
            for item, _, data in rows[:keep]:
                verify_backup(item, data["sha256"])
            for item, manifest, _ in rows[keep:]:
                if any(Path(str(item)+suffix).exists() or Path(str(item)+suffix).is_symlink() for suffix in ("-wal","-shm","-journal")):
                    continue
                manifest.unlink()
                item.unlink()
            sync_dir(folder)
            success = 1
        finally:
            free = shutil.disk_usage(folder).free
            size = source.stat().st_size if source.is_file() else 0
            atomic_text(metrics, (
                f"infraops_sqlite_backup_success {success}\n"
                f"infraops_sqlite_backup_last_success_timestamp_seconds {last_success}\n"
                f"infraops_sqlite_backup_last_attempt_timestamp_seconds {time.time()}\n"
                f"infraops_sqlite_backup_duration_seconds {time.monotonic()-start}\n"
                f"infraops_sqlite_backup_disk_free_bytes {free}\n"
                f"infraops_sqlite_database_size_bytes {size}\n"
            ), mode=0o644)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("folder", type=Path)
    parser.add_argument("metrics", type=Path)
    parser.add_argument("--keep", type=int, default=14)
    args = parser.parse_args()
    run_job(args.source, args.folder, args.metrics, args.keep)


if __name__ == "__main__":
    main()
