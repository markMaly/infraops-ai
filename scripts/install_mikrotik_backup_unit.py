#!/usr/bin/env python3
"""Install systemd units that replace legacy infraops-backup-v27 import-app ExecStart.

Does not start the backup job. Does not rebuild or rebind the Exact image.
Default is dry-run. Pass --apply to copy unit files and daemon-reload when systemd is live.
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UNIT_FILES = (
    "deploy/systemd/infraops-mikrotik-backup.service",
    "deploy/systemd/infraops-mikrotik-backup.timer",
)
DROPIN_SRC = "deploy/systemd/infraops-backup-v27.service.d/override.conf"
DROPIN_DST = "infraops-backup-v27.service.d/override.conf"
WRAPPER = "scripts/run_mikrotik_daily_backup.sh"
CLI = "scripts/mikrotik_daily_backup.py"


def copy_file(src: Path, dst: Path, *, apply: bool) -> str:
    if apply:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        os.chmod(dst, 0o644)
        return f"installed {dst}"
    return f"dry-run {src} -> {dst}"


def install(*, repo: Path, systemd_dir: Path, apply: bool, migrate_v27: bool, daemon_reload: bool) -> list[str]:
    notes = []
    for rel in UNIT_FILES:
        src = repo / rel
        if not src.is_file():
            raise FileNotFoundError(rel)
        notes.append(copy_file(src, systemd_dir / src.name, apply=apply))
    if migrate_v27:
        src = repo / DROPIN_SRC
        if not src.is_file():
            raise FileNotFoundError(DROPIN_SRC)
        notes.append(copy_file(src, systemd_dir / DROPIN_DST, apply=apply))
    for rel in (WRAPPER, CLI):
        path = repo / rel
        if not path.is_file():
            raise FileNotFoundError(rel)
        notes.append(f"present {path}")
    if apply and daemon_reload and Path("/run/systemd/system").is_dir():
        subprocess.run(["/usr/bin/systemctl", "daemon-reload"], check=True, timeout=30)
        notes.append("systemctl daemon-reload")
    elif apply and daemon_reload:
        notes.append("skipped daemon-reload (systemd not running)")
    return notes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=ROOT)
    parser.add_argument("--systemd-dir", type=Path, default=Path("/etc/systemd/system"))
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--no-migrate-v27", action="store_true")
    parser.add_argument("--no-daemon-reload", action="store_true")
    args = parser.parse_args(argv)
    notes = install(
        repo=args.repo,
        systemd_dir=args.systemd_dir,
        apply=args.apply,
        migrate_v27=not args.no_migrate_v27,
        daemon_reload=not args.no_daemon_reload,
    )
    for line in notes:
        print(line)
    if not args.apply:
        print("dry-run only; pass --apply to copy units", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
