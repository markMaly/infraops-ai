#!/usr/bin/env python3
"""Standalone MikroTik /export terse backup.

Does not import app.py. Frozen V2.38 Exact app.py binds ThreadingHTTPServer at
import (BUG-V238-PROD-001); scheduled jobs must not load it.

SSH uses Paramiko (present in Exact; OpenSSH is not). Same posture as the
frozen agent: RejectPolicy, enrolled known_hosts, no agent, exec only.

Read-only except intended backup artifact writes and an optional audit insert.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import io
import json
import os
import re
import secrets
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Callable, Mapping

EXIT_OK = 0
EXIT_PARTIAL = 1
EXIT_EMPTY = 2
EXIT_DEADLINE = 3
EXIT_CONFIG = 4
EXIT_UNEXPECTED = 5

EXPORT_COMMAND = "/export terse"
DEVICE_NAME = re.compile(r"[A-Za-z0-9_.-]{1,64}\Z")
IPV4 = re.compile(
    r"(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\Z"
)
EXPORT_HAS_MENU = re.compile(r"(?m)^/")
EXPORT_FAILURE = re.compile(r"(?im)^\s*(#error|failure:|syntax error|not enough permissions)")

# Same enrolled set as source/app.py ALL_DEVICES (V2.7+).
DEFAULT_DEVICES = {
    "CCR2004-Core": "192.168.7.1",
    "CRS310-SERVEROVNA": "192.168.7.3",
    "CRS310-OBYVACKA": "192.168.7.4",
}

DEFAULT_IDENTITY = "/run/infraops-ssh/id_ed25519"
DEFAULT_KNOWN_HOSTS = "/run/infraops-ssh/known_hosts"
DEFAULT_SSH_USER = "infraops"
# Frozen Exact has no OpenSSH client. These paths are never a fallback.
FORBIDDEN_SSH_BINS = frozenset(
    {"/usr/bin/ssh", "/bin/ssh", "/usr/local/bin/ssh", "/usr/sbin/ssh", "/sbin/ssh"}
)
Fetch = Callable[[str, str, float], subprocess.CompletedProcess[str]]
DEFAULT_BACKUP_ROOT = "/data/daily-backups"
DEFAULT_DATABASE = "/data/history.db"
DEFAULT_PER_DEVICE_TIMEOUT = 45
DEFAULT_DEADLINE = 300
SSH_CONNECT_TIMEOUT = "5"


class ConfigError(ValueError):
    """Operator/environment configuration is invalid."""


def default_devices() -> dict[str, str]:
    raw = os.environ.get("INFRAOPS_MIKROTIK_BACKUP_DEVICES")
    if not raw:
        return dict(DEFAULT_DEVICES)
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ConfigError("INFRAOPS_MIKROTIK_BACKUP_DEVICES must be JSON object name→IPv4") from exc
    if not isinstance(parsed, dict) or not parsed:
        raise ConfigError("INFRAOPS_MIKROTIK_BACKUP_DEVICES must be a non-empty object")
    return validate_devices(parsed)


def validate_devices(devices: Mapping[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for name, ip in devices.items():
        if not isinstance(name, str) or not DEVICE_NAME.fullmatch(name):
            raise ConfigError(f"Invalid device name: {name!r}")
        if not isinstance(ip, str) or not IPV4.fullmatch(ip):
            raise ConfigError(f"Invalid IPv4 for {name}: {ip!r}")
        out[name] = ip
    if not out:
        raise ConfigError("No devices configured")
    return out


def validate_export(stdout: str, stderr: str, returncode: int) -> None:
    if returncode or stderr.strip() or not EXPORT_HAS_MENU.search(stdout) or EXPORT_FAILURE.search(stdout):
        raise RuntimeError("Export failed or incomplete")


def reject_openssh(ssh_bin: str) -> None:
    if ssh_bin in FORBIDDEN_SSH_BINS:
        raise ConfigError("OpenSSH is not in the frozen image; backup uses Paramiko")
    if not ssh_bin.startswith("/") or len(ssh_bin) > 4096:
        raise ConfigError("Invalid ssh binary path")


def ssh_argv(
    *,
    ssh_bin: str,
    identity: str,
    known_hosts: str,
    user: str,
    ip: str,
    command: str,
) -> list[str]:
    return [
        ssh_bin,
        "-T",
        "-i",
        identity,
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "UserKnownHostsFile=" + known_hosts,
        "-o",
        "ConnectTimeout=" + SSH_CONNECT_TIMEOUT,
        user + "@" + ip,
        command,
    ]


def subprocess_fetch(
    ip: str,
    command: str,
    timeout: float,
    *,
    ssh_bin: str,
    identity: str,
    known_hosts: str,
    user: str,
) -> subprocess.CompletedProcess[str]:
    """Hermetic test stub only. Production leaves ssh_bin unset and uses Paramiko."""
    reject_openssh(ssh_bin)
    argv = ssh_argv(
        ssh_bin=ssh_bin,
        identity=identity,
        known_hosts=known_hosts,
        user=user,
        ip=ip,
        command=command,
    )
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)


def paramiko_fetch(
    ip: str,
    command: str,
    timeout: float,
    *,
    identity: str,
    known_hosts: str,
    user: str,
) -> subprocess.CompletedProcess[str]:
    """Paramiko exec, matching frozen-agent read_device (no OpenSSH binary)."""
    import paramiko

    if timeout <= 0:
        raise ConfigError("Timeouts must be positive")
    ident = Path(identity)
    hosts = Path(known_hosts)
    if not ident.is_file() or not hosts.is_file():
        raise RuntimeError("SSH identity or known_hosts missing")
    data = ident.read_text(encoding="utf-8")
    key = None
    for cls in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey):
        try:
            key = cls.from_private_key(io.StringIO(data))
            break
        except (paramiko.SSHException, ValueError):
            continue
    if key is None:
        raise RuntimeError("Unsupported or unreadable SSH identity")
    client = paramiko.SSHClient()
    try:
        client.load_host_keys(str(hosts))
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        connect_timeout = min(5.0, timeout)
        client.connect(
            hostname=ip,
            port=22,
            username=user,
            pkey=key,
            timeout=connect_timeout,
            banner_timeout=connect_timeout,
            auth_timeout=connect_timeout,
            allow_agent=False,
            look_for_keys=False,
        )
        transport = client.get_transport()
        if transport is None or not transport.is_authenticated():
            raise RuntimeError("SSH connection or host authentication failed")
        stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
        stdin.close()
        out = stdout.read()
        err = stderr.read()
        code = stdout.channel.recv_exit_status()
        return subprocess.CompletedProcess(
            args=["paramiko"],
            returncode=int(code),
            stdout=out.decode("utf-8", "replace"),
            stderr=err.decode("utf-8", "replace"),
        )
    except (TimeoutError, subprocess.TimeoutExpired) as exc:
        raise subprocess.TimeoutExpired(command, timeout) from exc
    finally:
        client.close()


def write_artifact(folder: Path, body: str, when: datetime.datetime | None = None) -> Path:
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    stamp = (when or datetime.datetime.now(datetime.timezone.utc)).strftime("%Y%m%dT%H%M%SZ")
    path = folder / (stamp + "-" + secrets.token_hex(4) + ".rsc")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as handle:
        handle.write(body)
        handle.flush()
        os.fsync(handle.fileno())
    return path


def record_audit(database: Path, results: list[dict]) -> None:
    with sqlite3.connect(database) as db:
        db.execute("create table if not exists audit (ts real, operation text, result text)")
        db.execute(
            "insert into audit values (?,?,?)",
            (time.time(), "scheduled_backup", json.dumps(results)),
        )


def backup_one(
    device: str,
    ip: str,
    *,
    backup_root: Path,
    identity: str,
    known_hosts: str,
    user: str,
    timeout: float,
    fetch: Fetch,
) -> dict:
    del identity, known_hosts, user
    try:
        result = fetch(ip, EXPORT_COMMAND, timeout)
        validate_export(result.stdout or "", result.stderr or "", result.returncode)
        path = write_artifact(backup_root / device, result.stdout)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        return {
            "device": device,
            "status": "ok",
            "file": path.name,
            "bytes": path.stat().st_size,
            "sha256": digest,
        }
    except subprocess.TimeoutExpired as exc:
        return {"device": device, "status": "error", "error": "timeout:" + str(exc)[:180]}
    except Exception as exc:
        return {"device": device, "status": "error", "error": str(exc)[:200]}


def run_backup(
    devices: Mapping[str, str],
    *,
    backup_root: Path,
    database: Path | None = None,
    ssh_bin: str | None = None,
    identity: str = DEFAULT_IDENTITY,
    known_hosts: str = DEFAULT_KNOWN_HOSTS,
    user: str = DEFAULT_SSH_USER,
    per_device_timeout: float = DEFAULT_PER_DEVICE_TIMEOUT,
    deadline_seconds: float = DEFAULT_DEADLINE,
    fetch: Fetch | None = None,
    monotonic: Callable[[], float] = time.monotonic,
) -> tuple[list[dict], int]:
    if per_device_timeout <= 0 or deadline_seconds <= 0:
        raise ConfigError("Timeouts must be positive")
    if ssh_bin is not None:
        reject_openssh(ssh_bin)
    backup_root = Path(backup_root)
    if not backup_root.is_absolute():
        raise ConfigError("backup-root must be an absolute path")
    if not devices:
        return [], EXIT_EMPTY
    validated = validate_devices(devices)
    if fetch is None:
        if ssh_bin is None:
            runner: Fetch = lambda ip, command, timeout: paramiko_fetch(
                ip, command, timeout, identity=identity, known_hosts=known_hosts, user=user
            )
        else:
            runner = lambda ip, command, timeout: subprocess_fetch(
                ip,
                command,
                timeout,
                ssh_bin=ssh_bin,
                identity=identity,
                known_hosts=known_hosts,
                user=user,
            )
    else:
        runner = fetch
    started = monotonic()
    results: list[dict] = []
    truncated = False
    remaining_names = list(validated)
    for index, device in enumerate(remaining_names):
        elapsed = monotonic() - started
        leftover = deadline_seconds - elapsed
        if leftover <= 0:
            truncated = True
            for skipped in remaining_names[index:]:
                results.append({"device": skipped, "status": "error", "error": "deadline_exceeded"})
            break
        timeout = min(float(per_device_timeout), leftover)
        results.append(
            backup_one(
                device,
                validated[device],
                backup_root=backup_root,
                identity=identity,
                known_hosts=known_hosts,
                user=user,
                timeout=timeout,
                fetch=runner,
            )
        )
    if database is not None:
        record_audit(Path(database), results)
    return results, exit_code(results, truncated=truncated)


def exit_code(results: list[dict], *, truncated: bool) -> int:
    if truncated:
        return EXIT_DEADLINE
    if not results:
        return EXIT_EMPTY
    ok = [row for row in results if row.get("status") == "ok"]
    errors = [row for row in results if row.get("status") != "ok"]
    if errors:
        return EXIT_PARTIAL
    if not ok or any(int(row.get("bytes") or 0) <= 0 for row in ok):
        return EXIT_EMPTY
    return EXIT_OK


def parse_device_flags(values: list[str] | None) -> dict[str, str] | None:
    if not values:
        return None
    devices: dict[str, str] = {}
    for item in values:
        if "=" not in item:
            raise ConfigError("--device must be NAME=IPv4")
        name, ip = item.split("=", 1)
        devices[name] = ip
    return devices


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backup-root", type=Path, default=Path(DEFAULT_BACKUP_ROOT))
    parser.add_argument("--database", type=Path, default=None)
    parser.add_argument(
        "--no-audit",
        action="store_true",
        help="Do not write the scheduled_backup audit row (default writes when --database is set or default DB exists)",
    )
    parser.add_argument(
        "--ssh-bin",
        default=None,
        help="Hermetic test stub only. Production uses Paramiko; OpenSSH paths are rejected.",
    )
    parser.add_argument("--ssh-identity", default=DEFAULT_IDENTITY)
    parser.add_argument("--known-hosts", default=DEFAULT_KNOWN_HOSTS)
    parser.add_argument("--ssh-user", default=DEFAULT_SSH_USER)
    parser.add_argument("--per-device-timeout", type=float, default=DEFAULT_PER_DEVICE_TIMEOUT)
    parser.add_argument("--deadline-seconds", type=float, default=DEFAULT_DEADLINE)
    parser.add_argument(
        "--device",
        action="append",
        dest="devices",
        help="NAME=IPv4 (repeatable). Default: enrolled ALL_DEVICES / INFRAOPS_MIKROTIK_BACKUP_DEVICES",
    )
    return parser


def resolve_database(args: argparse.Namespace) -> Path | None:
    if args.no_audit:
        return None
    if args.database is not None:
        return Path(args.database)
    default = Path(DEFAULT_DATABASE)
    return default if default.exists() else None


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
        flagged = parse_device_flags(args.devices)
        devices = flagged if flagged is not None else default_devices()
        results, code = run_backup(
            devices,
            backup_root=args.backup_root,
            database=resolve_database(args),
            ssh_bin=args.ssh_bin,
            identity=args.ssh_identity,
            known_hosts=args.known_hosts,
            user=args.ssh_user,
            per_device_timeout=args.per_device_timeout,
            deadline_seconds=args.deadline_seconds,
        )
        print(json.dumps(results, ensure_ascii=False))
        return code
    except ConfigError as exc:
        print(json.dumps({"error": str(exc), "status": "config"}), file=sys.stderr)
        return EXIT_CONFIG
    except Exception as exc:
        print(json.dumps({"error": str(exc)[:200], "status": "unexpected"}), file=sys.stderr)
        return EXIT_UNEXPECTED


if __name__ == "__main__":
    raise SystemExit(main())
