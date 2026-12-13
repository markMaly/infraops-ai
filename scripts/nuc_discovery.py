#!/usr/bin/env python3
"""Read-only deployment inventory. No enrollment or live write authorization.

Never prints secrets, passwords, API keys, or credential file contents.
"""
import argparse
import json
import os
from pathlib import Path
import platform
import re
import sqlite3
import stat
import subprocess
import sys
import time

CONTAINERS = (
    "infraops-ai-agent-1",
    "infraops-ai-agent",
    "grafana",
    "prometheus",
    "loki",
    "alloy",
    "cloudflared",
    "cadvisor",
)
UNITS = (
    "docker.service",
    "infraops-auto-deploy.service",
    "infraops-auto-deploy.timer",
    "infraops-independent-watchdog.service",
    "infraops-sqlite-backup.timer",
    "infraops-mikrotik-backup.timer",
    "infraops-backup-v27.service",
    "infraops-device-helpers.timer",
    "infraops-executor-v24.service",
    "infraops-executor.service",
)
ROOTS = (
    Path("/opt/infraops-executor"),
    Path("/var/lib/infraops-device"),
    Path("/var/lib/infraops-deploy"),
)
DEPLOY_STATE = Path("/var/lib/infraops-deploy/state.json")
PENDING_MARKER = Path("/var/lib/infraops-deploy/state.json.pending")
AUTO_CHECKOUT = Path("/opt/infraops-auto")
SIGNERS_CANONICAL = Path("/etc/infraops-allowed-signers")
SIGNERS_LEGACY = Path("/root/infraops-allowed-signers")
DEPLOY_CONFIG = Path("/root/infraops-deploy.json")
STOP_SETTINGS_CANDIDATES = (
    Path("/var/lib/infraops-deploy/emergency-stop.json"),
    Path("/var/lib/infraops-device/emergency-stop.json"),
    Path("/data/emergency-stop.json"),
)


def command(argv):
    result = subprocess.run(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=8,
        check=True,
    )
    if len(result.stdout) > 262144:
        raise ValueError("Inventory output too large")
    return result.stdout.decode("utf-8")


def inspect_container(name, run):
    # Explicit projections only; never inspect Config.Env, labels, or command arguments.
    fmt = "{{.Id}}\n{{.State.Status}}\n{{.HostConfig.RestartPolicy.Name}}\n{{json .Mounts}}"
    try:
        ident, status, restart, mounts = run(
            ["/usr/bin/docker", "inspect", "--type", "container", "--format", fmt, "--", name]
        ).splitlines()
        if not re.fullmatch(r"[a-f0-9]{64}", ident):
            raise ValueError("Invalid container identity")
        rows = json.loads(mounts)
        if not isinstance(rows, list) or len(rows) > 128:
            raise ValueError("Invalid mounts")
        return {
            "name": name,
            "id": ident,
            "status": status,
            "restart_policy": restart,
            "mounts": [
                {k: r[k] for k in ("Type", "Source", "Destination", "RW") if k in r} for r in rows
            ],
        }
    except Exception as exc:
        return {"name": name, "status": "unavailable", "error_type": type(exc).__name__}


def inspect_unit(name, run):
    try:
        raw = run(
            [
                "/usr/bin/systemctl",
                "show",
                "--property=LoadState,ActiveState,SubState,UnitFileState,MainPID",
                "--",
                name,
            ]
        )
        fields = dict(line.split("=", 1) for line in raw.splitlines())
        keys = ("LoadState", "ActiveState", "SubState", "UnitFileState", "MainPID")
        return {"name": name, **{k: fields[k] for k in keys if k in fields}}
    except Exception as exc:
        return {"name": name, "status": "unavailable", "error_type": type(exc).__name__}


def candidate_files(root):
    # Do not follow symlinks or read file contents. Bounded directory traversal.
    items = []
    pending = [(Path(root), 0)]
    visited = 0
    while pending and visited < 2048:
        folder, depth = pending.pop()
        try:
            if folder.resolve() != folder or not stat.S_ISDIR(folder.lstat().st_mode):
                continue
            with os.scandir(folder) as entries:
                for entry in entries:
                    visited += 1
                    if visited > 2048:
                        break
                    try:
                        info = entry.stat(follow_symlinks=False)
                        if stat.S_ISDIR(info.st_mode) and depth < 3:
                            if entry.name in ("audit", "backups", "data", "operations", "state"):
                                pending.append((Path(entry.path), depth + 1))
                        elif stat.S_ISREG(info.st_mode) and Path(entry.name).suffix in (
                            ".db",
                            ".sqlite",
                            ".sqlite3",
                            ".jsonl",
                            ".json",
                        ):
                            items.append(
                                {
                                    "path": entry.path,
                                    "bytes": info.st_size,
                                    "uid": info.st_uid,
                                    "mode": oct(stat.S_IMODE(info.st_mode)),
                                    "links": info.st_nlink,
                                }
                            )
                    except OSError:
                        continue
        except OSError:
            continue
    return {
        "root": str(root),
        "files": items,
        "truncated": bool(pending or visited >= 2048),
        "complete": False,
    }


def _read_os_release():
    path = Path("/etc/os-release")
    if not path.is_file():
        return {"status": "unavailable"}
    fields = {}
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if "=" not in line or line.startswith("#"):
                continue
            key, value = line.split("=", 1)
            if key in ("NAME", "VERSION", "VERSION_ID", "PRETTY_NAME", "ID"):
                fields[key] = value.strip().strip('"')
    except OSError as exc:
        return {"status": "unavailable", "error_type": type(exc).__name__}
    return fields


def _mem_total_kb():
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        return None
    return None


def _disk_capacity(path, run):
    try:
        raw = run(["/bin/df", "-B1", "--output=size,avail,target", "--", str(path)])
        lines = [ln for ln in raw.splitlines() if ln.strip()]
        if len(lines) < 2:
            raise ValueError("df_rows")
        size_s, avail_s, target = lines[-1].split()
        return {
            "path": str(path),
            "size_bytes": int(size_s),
            "avail_bytes": int(avail_s),
            "mount": target,
        }
    except Exception as exc:
        return {"path": str(path), "status": "unavailable", "error_type": type(exc).__name__}


def _path_meta(path):
    try:
        info = path.lstat()
        return {
            "path": str(path),
            "exists": True,
            "is_symlink": stat.S_ISLNK(info.st_mode),
            "is_file": stat.S_ISREG(info.st_mode),
            "is_dir": stat.S_ISDIR(info.st_mode),
            "bytes": info.st_size if stat.S_ISREG(info.st_mode) else None,
            "uid": info.st_uid,
            "mode": oct(stat.S_IMODE(info.st_mode)),
        }
    except OSError:
        return {"path": str(path), "exists": False}


def _safe_json_keys(path, allow):
    meta = _path_meta(path)
    if not meta.get("exists") or not meta.get("is_file"):
        return {**meta, "keys": {}}
    try:
        if meta["bytes"] is None or meta["bytes"] > 262144:
            raise ValueError("file_too_large")
        payload = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("not_object")
        keys = {k: payload[k] for k in allow if k in payload and isinstance(payload[k], (str, int, float, bool))}
        return {**meta, "keys": keys}
    except Exception as exc:
        return {**meta, "keys": {}, "error_type": type(exc).__name__}


def _emergency_stop_state():
    for path in STOP_SETTINGS_CANDIDATES:
        meta = _path_meta(path)
        if not meta.get("exists") or not meta.get("is_file"):
            continue
        try:
            if meta["bytes"] is None or meta["bytes"] > 65536:
                raise ValueError("file_too_large")
            payload = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(payload, dict) or type(payload.get("emergency_stop")) is not bool:
                return {
                    "path": str(path),
                    "status": "invalid",
                    "emergency_stop": None,
                    "readable": False,
                }
            return {
                "path": str(path),
                "status": "ok",
                "emergency_stop": payload["emergency_stop"],
                "readable": True,
            }
        except Exception as exc:
            return {
                "path": str(path),
                "status": "unavailable",
                "error_type": type(exc).__name__,
                "readable": False,
            }
    return {"status": "not_found", "emergency_stop": None, "readable": False}


def _claim_counts(db_path):
    meta = _path_meta(db_path)
    if not meta.get("exists") or not meta.get("is_file"):
        return {"database": str(db_path), "status": "unavailable"}
    try:
        with sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2) as db:
            tables = {
                row[0]
                for row in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            result = {"database": str(db_path), "status": "ok", "claims": {}, "reservations": {}}
            if "recovery_execution_claims" in tables:
                for state, count in db.execute(
                    "SELECT state, COUNT(*) FROM recovery_execution_claims GROUP BY state"
                ):
                    if isinstance(state, str) and type(count) is int:
                        result["claims"][state] = count
            if "recovery_reservations" in tables:
                for state, count in db.execute(
                    "SELECT state, COUNT(*) FROM recovery_reservations GROUP BY state"
                ):
                    if isinstance(state, str) and type(count) is int:
                        result["reservations"][state] = count
            unresolved = []
            for state in result["claims"]:
                if state not in (
                    "resolved",
                    "failed",
                    "verification_failed",
                    "blocked_stop",
                    "replay_blocked",
                    "observed_healthy",
                ):
                    unresolved.append({"ledger": "claims", "state": state, "count": result["claims"][state]})
            for state in result["reservations"]:
                if state not in ("completed", "denied", "failed", "blocked_stop", "replay_blocked"):
                    unresolved.append(
                        {"ledger": "reservations", "state": state, "count": result["reservations"][state]}
                    )
            result["unresolved"] = unresolved
            return result
    except Exception as exc:
        return {"database": str(db_path), "status": "unavailable", "error_type": type(exc).__name__}


def _process_identity(unit_row, run):
    try:
        pid = int(unit_row.get("MainPID") or "0")
    except (TypeError, ValueError):
        return {"status": "unavailable", "reason": "bad_pid"}
    if pid <= 0:
        return {"status": "inactive", "pid": pid}
    try:
        exe = Path(f"/proc/{pid}/exe").resolve()
        cmdline = Path(f"/proc/{pid}/cmdline").read_bytes().rstrip(b"\x00").split(b"\x00")
        argv = [part.decode("utf-8", "replace") for part in cmdline[:12]]
        # Strip likely secret-bearing argv (token/password/key patterns).
        safe_argv = []
        skip_next = False
        for part in argv:
            if skip_next:
                skip_next = False
                safe_argv.append("<redacted>")
                continue
            lower = part.lower()
            if any(tok in lower for tok in ("password", "token", "secret", "apikey", "api-key")):
                if part.startswith("-") and "=" not in part:
                    skip_next = True
                    safe_argv.append(part)
                else:
                    safe_argv.append("<redacted>")
                continue
            safe_argv.append(part)
        return {
            "status": "ok",
            "pid": pid,
            "exe": str(exe),
            "cmdline_argv": safe_argv,
        }
    except Exception as exc:
        return {"status": "unavailable", "pid": pid, "error_type": type(exc).__name__}


def host_inventory(run=command):
    checkout = {
        "path": str(AUTO_CHECKOUT),
        "exists": AUTO_CHECKOUT.is_dir(),
    }
    if checkout["exists"]:
        try:
            checkout["head"] = run(["/usr/bin/git", "-C", str(AUTO_CHECKOUT), "rev-parse", "HEAD"]).strip()
            checkout["status_porcelain"] = bool(
                run(["/usr/bin/git", "-C", str(AUTO_CHECKOUT), "status", "--porcelain"]).strip()
            )
        except Exception as exc:
            checkout["error_type"] = type(exc).__name__
    deploy_cfg = _safe_json_keys(
        DEPLOY_CONFIG,
        allow=(
            "agent_path",
            "executor_path",
            "expected_version",
            "schema_version",
        ),
    )
    # Nested database_paths / process_identity without dumping secrets.
    try:
        if DEPLOY_CONFIG.is_file() and DEPLOY_CONFIG.stat().st_size <= 262144:
            cfg = json.loads(DEPLOY_CONFIG.read_text(encoding="utf-8"))
            if isinstance(cfg, dict):
                paths = cfg.get("database_paths")
                if isinstance(paths, list):
                    deploy_cfg["database_paths"] = [
                        p for p in paths if isinstance(p, str) and p.startswith("/")
                    ][:16]
                identity = cfg.get("process_identity")
                if isinstance(identity, dict):
                    units = {}
                    for role in ("agent", "executor"):
                        row = identity.get(role)
                        if not isinstance(row, dict):
                            continue
                        if row.get("kind") == "systemd" and isinstance(row.get("unit"), str):
                            units[role] = {"kind": "systemd", "unit": row["unit"]}
                        elif row.get("kind") == "docker" and isinstance(row.get("container_id"), str):
                            units[role] = {
                                "kind": "docker",
                                "container_id": row.get("container_id"),
                                "compose_service": row.get("compose_service"),
                                "compose_project": row.get("compose_project"),
                            }
                    deploy_cfg["process_identity_units"] = units
    except Exception as exc:
        deploy_cfg["nested_error_type"] = type(exc).__name__

    return {
        "os_release": _read_os_release(),
        "architecture": platform.machine(),
        "python_version": platform.python_version(),
        "python_executable": sys.executable,
        "mem_total_kb": _mem_total_kb(),
        "disk": [
            _disk_capacity("/", run),
            _disk_capacity("/var/lib/infraops-deploy", run),
            _disk_capacity("/opt/infraops-auto", run),
        ],
        "auto_deploy_checkout": checkout,
        "signers": {
            "canonical": _path_meta(SIGNERS_CANONICAL),
            "legacy": _path_meta(SIGNERS_LEGACY),
        },
        "deploy_config_projection": deploy_cfg,
        "deploy_state_projection": _safe_json_keys(
            DEPLOY_STATE,
            allow=("commit", "version", "status", "schema_version", "candidate"),
        ),
        "pending_marker": _path_meta(PENDING_MARKER),
        "emergency_stop": _emergency_stop_state(),
    }


def collect(run=command):
    containers = [inspect_container(n, run) for n in CONTAINERS]
    units = [inspect_unit(n, run) for n in UNITS]
    roots = list(ROOTS)
    for c in containers:
        if c["name"] not in ("infraops-ai-agent-1", "infraops-ai-agent"):
            continue
        for m in c.get("mounts", []):
            source = m.get("Source")
            dest = m.get("Destination")
            if (
                dest in ("/data", "/opt/infraops-ai/data")
                and isinstance(source, str)
                and source.startswith("/")
                and source != "/"
            ):
                roots.append(Path(source))
            if (
                dest in ("/opt/infraops-ai", "/app")
                and isinstance(source, str)
                and source.startswith("/")
                and source != "/"
            ):
                roots.append(Path(source))
    host = host_inventory(run=run)
    db_paths = host.get("deploy_config_projection", {}).get("database_paths") or []
    claims = [_claim_counts(Path(p)) for p in db_paths[:8]]
    processes = {}
    for unit in units:
        if unit.get("name") in (
            "infraops-auto-deploy.service",
            "infraops-executor-v24.service",
            "infraops-executor.service",
            "infraops-independent-watchdog.service",
        ):
            processes[unit["name"]] = _process_identity(unit, run)
    return {
        "schema": 2,
        "observed": time.time(),
        "host": host,
        "containers": containers,
        "units": units,
        "processes": processes,
        "candidate_files": [candidate_files(r) for r in dict.fromkeys(roots)],
        "execution_ledgers": claims,
        "authority": "none",
        "inventory_complete": False,
        "quiescence_verified": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    print(json.dumps(collect(), indent=2))


if __name__ == "__main__":
    main()
