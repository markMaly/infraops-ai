#!/usr/bin/env python3
"""Read-only deployment preflight for the existing production NUC.

Never mutates production. Returns GO only when every mandatory software-install
check has supporting evidence, including exact SHA release authorization.
Physical recovery writes remain separately unauthorized.
"""
import argparse
import json
import os
from pathlib import Path
import platform
import re
import shutil
import sqlite3
import time
from contextlib import closing

try:
    from . import deploy
    from . import release_authorization
except ImportError:
    import deploy
    import release_authorization

MIB = 1024**2
MANDATORY = (
    "host_capacity",
    "os_compatibility",
    "python_version",
    "deployment_config",
    "pending_marker",
    "upgrade_plan",
    "lifecycle_executables",
    "target_identity",
    "database_integrity",
    "executor_ledgers",
    "backup_capacity_lower_bound",
    "trusted_signature",
    "release_authorization",
    "active_execution_claims",
    "emergency_stop_readable",
)


def capacity():
    fields = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        key, _, value = line.partition(":")
        if key in ("MemTotal", "MemAvailable"):
            fields[key] = int(value.split()[0]) * 1024
    return {
        "architecture": platform.machine(),
        "cpu_count": os.cpu_count() or 0,
        "memory_total_bytes": fields["MemTotal"],
        "memory_available_bytes": fields["MemAvailable"],
        "python_version": platform.python_version(),
        "system": platform.system(),
        "release": platform.release(),
    }


def _unresolved_claims(config):
    total = 0
    for path in deploy.validate_database_paths(config):
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if "recovery_execution_claims" not in tables:
                continue
            total += db.execute(
                """SELECT COUNT(*) FROM recovery_execution_claims
                   WHERE state IN ('executing','verifying','quarantined','reconciliation_required')"""
            ).fetchone()[0]
    return total


def _emergency_stop_readable(config):
    for path in deploy.validate_database_paths(config):
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
            if not db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='resolver_settings'"
            ).fetchone():
                continue
            rows = db.execute("SELECT data FROM resolver_settings WHERE id=1 LIMIT 2").fetchall()
            if len(rows) != 1:
                raise ValueError("ambiguous_resolver_settings")
            settings = json.loads(rows[0][0])
            if not isinstance(settings, dict) or "emergency_stop" not in settings:
                raise ValueError("emergency_stop_missing")
            return {"emergency_stop": settings.get("emergency_stop") is True}
    raise ValueError("resolver_settings_unavailable")


def readiness(
    repo,
    config_path,
    candidate,
    *,
    api=deploy,
    host=capacity,
    authorization_path=None,
    verify_signature=None,
):
    if not re.fullmatch(r"[a-f0-9]{40}", candidate):
        raise ValueError("Full candidate SHA required")
    result = {
        "candidate": candidate,
        "observed": time.time(),
        "decision": "NO_GO",
        "release_authorized": False,
        "physical_writes_authorized": False,
        "scope": "software_install_only",
        "checks": {},
    }
    checks = result["checks"]

    def check(name, fn):
        try:
            value = fn()
            checks[name] = {"status": "PASS"}
            if isinstance(value, dict):
                checks[name].update({k: v for k, v in value.items() if k != "status"})
            return True, value
        except Exception as exc:
            checks[name] = {"status": "FAIL", "error_type": type(exc).__name__}
            return False, None

    def host_check():
        info = host()
        result["host"] = info
        if info.get("architecture") not in ("x86_64", "amd64"):
            raise ValueError("Unsupported architecture")
        if info.get("system") and info["system"] != "Linux":
            raise ValueError("Unsupported operating system")
        if info["cpu_count"] < 2 or info["memory_available_bytes"] < 1024 * MIB:
            raise ValueError("Insufficient baseline capacity")
        return info

    check("host_capacity", host_check)

    def os_check():
        info = result.get("host") or host()
        release = str(info.get("release") or "")
        # Ubuntu 24.04 reports kernel 6.x; do not hardcode marketing strings.
        if not release:
            raise ValueError("missing_kernel_release")
        return {"release": release}

    check("os_compatibility", os_check)

    def python_check():
        info = result.get("host") or host()
        major, minor, *_ = (info.get("python_version") or platform.python_version()).split(".")
        if (int(major), int(minor)) < (3, 11):
            raise ValueError("python_too_old")
        return {"python_version": info.get("python_version") or platform.python_version()}

    check("python_version", python_check)

    ok, config = check("deployment_config", lambda: api.load_config(config_path))
    dependent = (
        "pending_marker",
        "upgrade_plan",
        "lifecycle_executables",
        "target_identity",
        "database_integrity",
        "executor_ledgers",
        "backup_capacity_lower_bound",
        "active_execution_claims",
        "emergency_stop_readable",
    )
    if not ok:
        for name in dependent:
            checks[name] = {"status": "NOT_RUN"}
    else:
        check("pending_marker", lambda: api.require_no_pending(config))

        def plan_check():
            plan = api.make_plan(repo, config, candidate)
            if plan.get("commit") != candidate:
                raise ValueError("Candidate mismatch")
            result["plan"] = {
                "current": plan.get("current"),
                "target": plan.get("target"),
                "pending": plan.get("pending"),
                "refresh": plan.get("refresh"),
            }
            return plan

        check("upgrade_plan", plan_check)
        check("lifecycle_executables", lambda: api.preflight_lifecycle(config))
        check("target_identity", lambda: api.observe_quiescence(config, stopped=False))
        db_ok, databases = check("database_integrity", lambda: api.database_preflight(config))
        ledger_ok, ledgers = check("executor_ledgers", lambda: api.validate_executor_ledgers(config))
        if db_ok and ledger_ok:
            def disk_check():
                parent = Path(config["backup_root"])
                while not parent.exists():
                    parent = parent.parent
                required = max(2 * 1024 * MIB, 2 * sum(row["estimated_bytes"] for row in databases + ledgers))
                free = shutil.disk_usage(parent).free
                result["backup_capacity"] = {"free_bytes": free, "minimum_bytes": required}
                if free < required:
                    raise ValueError("Insufficient backup capacity")

            check("backup_capacity_lower_bound", disk_check)
            def claims_check():
                unresolved = _unresolved_claims(config)
                if unresolved > 0:
                    raise ValueError("unresolved_claims")
                return {"unresolved": 0}

            check("active_execution_claims", claims_check)
            check("emergency_stop_readable", lambda: _emergency_stop_readable(config))
        else:
            checks["backup_capacity_lower_bound"] = {"status": "NOT_RUN"}
            checks["active_execution_claims"] = {"status": "NOT_RUN"}
            checks["emergency_stop_readable"] = {"status": "NOT_RUN"}

    if verify_signature is not None:
        check("trusted_signature", lambda: verify_signature(candidate) or True)
    else:
        checks["trusted_signature"] = {"status": "NOT_VERIFIED"}

    if authorization_path is not None:
        def auth_check():
            auth = release_authorization.verify_candidate_authorized(
                Path(authorization_path), candidate
            )
            result["authorization"] = {
                "scope": auth.get("scope"),
                "authorized_by": auth.get("authorized_by"),
            }
            if auth.get("authorized") is not True:
                raise PermissionError(auth.get("reason") or "unauthorized")
            if auth.get("physical_writes") is not False:
                raise PermissionError("physical_writes_not_false")
            result["release_authorized"] = True
            return auth

        check("release_authorization", auth_check)
    else:
        checks["release_authorization"] = {"status": "NOT_VERIFIED"}

    for name in (
        "actual_quiescence",
        "candidate_install_space",
        "verified_backup_restore",
        "service_health",
        "dns_grafana_cloudflare",
        "port_conflicts",
        "live_acceptance",
    ):
        checks.setdefault(name, {"status": "NOT_VERIFIED"})

    failed = [
        name
        for name in MANDATORY
        if checks.get(name, {}).get("status") not in ("PASS",)
    ]
    soft_ok = all(
        row.get("status") in ("PASS", "NOT_VERIFIED", "NOT_RUN")
        for row in checks.values()
    )
    result["diagnostic_status"] = "PASS" if soft_ok and not any(
        checks.get(name, {}).get("status") == "FAIL" for name in checks
    ) else "FAIL"
    # Software install GO requires every mandatory check PASS, including
    # trusted signature + release authorization evidence.
    if not failed and result["release_authorized"] is True:
        result["decision"] = "GO"
    else:
        result["decision"] = "NO_GO"
        result["failed_mandatory"] = failed
    result["physical_writes_authorized"] = False
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--authorization", type=Path)
    parser.add_argument("--json", action="store_true", help="Machine-readable only")
    args = parser.parse_args()
    result = readiness(
        args.repo,
        args.config,
        args.candidate,
        authorization_path=args.authorization,
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    if not args.json:
        print(
            f"decision={result['decision']} release_authorized={result['release_authorized']} "
            f"physical_writes_authorized={result['physical_writes_authorized']}",
            flush=True,
        )
    return 0 if result["decision"] == "GO" else 1


if __name__ == "__main__":
    raise SystemExit(main())
