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
import sys
import time
from contextlib import closing

_SCRIPTS_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _SCRIPTS_DIR.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

try:
    from . import deploy
    from . import deployment_gates
    from . import release_authorization
    from . import schema_migration_admission as schema_admit
except ImportError:
    import deploy
    import deployment_gates
    import release_authorization
    import schema_migration_admission as schema_admit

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
    "schema_migration_admission",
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


def parse_os_release(text: str) -> dict:
    """Parse /etc/os-release. Rejects empty / malformed content."""
    if not isinstance(text, str) or not text or len(text) > 65536:
        raise ValueError("os_release_unreadable")
    fields: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            continue
        fields[key] = value
    if not fields.get("ID") or not fields.get("VERSION_ID"):
        raise ValueError("os_release_missing_identity")
    return fields


def read_os_release(path: Path | str = "/etc/os-release") -> dict:
    return parse_os_release(Path(path).read_text(encoding="utf-8"))


def systemd_present(marker: Path | str = "/run/systemd/system") -> bool:
    try:
        return Path(marker).is_dir()
    except OSError:
        return False


def evaluate_platform_contract(
    *,
    host_info: dict,
    os_release: dict,
    systemd_ok: bool,
    arch: str | None = None,
) -> dict:
    """PR11-AUD-008: Ubuntu 24.04 NUC platform contract (fail-closed)."""
    system = host_info.get("system")
    release = str(host_info.get("release") or "")
    architecture = arch or host_info.get("architecture")
    if system != "Linux":
        raise ValueError("unsupported_os")
    if not release:
        raise ValueError("missing_kernel_release")
    major = release.split(".", 1)[0]
    if not major.isdigit() or int(major) < 6:
        raise ValueError("kernel_too_old_for_ubuntu_2404")
    if architecture not in ("x86_64", "amd64"):
        raise ValueError("unsupported_architecture")
    distro = str(os_release.get("ID") or "").lower()
    version_id = str(os_release.get("VERSION_ID") or "")
    if distro != "ubuntu":
        raise ValueError("distribution_not_ubuntu")
    if version_id != "24.04":
        raise ValueError("ubuntu_version_unsupported")
    if systemd_ok is not True:
        raise ValueError("systemd_required")
    return {
        "distribution": "ubuntu",
        "version_id": version_id,
        "architecture": architecture,
        "kernel_release": release,
        "systemd": True,
        "target": "ubuntu-24.04-nuc",
        "pretty_name": os_release.get("PRETTY_NAME"),
    }


V237_SAFETY_LEDGERS = schema_admit.V237_SAFETY_LEDGERS


def _unresolved_claims(config, *, installed_version=None):
    """Count unresolved claims when the ledger exists. Missing ledgers are handled by schema admission."""
    total = 0
    for path in deploy.validate_database_paths(config):
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if installed_version and schema_admit.version_requires_v237_ledgers(installed_version):
                missing = [name for name in V237_SAFETY_LEDGERS if name not in tables]
                if missing:
                    raise ValueError("missing_v237_safety_ledger:" + ",".join(missing))
            if "recovery_execution_claims" not in tables:
                continue
            total += db.execute(
                """SELECT COUNT(*) FROM recovery_execution_claims
                   WHERE state IN ('executing','verifying','quarantined','reconciliation_required')"""
            ).fetchone()[0]
    return total


def _emergency_stop_readable(config):
    """Read emergency_stop without mutating. Empty legacy tables are not ambiguous.

    Zero rows: legitimate V2.33 uninitialized settings → report clear stop with
    legacy_empty=True (migration initializes safe defaults during install).
    Multiple id=1 rows or non-bool stop: fail-closed.
    """
    for path in deploy.validate_database_paths(config):
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
            if not db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='resolver_settings'"
            ).fetchone():
                continue
            rows = db.execute("SELECT data FROM resolver_settings WHERE id=1 LIMIT 2").fetchall()
            if len(rows) > 1:
                raise ValueError(
                    "ambiguous_resolver_settings: multiple id=1 rows in "
                    f"{path}; previous emergency_stop cannot be established (fail-closed)"
                )
            if len(rows) == 0:
                return {
                    "emergency_stop": False,
                    "legacy_empty": True,
                    "path": str(path),
                }
            try:
                settings = json.loads(rows[0][0])
            except Exception as exc:
                raise ValueError(
                    "resolver_settings_invalid_json: fail-closed "
                    f"path={path} error={type(exc).__name__}"
                ) from None
            if not isinstance(settings, dict) or "emergency_stop" not in settings:
                raise ValueError(
                    "emergency_stop_missing: resolver_settings.id=1 lacks boolean "
                    f"emergency_stop; fail-closed path={path}"
                )
            stop = settings.get("emergency_stop")
            if type(stop) is not bool:
                raise ValueError(
                    "emergency_stop_not_bool: "
                    f"got {type(stop).__name__}; fail-closed path={path}"
                )
            return {"emergency_stop": stop is True, "legacy_empty": False, "path": str(path)}
    raise ValueError(
        "resolver_settings_unavailable: no readable resolver_settings table in database_paths"
    )


def _require_signature(verify_signature, candidate):
    """Exact True required. False/None/other must never PASS."""
    if verify_signature is None:
        raise ValueError("signature_verifier_missing")
    try:
        ok = verify_signature(candidate)
    except Exception:
        raise
    if ok is not True:
        raise ValueError("signature_untrusted")
    return {"verified": True}


def readiness(
    repo,
    config_path,
    candidate,
    *,
    api=deploy,
    host=capacity,
    authorization_path=None,
    verify_signature=None,
    os_release_reader=read_os_release,
    systemd_probe=systemd_present,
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
            message = str(exc).strip()
            # Actionable sanitized codes only — never free-form config/secret text.
            if message and "\n" not in message and "\x00" not in message:
                code = message.split(":", 1)[0].strip()
                if re.fullmatch(r"[a-z0-9_]{1,80}", code):
                    if name in (
                        "os_compatibility",
                        "python_version",
                        "schema_migration_admission",
                        "emergency_stop_readable",
                        "active_execution_claims",
                        "trusted_signature",
                        "release_authorization",
                        "database_integrity",
                    ):
                        # Optional single sanitized detail segment after the code.
                        if ":" in message:
                            detail = message.split(":", 1)[1].strip()
                            if detail and re.fullmatch(
                                r"[A-Za-z0-9_./,=+\- ]{1,160}", detail
                            ):
                                checks[name]["error"] = f"{code}:{detail[:160]}"
                            else:
                                checks[name]["error"] = code
                        else:
                            checks[name]["error"] = code
            return False, None

    def host_check():
        info = host()
        result["host"] = info
        arch = info.get("architecture")
        if arch not in ("x86_64", "amd64"):
            raise ValueError("Unsupported architecture")
        # Empty/missing system must not soft-pass as compatible.
        if info.get("system") != "Linux":
            raise ValueError("Unsupported operating system")
        cpu = info.get("cpu_count")
        mem = info.get("memory_available_bytes")
        if type(cpu) is not int or type(mem) is not int:
            raise ValueError("host_capacity_fields_invalid")
        if cpu < 2 or mem < 1024 * MIB:
            raise ValueError("Insufficient baseline capacity")
        return info

    check("host_capacity", host_check)

    def os_check():
        info = result.get("host") or host()
        release_fields = os_release_reader()
        systemd_ok = systemd_probe() is True
        contract = evaluate_platform_contract(
            host_info=info,
            os_release=release_fields,
            systemd_ok=systemd_ok,
        )
        result["platform"] = contract
        return contract

    check("os_compatibility", os_check)

    def python_check():
        info = result.get("host") or host()
        version = info.get("python_version") or platform.python_version()
        parts = str(version).split(".")
        if len(parts) < 2 or not parts[0].isdigit() or not parts[1].isdigit():
            raise ValueError("python_version_unparseable")
        major, minor = int(parts[0]), int(parts[1])
        if (major, minor) < (3, 11):
            raise ValueError("python_too_old")
        if (major, minor) >= (4, 0):
            raise ValueError("python_major_unsupported")
        return {"python_version": version}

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
        "schema_migration_admission",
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
                "route": plan.get("route"),
            }
            return plan

        plan_ok, plan = check("upgrade_plan", plan_check)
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
            installed = (plan or {}).get("current") if plan_ok else None
            target = (plan or {}).get("target") if plan_ok else None

            def claims_check():
                unresolved = _unresolved_claims(config, installed_version=installed)
                if unresolved > 0:
                    raise ValueError("unresolved_claims")
                return {"unresolved": 0}

            check("active_execution_claims", claims_check)

            def schema_admission_check():
                if not installed or not target:
                    raise ValueError("upgrade_versions_unavailable")
                paths = deploy.validate_database_paths(config)
                admission = schema_admit.admit_upgrade_schema(
                    installed_version=str(installed),
                    candidate_version=str(target),
                    database_paths=paths,
                    verify_migration_copy=True,
                )
                result["schema_admission"] = {
                    "installed": installed,
                    "candidate": target,
                    "authorized_migration": admission.get("authorized_migration"),
                }
                if admission.get("decision") != "GO":
                    raise ValueError("schema_admission_no_go")
                return admission

            check("schema_migration_admission", schema_admission_check)
            check("emergency_stop_readable", lambda: _emergency_stop_readable(config))
        else:
            checks["backup_capacity_lower_bound"] = {"status": "NOT_RUN"}
            checks["active_execution_claims"] = {"status": "NOT_RUN"}
            checks["schema_migration_admission"] = {"status": "NOT_RUN"}
            checks["emergency_stop_readable"] = {"status": "NOT_RUN"}

    if verify_signature is not None:
        check("trusted_signature", lambda: _require_signature(verify_signature, candidate))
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
            if auth.get("scope") != "software_install_only":
                raise PermissionError("scope_not_software_install")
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


def _cli_verify_signature(repo, signers):
    """Bind readiness to the same signed-revision verifier used by auto_deploy."""
    try:
        from . import auto_deploy
    except ImportError:
        import auto_deploy

    def verify(candidate):
        auto_deploy.verify_signed_revision(repo, signers, candidate)
        return True

    return verify


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--authorization", type=Path)
    parser.add_argument(
        "--signers",
        type=Path,
        help="SSH allowedSignersFile; required for production GO (trusted_signature)",
    )
    parser.add_argument("--json", action="store_true", help="Machine-readable only")
    args = parser.parse_args()
    verify = None
    if args.signers is not None:
        signers = deployment_gates.verify_signers_file(args.signers)
        verify = _cli_verify_signature(args.repo, signers)
    result = readiness(
        args.repo,
        args.config,
        args.candidate,
        authorization_path=args.authorization,
        verify_signature=verify,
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
