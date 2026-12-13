#!/usr/bin/env python3
"""One-command production preflight with actionable error codes.

Composes existing m610 readiness, release checksum verification, shadow-mode
config checks, and emergency-stop readability. Never mutates infrastructure.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# install.sh / systemd invoke this via scripts/*.py so sys.path[0] is scripts/.
if str(ROOT) not in sys.path:
	sys.path.insert(0, str(ROOT))


def _err(code: str, detail: str | None = None) -> dict:
    row = {"status": "FAIL", "code": code}
    if detail:
        row["detail"] = detail
    return row


def _pass(payload: dict | None = None) -> dict:
    out = {"status": "PASS"}
    if payload:
        out.update(payload)
    return out


def check_host() -> dict:
    try:
        mem = None
        if Path("/proc/meminfo").is_file():
            fields = {}
            for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
                key, _, value = line.partition(":")
                if key in ("MemTotal", "MemAvailable"):
                    fields[key] = int(value.split()[0]) * 1024
            mem = fields
        disk = shutil.disk_usage(str(ROOT))
        py = tuple(int(x) for x in platform.python_version().split(".")[:2])
        if py < (3, 11):
            return _err("python_too_old", platform.python_version())
        if mem and mem.get("MemAvailable", 0) < 256 * 1024 * 1024:
            return _err("memory_low", str(mem.get("MemAvailable")))
        if disk.free < 2 * 1024 * 1024 * 1024:
            return _err("disk_low", str(disk.free))
        return _pass(
            {
                "python": platform.python_version(),
                "system": platform.system(),
                "memory": mem,
                "disk_free_bytes": disk.free,
            }
        )
    except Exception as exc:  # noqa: BLE001
        return _err("host_check_failed", type(exc).__name__)


def check_jarvis_admin_auth() -> dict:
    """Fail closed when browser admin auth cannot be initialized."""
    try:
        from resolver.admin_browser_auth import admin_initialized, load_auth_config
    except Exception as exc:  # pragma: no cover
        return _err("jarvis_admin_auth_import_failed", str(exc)[:200])
    try:
        cfg = load_auth_config()
    except Exception as exc:
        return _err("jarvis_admin_auth_config_invalid", str(exc)[:200])
    if admin_initialized(cfg):
        return _pass({"username": cfg.username, "state": str(cfg.state_path)})
    password_file = cfg.password_file
    if password_file and Path(password_file).is_file():
        return _pass(
            {
                "username": cfg.username,
                "initialized": False,
                "password_file_present": True,
                "action": "python3 -B scripts/jarvis_admin_init.py --from-env-file",
            }
        )
    return _err(
        "jarvis_admin_not_initialized",
        "Set JARVIS_ADMIN_PASSWORD_FILE and run scripts/jarvis_admin_init.py "
        "(refuses overwrite on routine deploy)",
    )


def check_dependencies() -> dict:
    missing = []
    for mod in ("cryptography", "paramiko", "dns", "argon2"):
        try:
            if mod == "dns":
                __import__("dns.resolver")
            elif mod == "argon2":
                __import__("argon2")
            else:
                __import__(mod)
        except ImportError:
            missing.append(mod)
    lock = ROOT / "requirements-integrations.lock.txt"
    bwrap = Path("/usr/bin/bwrap")
    bwrap_ok = bwrap.is_file() and os.access(bwrap, os.X_OK)
    if not lock.is_file():
        return _err("dependency_lock_missing")
    if missing:
        # Host bootstrap uses Ubuntu/Debian apt packages only — never system pip.
        apt_map = {
            "cryptography": "python3-cryptography",
            "paramiko": "python3-paramiko",
            "dns": "python3-dnspython",
        }
        packages = ",".join(apt_map[name] for name in missing if name in apt_map)
        detail = (
            "Host deps missing; authorized install bootstraps apt packages only ("
            + packages
            + "); never python3 -m pip on system Python"
        )
        if not bwrap_ok:
            detail += "; bubblewrap_missing:/usr/bin/bwrap"
        return _err("dependency_missing", detail)
    if not bwrap.is_file():
        return _err(
            "bubblewrap_missing",
            "Install bubblewrap (/usr/bin/bwrap); required for sandboxed candidate preparation",
        )
    if not os.access(bwrap, os.X_OK):
        return _err("bubblewrap_not_executable", str(bwrap))
    return _pass({"lock": "requirements-integrations.lock.txt", "bubblewrap": str(bwrap)})


def check_release_checksums() -> dict:
    try:
        from release_artifacts import verify_against_disk
    except ImportError:
        from scripts.release_artifacts import verify_against_disk
    path = ROOT / "deploy" / "release-checksums.json"
    if not path.is_file():
        return _err(
            "release_checksums_missing",
            "Run: python3 -B scripts/release_artifacts.py --write --update-manifest",
        )
    payload = json.loads(path.read_text(encoding="utf-8"))
    errors = verify_against_disk(payload, repo=ROOT)
    if errors:
        return _err("release_checksum_mismatch", ",".join(errors[:8]))
    return _pass({"commit": payload.get("commit"), "package_sha256": payload.get("package_sha256")})


def check_migrations() -> dict:
    """Debt #8: migration framework must validate before release/preflight GO."""
    try:
        from upgrades.migration_framework import discover_migrations, validate_all
    except Exception as exc:  # noqa: BLE001
        return _err("migration_framework_import", type(exc).__name__)
    errors = validate_all(ROOT)
    if errors:
        return _err("migration_validate_failed", ",".join(str(e) for e in errors[:8]))
    rows = discover_migrations(ROOT)
    return _pass({"migrations": len(rows), "validate_all": "ok"})


def check_production_config(path: Path | None) -> dict:
    if path is None:
        return _err("production_config_required", "Pass --production-config")
    try:
        if not path.is_file():
            return _err("production_config_missing", str(path))
        cfg = json.loads(path.read_text(encoding="utf-8"))
    except PermissionError:
        return _err("production_config_unreadable", str(path))
    except OSError as exc:
        return _err("production_config_unreadable", f"{type(exc).__name__}:{exc}")
    except Exception as exc:  # noqa: BLE001
        return _err("production_config_invalid_json", type(exc).__name__)
    if cfg.get("schema") != 1:
        return _err("production_config_schema", "expected schema 1")
    mode = cfg.get("operating_mode")
    if mode not in ("shadow", "with_rollback", "without_rollback"):
        return _err("operating_mode_invalid", str(mode))
    dns = cfg.get("dns_policy") or {}
    if dns.get("never_disrupt_both_peers") is not True:
        return _err("dns_dual_disrupt_policy_required")
    wan = cfg.get("wan_policy") or {}
    if wan.get("primary") != "starlink" or wan.get("backup") != "teltonika_5g":
        return _err("wan_policy_must_preserve_starlink_primary")
    integrations = cfg.get("integrations")
    if not isinstance(integrations, dict) or not integrations:
        return _err("integrations_required")
    missing = []
    for key, row in integrations.items():
        if not isinstance(row, dict):
            missing.append(key)
            continue
        for field, value in row.items():
            if isinstance(value, str) and value.startswith("MISSING"):
                missing.append(f"{key}.{field}")
    ai_block = cfg.get("ai")
    cloud_only_consumed = False
    if ai_block is not None:
        try:
            if str(ROOT) not in sys.path:
                sys.path.insert(0, str(ROOT))
            from resolver.architecture.ai_providers import validate_ai_config_block
        except ImportError as exc:
            return _err(
                "ai_validation_unavailable",
                f"{type(exc).__name__}:{exc}; repo_root={ROOT} sys.path0={sys.path[0] if sys.path else ''}",
            )
        # Consume cloud_only Hybrid AI install profile when present (no local GPU).
        profile = ai_block.get("cloud_only_install")
        if isinstance(profile, dict):
            if profile.get("mode") != "cloud_only":
                return _err("cloud_only_install_mode_required", str(profile.get("mode")))
            if profile.get("local_provider") not in ("null", None):
                return _err("cloud_only_install_local_provider_must_be_null")
            if profile.get("cloud_provider") not in ("openai", "openai_compat"):
                return _err("cloud_only_install_cloud_provider_required")
            if profile.get("requires_local_endpoint") is True:
                return _err("cloud_only_install_must_not_require_local_endpoint")
            # Effective install posture for validation when top-level mode omitted.
            effective = dict(ai_block)
            effective.setdefault("mode", "cloud_only")
            effective.setdefault("local_provider", "null")
            effective.setdefault("cloud_provider", profile.get("cloud_provider") or "openai")
            ai_errors = validate_ai_config_block(effective)
            cloud_only_consumed = True
        else:
            ai_errors = validate_ai_config_block(ai_block)
        if ai_errors:
            return _err("ai_config_invalid", ",".join(ai_errors[:8]))
    return _pass(
        {
            "operating_mode": mode,
            "missing_placeholders": missing,
            "ai_configured": isinstance(ai_block, dict),
            "cloud_only_install_consumed": cloud_only_consumed,
            "note": "MISSING_* placeholders are expected until operator fills EnvironmentFile",
        }
    )


def check_authorization(path: Path | None, candidate: str | None) -> dict:
    if path is None:
        return _err("authorization_path_required")
    if not path.is_file():
        return _err(
            "authorization_missing",
            "Write with scripts/release_authorization.py after freeze lift",
        )
    try:
        try:
            import release_authorization as ra
        except ImportError:
            from scripts import release_authorization as ra
        if candidate:
            result = ra.verify_candidate_authorized(path, candidate)
            if result.get("authorized") is not True:
                return _err(
                    "authorization_not_valid_for_candidate",
                    str(result.get("reason") or "unauthorized"),
                )
            return _pass({"path": str(path), "scope": result.get("scope")})
        payload = ra.load_authorization(path)
        return _pass({"path": str(path), "authorized_commit": payload.get("authorized_commit")})
    except Exception as exc:  # noqa: BLE001
        return _err("authorization_unreadable", f"{type(exc).__name__}:{exc}")


def check_signers(path: Path | None) -> dict:
    if path is None:
        return _err("signers_path_required")
    try:
        try:
            import deployment_gates as gates
        except ImportError:
            from scripts import deployment_gates as gates
        gates.verify_signers_file(path)
        return _pass({"path": str(path)})
    except Exception as exc:  # noqa: BLE001
        return _err("signers_invalid", str(exc))


def check_m610(
    *,
    repo: Path,
    deploy_config: Path | None,
    candidate: str,
    authorization: Path | None,
    signers: Path | None,
) -> dict:
    if deploy_config is None or not deploy_config.is_file():
        return _err(
            "deploy_config_missing",
            "Copy deploy/infraops-deploy.json.example to /root/infraops-deploy.json and fill paths",
        )
    try:
        try:
            import m610_deployment_readiness as readiness
        except ImportError:
            from scripts import m610_deployment_readiness as readiness
        verify = None
        if signers is not None and signers.is_file():
            try:
                import deployment_gates as gates
                import auto_deploy
            except ImportError:
                from scripts import deployment_gates as gates
                from scripts import auto_deploy
            signers_path = gates.verify_signers_file(signers)

            def verify(candidate_sha, _signers=signers_path, _repo=repo):
                auto_deploy.verify_signed_revision(_repo, _signers, candidate_sha)
                return True

        report = readiness.readiness(
            repo,
            deploy_config,
            candidate,
            authorization_path=authorization,
            verify_signature=verify,
        )
        decision = report.get("decision")
        if decision != "GO":
            failed = [
                name
                for name, row in (report.get("checks") or {}).items()
                if isinstance(row, dict) and row.get("status") == "FAIL"
            ]
            return _err(
                "m610_no_go",
                "decision=" + str(decision) + "; failed=" + ",".join(failed[:12]),
            )
        return _pass({"decision": decision})
    except Exception as exc:  # noqa: BLE001
        return _err("m610_failed", f"{type(exc).__name__}:{exc}")


def check_emergency_stop_hint(deploy_config: Path | None) -> dict:
    """Observational: prefer fail-closed when settings unknown."""
    if deploy_config is None or not deploy_config.is_file():
        return _err("emergency_stop_unreadable", "deploy config required to locate databases")
    try:
        cfg = json.loads(deploy_config.read_text(encoding="utf-8"))
        db = (cfg.get("database_paths") or [None])[0]
        if not db or not Path(db).is_file():
            return _err("emergency_stop_db_missing", "database_paths[0] not present")
        # Do not clear stop. Only report readability via existing helper when available.
        try:
            import m610_deployment_readiness as readiness
        except ImportError:
            from scripts import m610_deployment_readiness as readiness
        if hasattr(readiness, "_emergency_stop_readable"):
            readiness._emergency_stop_readable(cfg)
        return _pass({"note": "stop remains fail-closed unless settings explicitly false"})
    except Exception as exc:  # noqa: BLE001
        return _err("emergency_stop_check_failed", f"{type(exc).__name__}:{exc}")


def run_preflight(
    *,
    repo: Path,
    candidate: str,
    deploy_config: Path | None = None,
    production_config: Path | None = None,
    authorization: Path | None = None,
    signers: Path | None = None,
    discover: bool = False,
) -> dict:
    """Compose host/deps/artifacts/auth/config/m610 checks. Never mutates."""
    if not re.fullmatch(r"[0-9a-f]{40}", candidate):
        return {
            "decision": "NO_GO",
            "errors": [{"code": "candidate_sha_invalid", "detail": "need 40-char lowercase SHA1"}],
            "checks": {},
            "actionable": ["candidate_sha_invalid"],
        }
    checks = {
        "host": check_host(),
        "dependencies": check_dependencies(),
        "jarvis_admin_auth": check_jarvis_admin_auth(),
        "release_checksums": check_release_checksums(),
        "migrations": check_migrations(),
        "production_config": check_production_config(production_config),
        "authorization": check_authorization(authorization, candidate),
        "signers": check_signers(signers),
        "m610_deployment_readiness": check_m610(
            repo=repo,
            deploy_config=deploy_config,
            candidate=candidate,
            authorization=authorization,
            signers=signers,
        ),
        "emergency_stop": check_emergency_stop_hint(deploy_config),
    }
    # Optional discovery — never invent results.
    if discover:
        discover_script = Path(repo) / "scripts" / "nuc_discovery.py"
        checks["device_discovery"] = (
            _pass({"script": str(discover_script), "note": "run nuc_discovery.py on NUC; results not invented here"})
            if discover_script.is_file()
            else _err("nuc_discovery_missing")
        )
    else:
        checks["device_discovery"] = {
            "status": "SKIPPED",
            "code": "discover_not_requested",
            "detail": "Pass --discover for inventory reminder",
        }

    failed = [
        {"check": name, **row}
        for name, row in checks.items()
        if row.get("status") == "FAIL"
    ]
    decision = "GO" if not failed else "NO_GO"
    # Freeze: never claim production deploy authorization from software alone.
    if os.environ.get("INFRAOPS_ALLOW_PRODUCTION_DEPLOY") != "1":
        if decision == "GO":
            decision = "GO_SOFTWARE_ONLY"
        checks["production_freeze"] = {
            "status": "HOLD",
            "code": "freeze_active",
            "detail": "Set INFRAOPS_ALLOW_PRODUCTION_DEPLOY=1 only after explicit freeze lift",
        }
    return {
        "decision": decision,
        "candidate": candidate,
        "release_version": "2.38",
        "checks": checks,
        "errors": failed,
        "actionable": [e.get("code") for e in failed],
    }


def admit_preflight_for_install(report: dict) -> str:
    """Map unified preflight report → deployment_gates.PREFLIGHT_PASSED or raise.

    GO always admits. GO_SOFTWARE_ONLY admits only with INFRAOPS_ALLOW_PRODUCTION_DEPLOY=1.
    """
    if not isinstance(report, dict):
        raise PermissionError("preflight_report_invalid")
    if report.get("errors"):
        codes = ",".join(str(e.get("code") or "?") for e in report["errors"][:12])
        raise PermissionError("preflight_failed:" + codes)
    decision = report.get("decision")
    if decision == "GO":
        return "PREFLIGHT_PASSED"
    if decision == "GO_SOFTWARE_ONLY" and os.environ.get("INFRAOPS_ALLOW_PRODUCTION_DEPLOY") == "1":
        return "PREFLIGHT_PASSED"
    raise PermissionError("preflight_not_admitted:" + str(decision))


def persist_preflight_report(config: dict, report: dict) -> Path | None:
    """Best-effort durable last-preflight for history/API consumers. Never mutates live app."""
    try:
        state = Path(config["state_path"])
        path = state.with_name("last-preflight.json")
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.chmod(tmp, 0o600)
        tmp.replace(path)
        return path
    except Exception:
        return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Library/CLI validators for production preflight. "
            "Operators should use deploy/install.sh (or deploy.py --apply/--preflight-only); "
            "this CLI remains for hermetic tests and diagnostics only."
        )
    )
    parser.add_argument("--repo", type=Path, default=ROOT)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--deploy-config", type=Path, default=None)
    parser.add_argument("--production-config", type=Path, default=None)
    parser.add_argument("--authorization", type=Path, default=None)
    parser.add_argument("--signers", type=Path, default=None)
    parser.add_argument("--discover", action="store_true")
    args = parser.parse_args(argv)
    report = run_preflight(
        repo=args.repo,
        candidate=args.candidate,
        deploy_config=args.deploy_config,
        production_config=args.production_config,
        authorization=args.authorization,
        signers=args.signers,
        discover=args.discover,
    )
    print(json.dumps(report, indent=2))
    return 0 if report["decision"] in ("GO", "GO_SOFTWARE_ONLY") and not report["errors"] else 1


if __name__ == "__main__":
    sys.exit(main())
