#!/usr/bin/env python3
"""Generate reproducible release artifact digests for an exact commit.

Does not sign artifacts (operator uses allowedSignersFile + git signed tags).
Does not mutate production. Writes checksums under deploy/ for install verification.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RELEASE_VERSION = "2.38.1"

# Paths included in the software install package digest (relative to repo).
PACKAGE_PATHS = (
    "deploy/manifest.json",
    "deploy/install.sh",
    "deploy/rollback.sh",
    "deploy/infraops-deploy.json.example",
    "deploy/agent.env.example",
    "deploy/production.config.example.json",
    "deploy/adapter_activation_matrix.json",
    "deploy/nuc-readiness.example.json",
    "scripts/deploy.py",
    "scripts/nuc_readiness.py",
    "scripts/nuc_install.py",
    "scripts/nuc_release.py",
    "scripts/nuc_rollback.py",
    "scripts/deploy_authorization.py",
    "scripts/trusted_release_provenance.py",
    "scripts/authorization_ledger.py",
    "scripts/operator_release_approval.py",
    "scripts/attested_archive_contract.py",
    "scripts/github_attestation_verifier.py",
    "scripts/protected_archive_staging.py",
    "scripts/collect_ci_matrix.py",
    "scripts/github_oidc_identity.py",
    "scripts/sqlite_backup.py",
    "scripts/restore_rehearsal.py",
    "scripts/sqlite_recovery_prepare.py",

    "scripts/runtime_dependencies.py",
    "scripts/m610_deployment_readiness.py",
    "scripts/production_preflight.py",
    "scripts/production_readiness.py",
    "scripts/production_runtime_profile.py",
    "scripts/shadow_acceptance.py",
    "scripts/release_artifacts.py",
    "requirements-integrations.txt",
    "requirements-integrations.lock.txt",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def git_rev_parse(repo: Path, ref: str = "HEAD") -> str:
    out = subprocess.check_output(
        ["git", "-C", str(repo), "rev-parse", "--verify", f"{ref}^{{commit}}"],
        stderr=subprocess.DEVNULL,
        timeout=30,
    )
    sha = out.decode().strip()
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("commit_sha_invalid")
    return sha


def build_release_checksums(*, repo: Path, commit: str) -> dict:
    manifest = json.loads((repo / "deploy" / "manifest.json").read_text(encoding="utf-8"))
    if manifest.get("schema") != 1:
        raise ValueError("unsupported_deploy_manifest_schema")
    upgrades = {}
    for row in manifest.get("upgrades") or []:
        script = row.get("script")
        if not isinstance(script, str) or not script.startswith("upgrades/"):
            raise ValueError(f"invalid_upgrade_script:{script}")
        path = repo / script
        if not path.is_file():
            raise ValueError(f"missing_upgrade_script:{script}")
        upgrades[script] = {
            "sha256": sha256_file(path),
            "bytes": path.stat().st_size,
            "version": row.get("version"),
        }

    package_files = {}
    missing = []
    for rel in PACKAGE_PATHS:
        path = repo / rel
        if not path.is_file():
            missing.append(rel)
            continue
        package_files[rel] = {
            "sha256": sha256_file(path),
            "bytes": path.stat().st_size,
        }
    if missing:
        raise ValueError("missing_package_paths:" + ",".join(missing))

    # Stable package digest over sorted relative paths + content digests.
    package_material = "\n".join(
        f"{rel}:{package_files[rel]['sha256']}" for rel in sorted(package_files)
    ).encode()
    package_digest = sha256_bytes(package_material)

    lock = repo / "requirements-integrations.lock.txt"
    deps = {
        "requirements_integrations": sha256_file(repo / "requirements-integrations.txt"),
        "requirements_integrations_lock": sha256_file(lock) if lock.is_file() else None,
    }

    # Migration framework integrity — refuse to bind a broken upgrade chain.
    try:
        import sys

        if str(repo) not in sys.path:
            sys.path.insert(0, str(repo))
        from upgrades.migration_framework import discover_migrations, validate_all

        errors = validate_all(repo)
        if errors:
            raise ValueError(f"migration_validate_failed:{errors}")
        discovered = discover_migrations(repo)
        migrations_payload = {
            "ok": True,
            "count": len(discovered),
            "scripts": {
                m.label: {"version": m.version, "sha256": m.content_sha256()}
                for m in discovered
            },
        }
    except Exception as exc:  # noqa: BLE001 — fail closed on write/bind
        raise ValueError(f"migration_framework_unavailable:{type(exc).__name__}:{exc}") from exc

    return {
        "schema": 1,
        "release_version": RELEASE_VERSION,
        "commit": commit,
        "generated_by": "scripts/release_artifacts.py",
        "signing": {
            "method": "git_ssh_allowed_signers",
            "signers_path_production": "/etc/infraops-allowed-signers",
            "verify_command": (
                "python3 -B scripts/auto_deploy.py is not a CLI; "
                "install path verifies via deploy.py --signers + auto_deploy.verify_signed_revision"
            ),
            "tag_instruction": (
                f"git tag -s rc-{RELEASE_VERSION}-{commit[:12]} {commit} "
                f'-m "InfraOps AI RC {RELEASE_VERSION} {commit}"'
            ),
        },
        "upgrades": upgrades,
        "migrations": migrations_payload,
        "package_files": package_files,
        "package_sha256": package_digest,
        "dependencies": deps,
        "freeze": {
            "merge": True,
            "nuc_deploy": True,
            "physical_writes": True,
            "production_registries_empty": True,
            "note": "Freeze active until explicit operator authorization lifts it. Do not deploy main V2.38 without PR #19.",
        },
    }


def write_checksums(payload: dict, *, repo: Path, update_manifest: bool) -> Path:
    checksum_path = repo / "deploy" / "release-checksums.json"
    manifest_path = repo / "deploy" / "manifest.json"
    checksum_path.parent.mkdir(parents=True, exist_ok=True)
    if update_manifest:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        v237 = payload["upgrades"].get("upgrades/upgrade-infraops-v237.py", {})
        manifest["artifact_checksums"] = {
            "note": "Filled by scripts/release_artifacts.py for the release commit.",
            "upgrade_infraops_v237_py": v237.get("sha256"),
            "deploy_package": payload.get("package_sha256"),
            "release_checksums_path": "deploy/release-checksums.json",
            "commit": payload["commit"],
        }
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        # Recompute package digests after manifest mutation so verify stays consistent.
        payload = build_release_checksums(repo=repo, commit=payload["commit"])
        payload["artifact_checksums_updated"] = True
    checksum_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return checksum_path


def verify_against_disk(payload: dict, *, repo: Path) -> list[str]:
    if not isinstance(payload, dict) or payload.get("schema") != 1:
        return ["invalid_release_checksums"]
    if not isinstance(payload.get("commit"), str) or not re.fullmatch(r"[0-9a-f]{40}", payload["commit"]):
        return ["invalid_release_commit"]
    packages, upgrades = payload.get("package_files"), payload.get("upgrades")
    if not isinstance(packages, dict) or set(packages) != set(PACKAGE_PATHS):
        return ["package_inventory_mismatch"]
    if not isinstance(upgrades, dict):
        return ["upgrade_inventory_mismatch"]
    try:
        manifest = json.loads((repo / "deploy" / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return ["invalid_deploy_manifest"]
    if not isinstance(manifest, dict) or manifest.get("schema") != 1 or not isinstance(manifest.get("upgrades"), list):
        return ["invalid_deploy_manifest"]
    expected = {}
    for row in manifest["upgrades"]:
        if not isinstance(row, dict):
            return ["invalid_deploy_manifest"]
        script, version = row.get("script"), row.get("version")
        if not isinstance(script, str) or not re.fullmatch(r"upgrades/upgrade-infraops-v[0-9]+\.py", script) or not isinstance(version, str) or script in expected:
            return ["invalid_deploy_manifest"]
        expected[script] = version
    if not expected or set(upgrades) != set(expected):
        return ["upgrade_inventory_mismatch"]
    errors = []
    for inventory, prefix in ((packages, "package"), (upgrades, "upgrade")):
        for rel, meta in inventory.items():
            if not isinstance(meta, dict) or not isinstance(meta.get("sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", meta["sha256"]) or type(meta.get("bytes")) is not int or meta["bytes"] < 0:
                errors.append(f"invalid_{prefix}_metadata:{rel}")
                continue
            if prefix == "upgrade" and meta.get("version") != expected[rel]:
                errors.append(f"upgrade_version_mismatch:{rel}")
            path = repo / rel
            if not path.is_file():
                errors.append(f"missing_{prefix}:{rel}")
                continue
            if path.stat().st_size != meta["bytes"] or sha256_file(path) != meta["sha256"]:
                errors.append(f"{prefix}_digest_mismatch:{rel}")
    material = "\n".join(f"{rel}:{packages[rel].get('sha256')}" for rel in sorted(packages) if isinstance(packages[rel], dict)).encode()
    if payload.get("package_sha256") != sha256_bytes(material):
        errors.append("package_digest_mismatch")
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from upgrades.migration_framework import discover_migrations

    try:
        discovered = discover_migrations(repo)
    except (OSError, ValueError):
        return errors + ["invalid_migration_inventory"]
    migrations = payload.get("migrations")
    entries = migrations.get("scripts") if isinstance(migrations, dict) else None
    if (not discovered or not isinstance(entries, dict) or migrations.get("ok") is not True
            or type(migrations.get("count")) is not int or migrations["count"] != len(discovered)
            or set(entries) != {migration.label for migration in discovered}):
        return errors + ["migration_inventory_mismatch"]
    for migration in discovered:
        meta = entries[migration.label]
        if (not isinstance(meta, dict) or type(meta.get("version")) is not int
                or meta["version"] != migration.version or meta.get("sha256") != migration.content_sha256()):
            errors.append(f"migration_digest_mismatch:{migration.label}")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=ROOT)
    parser.add_argument("--commit", default=None, help="Defaults to HEAD; must be 40-char SHA when set")
    parser.add_argument("--write", action="store_true", help="Write deploy/release-checksums.json")
    parser.add_argument(
        "--update-manifest",
        action="store_true",
        help="Also populate deploy/manifest.json artifact_checksums",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Verify existing deploy/release-checksums.json against disk",
    )
    args = parser.parse_args(argv)
    repo = args.repo.resolve()
    checksum_path = repo / "deploy" / "release-checksums.json"
    if args.verify:
        if not checksum_path.is_file():
            print(json.dumps({"ok": False, "errors": ["release_checksums_missing"]}, indent=2))
            return 1
        payload = json.loads(checksum_path.read_text(encoding="utf-8"))
        errors = verify_against_disk(payload, repo=repo)
        print(json.dumps({"ok": not errors, "commit": payload.get("commit"), "errors": errors}, indent=2))
        return 0 if not errors else 1

    commit = args.commit or git_rev_parse(repo)
    if args.commit and not re.fullmatch(r"[0-9a-f]{40}", args.commit):
        raise SystemExit("commit must be a 40-character lowercase SHA1")
    payload = build_release_checksums(repo=repo, commit=commit)
    if args.write:
        path = write_checksums(payload, repo=repo, update_manifest=args.update_manifest)
        payload = json.loads(path.read_text(encoding="utf-8"))
        payload["written"] = str(path.relative_to(repo)).replace("\\", "/")
    print(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
