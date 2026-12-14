#!/usr/bin/env python3
"""Controlled inventory and validation for versioned InfraOps upgrade scripts.

Existing deploy tooling expects scripts named ``upgrades/upgrade-infraops-vNNN.py``.
This module does **not** replace those scripts; it provides a single discovery,
ordering, integrity, ledger, and safe-replay surface so migrations stay controlled.

BUG-FR-009: strict AST entry-point validation, content checksums, migration ledger,
transactional execution markers, and safe replay after interruption.
"""
from __future__ import annotations

import ast
import hashlib
import json
import re
import sqlite3
import time
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
UPGRADES = ROOT / "upgrades"
SCRIPT_RE = re.compile(r"^upgrade-infraops-v(\d+)\.py$")
LEDGER_SCHEMA = """
CREATE TABLE IF NOT EXISTS migration_ledger (
  version INTEGER NOT NULL,
  script TEXT NOT NULL,
  content_sha256 TEXT NOT NULL,
  status TEXT NOT NULL,
  started REAL NOT NULL,
  finished REAL,
  error TEXT,
  PRIMARY KEY (version, content_sha256)
);
"""


def script_digits_to_semver(digits: str) -> str:
    """Map upgrade script digit suffix to semantic version.

    Historical three-digit scripts encode ``major*100 + minor`` (``238`` → ``2.38``).
    Four-digit hotfix scripts encode ``N`` + ``MM`` + ``P`` (``2381`` → ``2.38.1``).
    """
    if not digits or not digits.isdigit():
        raise ValueError(f"invalid_script_digits:{digits}")
    if len(digits) <= 3:
        n = int(digits)
        return f"{n // 100}.{n % 100}"
    if len(digits) == 4:
        return f"{digits[0]}.{digits[1:3]}.{digits[3]}"
    raise ValueError(f"unsupported_script_digits_len:{digits}")


def parse_semver_tuple(value: str) -> tuple[int, ...]:
    parts = value.split(".")
    if not parts or any(not p.isdigit() for p in parts):
        raise ValueError(f"invalid_semver:{value}")
    return tuple(int(p) for p in parts)


@dataclass(frozen=True)
class Migration:
    version: int
    path: Path
    label: str
    digits: str = ""

    @property
    def semver(self) -> str:
        digits = self.digits or str(self.version)
        return script_digits_to_semver(digits)

    def content_sha256(self) -> str:
        return hashlib.sha256(self.path.read_bytes()).hexdigest()


def discover_migrations(root: Path | None = None) -> list[Migration]:
    base = (root or ROOT) / "upgrades"
    found: list[Migration] = []
    for path in sorted(base.glob("upgrade-infraops-v*.py")):
        match = SCRIPT_RE.match(path.name)
        if not match:
            continue
        digits = match.group(1)
        version = int(digits)
        # Reject encodings whose semver cannot be derived (keeps integrity binding honest).
        script_digits_to_semver(digits)
        found.append(
            Migration(version=version, path=path, label=path.name, digits=digits)
        )
    return sorted(found, key=lambda m: (parse_semver_tuple(m.semver), m.version))


def _has_main_guard(tree: ast.AST) -> bool:
    for node in getattr(tree, "body", []):
        if not isinstance(node, ast.If):
            continue
        test = node.test
        # if __name__ == "__main__":
        if (
            isinstance(test, ast.Compare)
            and isinstance(test.left, ast.Name)
            and test.left.id == "__name__"
            and len(test.ops) == 1
            and isinstance(test.ops[0], ast.Eq)
            and len(test.comparators) == 1
            and isinstance(test.comparators[0], ast.Constant)
            and test.comparators[0].value == "__main__"
        ):
            return True
    return False


def validate_migration_source(path: Path) -> list[str]:
    """Parse-check a migration and require a runnable main/apply surface.

    Rejects ambiguous or missing required entry points (BUG-FR-009).
    """
    errors: list[str] = []
    try:
        source = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        return [f"{path.name}:read_error:{exc}"]
    try:
        tree = ast.parse(source, filename=str(path))
    except SyntaxError as exc:
        return [f"{path.name}:syntax:{exc}"]

    # Reject exec/eval string surgery helpers at module top-level as sole entry.
    for node in tree.body:
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            func = node.value.func
            if isinstance(func, ast.Name) and func.id in ("exec", "eval"):
                errors.append(f"{path.name}:forbidden_toplevel_{func.id}")

    names = {
        node.name
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    has_main_fn = "main" in names
    has_apply_fn = "apply" in names
    has_guard = _has_main_guard(tree)
    if not (has_main_fn or has_apply_fn or has_guard):
        errors.append(f"{path.name}:missing_entry_point")
    if has_guard and not (has_main_fn or has_apply_fn):
        # Historical scripts may only use __main__ inline — allowed but flagged.
        # Reject empty __main__ bodies.
        for node in tree.body:
            if isinstance(node, ast.If) and _has_main_guard(ast.Module(body=[node], type_ignores=[])):
                if not node.body:
                    errors.append(f"{path.name}:empty_main_guard")
    return errors


def migration_plan(
    *,
    from_version: int | None = None,
    to_version: int | None = None,
    root: Path | None = None,
) -> list[Migration]:
    rows = discover_migrations(root)
    if from_version is not None:
        rows = [m for m in rows if m.version > from_version]
    if to_version is not None:
        rows = [m for m in rows if m.version <= to_version]
    return rows


def validate_all(root: Path | None = None) -> list[str]:
    errors: list[str] = []
    rows = discover_migrations(root)
    if not rows:
        return ["no_migrations_discovered"]
    versions = [m.version for m in rows]
    if len(versions) != len(set(versions)):
        errors.append("duplicate_or_unsorted_versions")
    prev_semver: tuple[int, ...] | None = None
    for migration in rows:
        try:
            semver_t = parse_semver_tuple(migration.semver)
        except ValueError as exc:
            errors.append(f"{migration.label}:semver_error:{exc}")
            continue
        if prev_semver is not None and semver_t <= prev_semver:
            errors.append(
                f"{migration.label}:semver_not_increasing:{migration.semver}"
            )
        prev_semver = semver_t
        errors.extend(validate_migration_source(migration.path))
        try:
            sha = migration.content_sha256()
            if len(sha) != 64:
                errors.append(f"{migration.label}:invalid_checksum")
        except OSError as exc:
            errors.append(f"{migration.label}:checksum_error:{exc}")
    return errors


def ensure_migration_ledger(database: str) -> None:
    with closing(sqlite3.connect(database)) as db, db:
        db.executescript(LEDGER_SCHEMA)


def ledger_snapshot(database: str) -> list[dict[str, Any]]:
    ensure_migration_ledger(database)
    with closing(sqlite3.connect(database)) as db:
        db.row_factory = sqlite3.Row
        return [
            dict(row)
            for row in db.execute(
                "SELECT version,script,content_sha256,status,started,finished,error "
                "FROM migration_ledger ORDER BY version, started"
            )
        ]


def _ledger_write(
    database: str,
    *,
    version: int,
    script: str,
    content_sha256: str,
    status: str,
    started: float,
    finished: float | None = None,
    error: str | None = None,
) -> None:
    ensure_migration_ledger(database)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute(
            "INSERT INTO migration_ledger "
            "(version,script,content_sha256,status,started,finished,error) "
            "VALUES (?,?,?,?,?,?,?) "
            "ON CONFLICT(version,content_sha256) DO UPDATE SET "
            "status=excluded.status,finished=excluded.finished,error=excluded.error",
            (version, script, content_sha256, status, started, finished, error),
        )


def execute_migration_plan(
    plan: list[Migration],
    *,
    database: str,
    runner: Callable[[Migration], None],
    now: float | None = None,
    resume: bool = True,
) -> dict[str, Any]:
    """Transactionally execute migrations with ledger + safe replay.

    - Marks each script started before runner invocation.
    - On success marks completed; on failure marks failed and stops.
    - Safe replay skips version+checksum pairs already completed.
    - Interrupted (started without finished) rows are failed on restart unless
      resume re-runs them after marking the prior attempt failed.
    """
    now = time.time() if now is None else now
    ensure_migration_ledger(database)
    executed: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []

    with closing(sqlite3.connect(database)) as db, db:
        prior = {
            (row[0], row[1]): row[2]
            for row in db.execute(
                "SELECT version,content_sha256,status FROM migration_ledger"
            )
        }

    for migration in plan:
        sha = migration.content_sha256()
        key = (migration.version, sha)
        status = prior.get(key)
        if resume and status == "completed":
            skipped.append({"version": migration.version, "script": migration.label, "reason": "already_completed"})
            continue
        if status == "started":
            # Interrupted prior attempt — mark failed then allow retry.
            _ledger_write(
                database,
                version=migration.version,
                script=migration.label,
                content_sha256=sha,
                status="failed",
                started=now,
                finished=now,
                error="interrupted_previous_attempt",
            )

        started = time.time() if now is None else now
        _ledger_write(
            database,
            version=migration.version,
            script=migration.label,
            content_sha256=sha,
            status="started",
            started=started,
        )
        try:
            runner(migration)
        except Exception as exc:  # noqa: BLE001 — record and abort plan
            finished = time.time()
            _ledger_write(
                database,
                version=migration.version,
                script=migration.label,
                content_sha256=sha,
                status="failed",
                started=started,
                finished=finished,
                error=f"{type(exc).__name__}:{exc}"[:500],
            )
            return {
                "ok": False,
                "executed": executed,
                "skipped": skipped,
                "failed": {
                    "version": migration.version,
                    "script": migration.label,
                    "error_type": type(exc).__name__,
                    "error": str(exc)[:500],
                },
                "ledger": ledger_snapshot(database),
            }
        finished = time.time()
        _ledger_write(
            database,
            version=migration.version,
            script=migration.label,
            content_sha256=sha,
            status="completed",
            started=started,
            finished=finished,
        )
        executed.append(
            {
                "version": migration.version,
                "script": migration.label,
                "content_sha256": sha,
                "status": "completed",
            }
        )
        prior[key] = "completed"

    return {
        "ok": True,
        "executed": executed,
        "skipped": skipped,
        "failed": None,
        "ledger": ledger_snapshot(database),
    }


def main() -> int:
    import sys

    plan = [
        {
            "version": m.version,
            "semver": m.semver,
            "script": f"upgrades/{m.label}",
            "sha256": m.content_sha256(),
        }
        for m in discover_migrations()
    ]
    errors = validate_all()
    payload = {"ok": not errors, "migrations": plan, "errors": errors}
    print(json.dumps(payload, indent=2))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
