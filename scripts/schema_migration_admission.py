#!/usr/bin/env python3
"""Version-aware database schema admission for software-install preflight.

Distinguishes installed application version vs candidate schema requirements.
Missing V2.37 claim ledgers are legitimate on older installs and must not block
the upgrade that introduces them. Once already on ≥2.37, missing ledgers are
corrupt history and remain NO_GO. Never silently recreate authoritative ledgers.
"""
from __future__ import annotations

import json
import re
import shutil
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

VERSION = re.compile(r"^\d+\.\d+$")

# Application versions that require the V2.37 claim ledgers to already exist.
V237_LEDGER_SINCE = (2, 37)
V237_SAFETY_LEDGERS = (
    "recovery_execution_claims",
    "recovery_execution_journal",
)

# Baseline tables expected on any legitimate production agent DB (pre-claim era).
BASELINE_HISTORY_TABLES = (
    "resolver_settings",
)


def parse_version(value: str) -> tuple[int, int]:
    if not isinstance(value, str) or not VERSION.fullmatch(value):
        raise ValueError("invalid_application_version")
    major, minor = value.split(".", 1)
    return int(major), int(minor)


def version_requires_v237_ledgers(version: str) -> bool:
    return parse_version(version) >= V237_LEDGER_SINCE


def _table_names(db) -> set[str]:
    return {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def inspect_database(path: Path) -> dict:
    path = Path(path)
    if not path.is_file():
        raise ValueError("database_missing")
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
        integrity = db.execute("PRAGMA quick_check(1)").fetchone()
        if integrity is None or integrity[0] != "ok":
            raise ValueError("database_integrity_failed")
        tables = _table_names(db)
        missing_baseline = [name for name in BASELINE_HISTORY_TABLES if name not in tables]
        present_ledgers = [name for name in V237_SAFETY_LEDGERS if name in tables]
        missing_ledgers = [name for name in V237_SAFETY_LEDGERS if name not in tables]
        settings_ok = False
        emergency_stop = None
        if "resolver_settings" in tables:
            rows = db.execute("SELECT data FROM resolver_settings WHERE id=1 LIMIT 2").fetchall()
            if len(rows) == 1:
                try:
                    settings = json.loads(rows[0][0])
                except Exception as exc:
                    raise ValueError("resolver_settings_invalid_json") from exc
                if isinstance(settings, dict) and type(settings.get("emergency_stop")) is bool:
                    settings_ok = True
                    emergency_stop = settings["emergency_stop"]
        return {
            "path": str(path),
            "tables": sorted(tables),
            "missing_baseline": missing_baseline,
            "present_v237_ledgers": present_ledgers,
            "missing_v237_ledgers": missing_ledgers,
            "settings_ok": settings_ok,
            "emergency_stop": emergency_stop,
        }


def enroll_v237_ledgers_on_copy(database: Path) -> dict:
    """Create missing V2.37 ledgers on an isolated copy only (never on live DB)."""
    database = Path(database)
    with closing(sqlite3.connect(database, timeout=5)) as db, db:
        names = _table_names(db)
        present = [name for name in V237_SAFETY_LEDGERS if name in names]
        missing = [name for name in V237_SAFETY_LEDGERS if name not in names]
        if present and missing:
            raise RuntimeError("partial_v237_ledger_corrupt:" + ",".join(missing))
        if not missing:
            return {"created": [], "already_present": list(present)}
        created = []
        if "recovery_execution_claims" not in names:
            db.execute(
                """CREATE TABLE recovery_execution_claims(
                    dispatch TEXT PRIMARY KEY,
                    incident TEXT NOT NULL,
                    generation INTEGER NOT NULL,
                    target TEXT NOT NULL,
                    fence_token INTEGER NOT NULL,
                    executor_id TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    before_state TEXT NOT NULL,
                    policy_version TEXT NOT NULL,
                    state TEXT NOT NULL,
                    observed REAL NOT NULL
                )"""
            )
            created.append("recovery_execution_claims")
        if "recovery_execution_journal" not in names:
            db.execute(
                """CREATE TABLE recovery_execution_journal(
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    dispatch TEXT NOT NULL,
                    state TEXT NOT NULL,
                    observed REAL NOT NULL,
                    detail TEXT
                )"""
            )
            created.append("recovery_execution_journal")
        return {"created": created, "already_present": present}


def verify_history_preserved(before: dict, after: dict) -> None:
    """Ensure migration did not drop baseline settings/history tables."""
    before_tables = set(before.get("tables") or [])
    after_tables = set(after.get("tables") or [])
    lost = sorted(before_tables - after_tables)
    if lost:
        raise RuntimeError("migration_lost_tables:" + ",".join(lost))
    if before.get("settings_ok") and not after.get("settings_ok"):
        raise RuntimeError("migration_lost_resolver_settings")
    if before.get("emergency_stop") is True and after.get("emergency_stop") is not True:
        raise RuntimeError("migration_cleared_emergency_stop")


def admit_upgrade_schema(
    *,
    installed_version: str,
    candidate_version: str,
    database_paths: list[Path],
    verify_migration_copy: bool = True,
) -> dict:
    """Admit or reject schema state for a software upgrade.

    Returns a structured decision used by deployment preflight.
    """
    installed = parse_version(installed_version)
    candidate = parse_version(candidate_version)
    if candidate < installed:
        raise ValueError("downgrade_not_supported")
    route = {
        "installed_application_version": installed_version,
        "candidate_application_version": candidate_version,
        "installed_requires_v237_ledgers": installed >= V237_LEDGER_SINCE,
        "candidate_requires_v237_ledgers": candidate >= V237_LEDGER_SINCE,
        "authorized_migration": False,
        "databases": [],
    }
    if not database_paths:
        raise ValueError("no_databases")

    for path in database_paths:
        snap = inspect_database(Path(path))
        entry = {"path": snap["path"], "inspection": snap, "migration": None}
        if snap["missing_baseline"]:
            raise ValueError("missing_baseline_schema:" + ",".join(snap["missing_baseline"]))
        if not snap["settings_ok"]:
            raise ValueError("resolver_settings_required")

        partial = bool(snap["present_v237_ledgers"]) and bool(snap["missing_v237_ledgers"])
        if partial:
            raise RuntimeError("partial_v237_ledger_corrupt:" + ",".join(snap["missing_v237_ledgers"]))

        if installed >= V237_LEDGER_SINCE:
            # Already migrated application: missing ledgers are corrupt history.
            if snap["missing_v237_ledgers"]:
                raise ValueError("missing_v237_safety_ledger:" + ",".join(snap["missing_v237_ledgers"]))
            entry["status"] = "current_schema_ok"
        elif candidate >= V237_LEDGER_SINCE:
            # Legitimate older schema upgrading to 2.37+: admit migration path.
            if snap["missing_v237_ledgers"]:
                if not verify_migration_copy:
                    entry["status"] = "migration_required"
                    route["authorized_migration"] = True
                else:
                    with tempfile.TemporaryDirectory(prefix="infraops-schema-mig-") as folder:
                        copy = Path(folder) / Path(path).name
                        shutil.copy2(path, copy)
                        before = inspect_database(copy)
                        created = enroll_v237_ledgers_on_copy(copy)
                        after = inspect_database(copy)
                        verify_history_preserved(before, after)
                        if after["missing_v237_ledgers"]:
                            raise RuntimeError("migration_failed_to_create_ledgers")
                        entry["migration"] = {
                            "verified_on_copy": True,
                            "created": created["created"],
                            "history_preserved": True,
                        }
                        entry["status"] = "migration_verified"
                        route["authorized_migration"] = True
            else:
                entry["status"] = "ledgers_already_present"
                route["authorized_migration"] = True
        else:
            # Candidate still pre-2.37: do not require claim ledgers.
            entry["status"] = "pre_v237_schema_ok"

        route["databases"].append(entry)

    route["decision"] = "GO"
    return route
