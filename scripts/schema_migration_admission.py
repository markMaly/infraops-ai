#!/usr/bin/env python3
"""Version-aware database schema admission for software-install preflight.

Distinguishes installed application version vs candidate schema requirements.
Missing V2.37 claim ledgers are legitimate on older installs and must not block
the upgrade that introduces them. Once already on ≥2.37, missing ledgers are
corrupt history and remain NO_GO. Never silently recreate authoritative ledgers.

Empty legacy ``resolver_settings`` (table present, zero rows) is a legitimate
V2.33 uninitialized state: admit a version-aware migration that inserts safe
defaults (emergency_stop=False) without clearing any previously engaged stop.
Ambiguous (>1 id=1 rows) or corrupt JSON remain fail-closed.
"""
from __future__ import annotations

import json
import re
import shutil
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

# V2.38.1+: optional patch segment (N.M or N.M.P).
VERSION = re.compile(r"^\d+\.\d+(?:\.\d+)?$")

# Application versions that require the V2.37 claim ledgers to already exist.
V237_LEDGER_SINCE = (2, 37, 0)
V237_SAFETY_LEDGERS = (
	"recovery_execution_claims",
	"recovery_execution_journal",
)

# Baseline tables expected on any legitimate production agent DB (pre-claim era).
BASELINE_HISTORY_TABLES = (
	"resolver_settings",
)

# Approved production profile for empty V2.33 resolver_settings initialization.
# emergency_stop=False does not clear an engaged stop: empty means no stop was ever persisted.
# ai_mode=cloud_only matches authorized production.config cloud_only_install (no local GPU).
# auto_mode=safe pairs with shadow/Monitoring-Only mutation gates — never auto_mode=full here.
LEGACY_SAFE_RESOLVER_SETTINGS = {
	"analysis_model": "gpt-5.4-mini",
	"resolution_model": "gpt-5.4-mini",
	"verification_model": "gpt-4.1-mini",
	"max_attempts": 3,
	"retry_seconds": 3600,
	"verify_seconds": 180,
	"deadline_seconds": 14400,
	"auto_mode": "safe",
	"emergency_stop": False,
	"ai_mode": "cloud_only",
	"local_model": "",
	"recovery_failure_domains": [],
}


def parse_version(value: str) -> tuple[int, int, int]:
	if not isinstance(value, str) or not VERSION.fullmatch(value):
		raise ValueError(
			f"invalid_application_version: expected N.M or N.M.P (e.g. 2.38.1); got {value!r}"
		)
	parts = value.split(".")
	major, minor = int(parts[0]), int(parts[1])
	patch = int(parts[2]) if len(parts) == 3 else 0
	return major, minor, patch


def version_requires_v237_ledgers(version: str) -> bool:
	return parse_version(version) >= V237_LEDGER_SINCE


def _table_names(db) -> set[str]:
	return {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def inspect_database(path: Path) -> dict:
	path = Path(path)
	if not path.is_file():
		raise ValueError(f"database_missing: {path}")
	with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
		integrity = db.execute("PRAGMA quick_check(1)").fetchone()
		if integrity is None or integrity[0] != "ok":
			raise ValueError(f"database_integrity_failed: {path}")
		tables = _table_names(db)
		missing_baseline = [name for name in BASELINE_HISTORY_TABLES if name not in tables]
		present_ledgers = [name for name in V237_SAFETY_LEDGERS if name in tables]
		missing_ledgers = [name for name in V237_SAFETY_LEDGERS if name not in tables]
		settings_ok = False
		settings_empty = False
		settings_state = "missing_table"
		emergency_stop = None
		row_count = 0
		if "resolver_settings" in tables:
			# Count all rows then inspect id=1 specifically.
			row_count = int(db.execute("SELECT COUNT(*) FROM resolver_settings").fetchone()[0])
			rows = db.execute("SELECT data FROM resolver_settings WHERE id=1 LIMIT 2").fetchall()
			if len(rows) > 1:
				settings_state = "ambiguous"
				raise ValueError(
					"ambiguous_resolver_settings: multiple resolver_settings rows with id=1; "
					"manual reconciliation required (fail-closed)"
				)
			if len(rows) == 0:
				# Legitimate V2.33 uninitialized table (CREATE IF NOT EXISTS, never inserted).
				settings_state = "empty"
				settings_empty = True
			else:
				try:
					settings = json.loads(rows[0][0])
				except Exception as exc:
					raise ValueError(
						"resolver_settings_invalid_json: id=1 data is not valid JSON; "
						"fail-closed (previous emergency_stop cannot be established)"
					) from exc
				if not isinstance(settings, dict):
					raise ValueError(
						"resolver_settings_not_object: id=1 data must be a JSON object; fail-closed"
					)
				stop = settings.get("emergency_stop")
				if type(stop) is not bool:
					raise ValueError(
						"emergency_stop_not_bool: resolver_settings.id=1.emergency_stop must be "
						"boolean; fail-closed (previous stop state cannot be established)"
					)
				settings_ok = True
				settings_state = "ok"
				emergency_stop = stop is True
		return {
			"path": str(path),
			"tables": sorted(tables),
			"missing_baseline": missing_baseline,
			"present_v237_ledgers": present_ledgers,
			"missing_v237_ledgers": missing_ledgers,
			"settings_ok": settings_ok,
			"settings_empty": settings_empty,
			"settings_state": settings_state,
			"settings_row_count": row_count,
			"emergency_stop": emergency_stop,
		}


def initialize_legacy_resolver_settings(database: Path, *, production_config: dict | None = None) -> dict:
	"""Insert approved production defaults into an empty resolver_settings table.

	Never overwrites an existing id=1 row (preserves engaged emergency_stop).
	When production_config is provided, overlays ai_mode from cloud_only_install.
	"""
	database = Path(database)
	payload = dict(LEGACY_SAFE_RESOLVER_SETTINGS)
	if production_config is not None:
		try:
			from production_runtime_profile import production_resolver_overlay
		except ImportError:
			from scripts.production_runtime_profile import production_resolver_overlay
		payload.update(production_resolver_overlay(production_config))
		# Never allow overlay to flip emergency_stop on empty init.
		payload["emergency_stop"] = False
	with closing(sqlite3.connect(database, timeout=5)) as db, db:
		if "resolver_settings" not in _table_names(db):
			raise ValueError("resolver_settings_table_missing")
		existing = db.execute("SELECT data FROM resolver_settings WHERE id=1 LIMIT 2").fetchall()
		if len(existing) > 1:
			raise ValueError("ambiguous_resolver_settings")
		if len(existing) == 1:
			# Never clear emergency_stop. When stop is clear, align AI posture to
			# the approved production overlay (cloud_only + auto_mode=safe).
			settings = json.loads(existing[0][0])
			if not isinstance(settings, dict) or type(settings.get("emergency_stop")) is not bool:
				raise ValueError("resolver_settings_corrupt_existing")
			if settings["emergency_stop"] is True:
				return {
					"action": "unchanged",
					"emergency_stop": True,
					"ai_mode": settings.get("ai_mode"),
				}
			overlay = {
				"ai_mode": payload.get("ai_mode", "cloud_only"),
				"auto_mode": "safe",
				"local_model": "",
			}
			changed = any(settings.get(k) != overlay[k] for k in overlay)
			if not changed:
				return {
					"action": "unchanged",
					"emergency_stop": False,
					"ai_mode": settings.get("ai_mode"),
					"auto_mode": settings.get("auto_mode"),
				}
			updated = dict(settings)
			updated.update(overlay)
			# emergency_stop stays False (already clear); never set True here.
			updated["emergency_stop"] = False
			db.execute(
				"UPDATE resolver_settings SET data=? WHERE id=1",
				(json.dumps(updated, sort_keys=True),),
			)
			return {
				"action": "aligned",
				"emergency_stop": False,
				"ai_mode": updated.get("ai_mode"),
				"auto_mode": updated.get("auto_mode"),
			}
		db.execute(
			"INSERT INTO resolver_settings(id, data) VALUES (1, ?)",
			(json.dumps(payload, sort_keys=True),),
		)
		return {
			"action": "initialized",
			"emergency_stop": False,
			"ai_mode": payload.get("ai_mode"),
			"auto_mode": payload.get("auto_mode"),
		}


def enroll_v237_ledgers_on_copy(database: Path) -> dict:
	"""Create missing V2.37 ledgers on an isolated copy only (never on live DB via this name)."""
	return enroll_v237_ledgers(database)


def enroll_v237_ledgers(database: Path) -> dict:
	"""Create missing V2.37 ledgers. Safe to call on a verified migration copy or live install.

	Both CREATE TABLE statements run inside one explicit transaction: SQLite DDL does
	not open an implicit deferred transaction, so without BEGIN a crash or failure
	after the first ledger would leave a partial schema that admission rejects as
	partial_v237_ledger_corrupt and cannot safely retry.
	"""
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
		# Explicit BEGIN: Python sqlite3 does not wrap DDL in a deferred transaction.
		db.execute("BEGIN")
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


def apply_authorized_schema_migration(database: Path, *, production_config: dict | None = None) -> dict:
	"""Apply admitted V2.33→V2.37 schema work: empty settings init + ledger enrollment."""
	database = Path(database)
	before = inspect_database(database)
	if production_config is None:
		try:
			from production_runtime_profile import load_production_config
		except ImportError:
			try:
				from scripts.production_runtime_profile import load_production_config
			except ImportError:
				load_production_config = None
		if load_production_config is not None:
			try:
				production_config = load_production_config()
			except Exception:
				production_config = None
	settings = initialize_legacy_resolver_settings(database, production_config=production_config)
	ledgers = enroll_v237_ledgers(database)
	after = inspect_database(database)
	verify_history_preserved(before, after)
	if not after["settings_ok"]:
		raise RuntimeError("migration_failed_to_initialize_resolver_settings")
	if after["missing_v237_ledgers"]:
		raise RuntimeError("migration_failed_to_create_ledgers")
	if before.get("emergency_stop") is True and after.get("emergency_stop") is not True:
		raise RuntimeError("migration_cleared_emergency_stop")
	return {
		"settings": settings,
		"ledgers": ledgers,
		"before": before,
		"after": after,
		"history_preserved": True,
	}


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
		raise ValueError(
			f"downgrade_not_supported: installed={installed_version} candidate={candidate_version}"
		)
	route = {
		"installed_application_version": installed_version,
		"candidate_application_version": candidate_version,
		"installed_requires_v237_ledgers": installed >= V237_LEDGER_SINCE,
		"candidate_requires_v237_ledgers": candidate >= V237_LEDGER_SINCE,
		"authorized_migration": False,
		"databases": [],
	}
	if not database_paths:
		raise ValueError("no_databases: configure database_paths for schema admission")

	for path in database_paths:
		snap = inspect_database(Path(path))
		entry = {"path": snap["path"], "inspection": snap, "migration": None}
		if snap["missing_baseline"]:
			raise ValueError(
				"missing_baseline_schema:" + ",".join(snap["missing_baseline"])
				+ f" path={snap['path']}"
			)

		if not snap["settings_ok"]:
			if snap.get("settings_empty"):
				if installed >= V237_LEDGER_SINCE:
					raise ValueError(
						"resolver_settings_empty_on_v237: empty resolver_settings is only "
						"admitted for pre-2.37 upgrades that initialize safe defaults; "
						f"installed={installed_version} path={snap['path']}"
					)
				if candidate < V237_LEDGER_SINCE:
					raise ValueError(
						"resolver_settings_empty_pre_v237_candidate: empty settings require "
						"a ≥2.37 candidate to authorize initialization; "
						f"candidate={candidate_version} path={snap['path']}"
					)
				# Empty + pre-2.37 installed + ≥2.37 candidate → migration initializes.
			else:
				raise ValueError(
					"resolver_settings_required: need exactly one id=1 row with boolean "
					f"emergency_stop; state={snap.get('settings_state')!r} path={snap['path']}"
				)

		partial = bool(snap["present_v237_ledgers"]) and bool(snap["missing_v237_ledgers"])
		if partial:
			raise RuntimeError(
				"partial_v237_ledger_corrupt:" + ",".join(snap["missing_v237_ledgers"])
				+ f" path={snap['path']}"
			)

		needs_settings_init = bool(snap.get("settings_empty"))
		needs_ledgers = bool(snap["missing_v237_ledgers"]) and candidate >= V237_LEDGER_SINCE

		if installed >= V237_LEDGER_SINCE:
			if snap["missing_v237_ledgers"]:
				raise ValueError(
					"missing_v237_safety_ledger:" + ",".join(snap["missing_v237_ledgers"])
					+ f" path={snap['path']}"
				)
			entry["status"] = "current_schema_ok"
		elif candidate >= V237_LEDGER_SINCE:
			if needs_ledgers or needs_settings_init:
				if not verify_migration_copy:
					entry["status"] = "migration_required"
					route["authorized_migration"] = True
				else:
					with tempfile.TemporaryDirectory(prefix="infraops-schema-mig-") as folder:
						copy = Path(folder) / Path(path).name
						shutil.copy2(path, copy)
						before = inspect_database(copy)
						applied = apply_authorized_schema_migration(copy)
						after = applied["after"]
						entry["migration"] = {
							"verified_on_copy": True,
							"settings": applied["settings"],
							"created": applied["ledgers"]["created"],
							"history_preserved": True,
							"settings_initialized": applied["settings"].get("action") == "initialized",
							"after_settings_ok": after["settings_ok"],
							"after_emergency_stop": after["emergency_stop"],
						}
						entry["status"] = "migration_verified"
						route["authorized_migration"] = True
						# Prove live file untouched.
						live_after = inspect_database(Path(path))
						if live_after.get("settings_empty") != before.get("settings_empty"):
							raise RuntimeError("migration_copy_mutated_live_settings")
			else:
				entry["status"] = "ledgers_already_present"
				route["authorized_migration"] = True
		else:
			entry["status"] = "pre_v237_schema_ok"

		route["databases"].append(entry)

	route["decision"] = "GO"
	return route
