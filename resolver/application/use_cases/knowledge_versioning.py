"""FR-09 — versioned operational knowledge base.

Stores verified incident outcomes and strategy memory metadata. Unverified AI
suggestions never become executable runbooks. Automatic retraining stays off.

BUG-FR-001: entries are immutable per version via composite primary key
(entry_id, version_id). Publishing a new version never destroys prior versions.
BUG-FR-002: verification flags require strict booleans (True/False only).
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from contextlib import closing
from typing import Any

from resolver.telemetry_validation import strict_bool

SCHEMA = """
CREATE TABLE IF NOT EXISTS operational_knowledge_versions (
  version_id TEXT PRIMARY KEY,
  parent_version TEXT,
  created REAL NOT NULL,
  summary TEXT NOT NULL,
  entry_count INTEGER NOT NULL,
  content_sha256 TEXT NOT NULL,
  authority TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS operational_knowledge_entries (
  entry_id TEXT NOT NULL,
  version_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  verified INTEGER NOT NULL,
  executable_runbook INTEGER NOT NULL,
  payload TEXT NOT NULL,
  created REAL NOT NULL,
  PRIMARY KEY (entry_id, version_id),
  FOREIGN KEY(version_id) REFERENCES operational_knowledge_versions(version_id)
);
"""

ENTRY_KINDS = frozenset(
    (
        "verified_success",
        "verified_failure",
        "contraindication",
        "repeated_failure_pattern",
        "ai_suggestion_unverified",
    )
)


def _table_columns(db: sqlite3.Connection, table: str) -> set[str]:
    return {row[1] for row in db.execute(f"PRAGMA table_info({table})")}


def _pk_columns(db: sqlite3.Connection, table: str) -> list[str]:
    rows = db.execute(f"PRAGMA table_info({table})").fetchall()
    return [row[1] for row in sorted((r for r in rows if r[5]), key=lambda r: r[5])]


def _migrate_entries_to_composite_pk(db: sqlite3.Connection) -> None:
    """Rebuild entries table when legacy sole entry_id PK is detected."""
    if not db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='operational_knowledge_entries'"
    ).fetchone():
        return
    pk = _pk_columns(db, "operational_knowledge_entries")
    if pk == ["entry_id", "version_id"]:
        return
    db.execute(
        """
        CREATE TABLE operational_knowledge_entries_v2 (
          entry_id TEXT NOT NULL,
          version_id TEXT NOT NULL,
          kind TEXT NOT NULL,
          verified INTEGER NOT NULL,
          executable_runbook INTEGER NOT NULL,
          payload TEXT NOT NULL,
          created REAL NOT NULL,
          PRIMARY KEY (entry_id, version_id),
          FOREIGN KEY(version_id) REFERENCES operational_knowledge_versions(version_id)
        )
        """
    )
    db.execute(
        "INSERT OR IGNORE INTO operational_knowledge_entries_v2 "
        "(entry_id,version_id,kind,verified,executable_runbook,payload,created) "
        "SELECT entry_id,version_id,kind,verified,executable_runbook,payload,created "
        "FROM operational_knowledge_entries"
    )
    db.execute("DROP TABLE operational_knowledge_entries")
    db.execute("ALTER TABLE operational_knowledge_entries_v2 RENAME TO operational_knowledge_entries")


def _connect(database: str) -> sqlite3.Connection:
    """BUG-FR-017: busy_timeout + shared helper for knowledge writers."""
    try:
        from resolver.sqlite_util import connect as sqlite_connect
    except ImportError:
        db = sqlite3.connect(database, timeout=30.0)
        db.execute("PRAGMA busy_timeout=30000")
        return db
    return sqlite_connect(database)


def ensure_knowledge_schema(database: str) -> dict[str, Any]:
    db = _connect(database)
    try:
        # executescript commits pending work; migrate under an IMMEDIATE lock after.
        db.executescript(SCHEMA)
        db.execute("BEGIN IMMEDIATE")
        _migrate_entries_to_composite_pk(db)
        pk = _pk_columns(db, "operational_knowledge_entries")
        db.commit()
    except Exception:
        try:
            db.rollback()
        except sqlite3.Error:
            pass
        raise
    finally:
        db.close()
    return {
        "ok": pk == ["entry_id", "version_id"],
        "tables": ["operational_knowledge_versions", "operational_knowledge_entries"],
        "entry_primary_key": pk,
        "historical_records_immutable": True,
    }


def _sha(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=True, default=str).encode()
    return hashlib.sha256(raw).hexdigest()


def knowledge_snapshot(database: str, *, version_id: str | None = None) -> dict[str, Any]:
    ensure_knowledge_schema(database)
    with closing(_connect(database)) as db:
        db.row_factory = sqlite3.Row
        versions = [
            dict(row)
            for row in db.execute(
                "SELECT version_id,parent_version,created,summary,entry_count,content_sha256,authority "
                "FROM operational_knowledge_versions ORDER BY created DESC LIMIT 50"
            )
        ]
        target = None
        if version_id:
            target = next((v for v in versions if v["version_id"] == version_id), None)
            if target is None:
                raise ValueError("unknown_version")
        else:
            target = versions[0] if versions else None
        entries = []
        if target:
            entries = [
                dict(row)
                for row in db.execute(
                    "SELECT entry_id,version_id,kind,verified,executable_runbook,payload,created "
                    "FROM operational_knowledge_entries WHERE version_id=? ORDER BY created DESC LIMIT 200",
                    (target["version_id"],),
                )
            ]
            for row in entries:
                try:
                    row["payload"] = json.loads(row["payload"])
                except (TypeError, ValueError):
                    row["payload"] = {"raw": row["payload"]}
    return {
        "ok": True,
        "latest": versions[0] if versions else None,
        "selected": target,
        "versions": versions,
        "entries": entries,
        "automatic_retraining": False,
        "unverified_cannot_become_runbooks": True,
        "authority": "none",
        "invented_data": False,
        "historical_records_immutable": True,
    }


def entries_for_version(database: str, version_id: str) -> list[dict[str, Any]]:
    snap = knowledge_snapshot(database, version_id=version_id)
    return list(snap["entries"])


def publish_knowledge_version(
    database: str,
    *,
    entries: list[dict[str, Any]],
    summary: str,
    parent_version: str | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Publish a new knowledge version from curated entries only.

    Historical versions retain their original rows even when entry_id values
    collide across versions (composite primary key).
    """
    if not isinstance(summary, str) or not 1 <= len(summary) <= 500:
        raise ValueError("invalid_summary")
    if not isinstance(entries, list) or len(entries) > 500:
        raise ValueError("invalid_entries")
    now = time.time() if now is None else now
    ensure_knowledge_schema(database)

    normalized: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for raw in entries:
        if not isinstance(raw, dict):
            raise ValueError("invalid_entry")
        kind = raw.get("kind")
        if kind not in ENTRY_KINDS:
            raise ValueError("invalid_entry_kind")
        if "verified" not in raw:
            raise ValueError("verified_flag_required")
        verified = strict_bool(raw.get("verified"), "verified")
        # Unverified AI suggestions can be stored for review but never marked executable.
        executable = False
        if kind == "ai_suggestion_unverified":
            verified = False
            executable = False
        elif kind in ("verified_success", "verified_failure", "contraindication", "repeated_failure_pattern"):
            if verified is not True:
                raise ValueError("verified_entries_must_be_verified")
            executable = False  # still never auto-promotes to runbooks from this path
        payload = raw.get("payload") if isinstance(raw.get("payload"), dict) else {}
        entry_id = str(raw.get("entry_id") or f"{kind}:{_sha(payload)[:16]}")
        entry_id = entry_id[:128]
        if entry_id in seen_ids:
            raise ValueError("duplicate_entry_id_in_version")
        seen_ids.add(entry_id)
        normalized.append(
            {
                "entry_id": entry_id,
                "kind": kind,
                "verified": 1 if verified else 0,
                "executable_runbook": 1 if executable else 0,
                "payload": payload,
            }
        )

    version_id = f"kb-{_sha({'summary': summary, 'entries': normalized, 't': now})[:20]}"
    content_sha = _sha(normalized)
    db = _connect(database)
    try:
        db.execute("BEGIN IMMEDIATE")
        if parent_version:
            parent = db.execute(
                "SELECT version_id FROM operational_knowledge_versions WHERE version_id=?",
                (parent_version,),
            ).fetchone()
            if parent is None:
                raise ValueError("unknown_parent_version")
        db.execute(
            "INSERT INTO operational_knowledge_versions "
            "(version_id,parent_version,created,summary,entry_count,content_sha256,authority) "
            "VALUES (?,?,?,?,?,?,?)",
            (version_id, parent_version, now, summary, len(normalized), content_sha, "none"),
        )
        for entry in normalized:
            # Never REPLACE — composite PK keeps prior versions intact.
            db.execute(
                "INSERT INTO operational_knowledge_entries "
                "(entry_id,version_id,kind,verified,executable_runbook,payload,created) "
                "VALUES (?,?,?,?,?,?,?)",
                (
                    entry["entry_id"],
                    version_id,
                    entry["kind"],
                    entry["verified"],
                    entry["executable_runbook"],
                    json.dumps(entry["payload"], sort_keys=True),
                    now,
                ),
            )
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
    return {
        "ok": True,
        "version_id": version_id,
        "entry_count": len(normalized),
        "content_sha256": content_sha,
        "automatic_retraining": False,
        "authority": "none",
        "executable_runbooks_promoted": 0,
        "historical_records_immutable": True,
    }


def learning_policy() -> dict[str, Any]:
    return {
        "automatic_retraining": False,
        "unverified_ai_suggestions_executable": False,
        "requires_human_curation": True,
        "versioned_knowledge_base": True,
        "composite_entry_primary_key": True,
        "historical_records_immutable": True,
        "authority": "none",
    }
