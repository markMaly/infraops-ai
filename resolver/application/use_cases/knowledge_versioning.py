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


def _knowledge_versioning_connect(database: str) -> sqlite3.Connection:
    """BUG-FR-017: busy_timeout for knowledge writers (no package imports)."""
    fn = globals().get("sqlite_connect")
    if callable(fn):
        return fn(database)
    db = sqlite3.connect(database, timeout=30.0)
    db.execute("PRAGMA busy_timeout=30000")
    return db


def ensure_knowledge_schema(database: str) -> dict[str, Any]:
    db = _knowledge_versioning_connect(database)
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


def knowledge_snapshot(
    database: str,
    *,
    version_id: str | None = None,
    versions_limit: int = 50,
    versions_offset: int = 0,
    entries_limit: int | None = None,
    entries_offset: int = 0,
    verify_checksum: bool = True,
) -> dict[str, Any]:
    """Read knowledge versions/entries with deterministic pagination (BUG-FR-022/023).

    ``version_id`` is resolved by primary-key lookup — never only within a latest-N
    window. Entry reads are either full (``entries_limit=None``) or paginated with
    ``entries_total`` + ``entries_continuation``. Silent 200-row truncation is gone.
    """
    if type(versions_limit) is not int or versions_limit < 1 or versions_limit > 500:
        raise ValueError("invalid_versions_limit")
    if type(versions_offset) is not int or versions_offset < 0:
        raise ValueError("invalid_versions_offset")
    if entries_limit is not None and (
        type(entries_limit) is not int or entries_limit < 1 or entries_limit > 500
    ):
        raise ValueError("invalid_entries_limit")
    if type(entries_offset) is not int or entries_offset < 0:
        raise ValueError("invalid_entries_offset")

    ensure_knowledge_schema(database)
    with closing(_knowledge_versioning_connect(database)) as db:
        db.row_factory = sqlite3.Row
        versions_total = int(
            db.execute("SELECT COUNT(*) FROM operational_knowledge_versions").fetchone()[0]
        )
        versions = [
            dict(row)
            for row in db.execute(
                "SELECT version_id,parent_version,created,summary,entry_count,content_sha256,authority "
                "FROM operational_knowledge_versions ORDER BY created DESC, version_id DESC "
                "LIMIT ? OFFSET ?",
                (versions_limit, versions_offset),
            )
        ]
        latest_row = db.execute(
            "SELECT version_id,parent_version,created,summary,entry_count,content_sha256,authority "
            "FROM operational_knowledge_versions ORDER BY created DESC, version_id DESC LIMIT 1"
        ).fetchone()
        latest = dict(latest_row) if latest_row else None

        target = None
        if version_id:
            # BUG-FR-022: query by primary key, not latest-50 window.
            row = db.execute(
                "SELECT version_id,parent_version,created,summary,entry_count,content_sha256,authority "
                "FROM operational_knowledge_versions WHERE version_id=?",
                (version_id,),
            ).fetchone()
            if row is None:
                raise ValueError("unknown_version")
            target = dict(row)
        else:
            target = latest

        entries: list[dict[str, Any]] = []
        entries_total = 0
        entries_continuation = None
        checksum_ok = None
        corruption = False
        if target:
            entries_total = int(
                db.execute(
                    "SELECT COUNT(*) FROM operational_knowledge_entries WHERE version_id=?",
                    (target["version_id"],),
                ).fetchone()[0]
            )
            if entries_limit is None:
                entry_rows = db.execute(
                    "SELECT entry_id,version_id,kind,verified,executable_runbook,payload,created "
                    "FROM operational_knowledge_entries WHERE version_id=? "
                    "ORDER BY created DESC, entry_id DESC",
                    (target["version_id"],),
                ).fetchall()
            else:
                entry_rows = db.execute(
                    "SELECT entry_id,version_id,kind,verified,executable_runbook,payload,created "
                    "FROM operational_knowledge_entries WHERE version_id=? "
                    "ORDER BY created DESC, entry_id DESC LIMIT ? OFFSET ?",
                    (target["version_id"], entries_limit, entries_offset),
                ).fetchall()
                next_offset = entries_offset + len(entry_rows)
                if next_offset < entries_total:
                    entries_continuation = {
                        "entries_offset": next_offset,
                        "entries_limit": entries_limit,
                        "version_id": target["version_id"],
                    }
            for row in entry_rows:
                item = dict(row)
                try:
                    item["payload"] = json.loads(item["payload"])
                except (TypeError, ValueError):
                    item["payload"] = {"raw": item["payload"]}
                    corruption = True
                entries.append(item)

            if verify_checksum:
                expected = target.get("content_sha256")
                count_match = int(target.get("entry_count") or -1) == entries_total
                if not count_match:
                    corruption = True
                    checksum_ok = False
                elif entries_limit is None and entries_offset == 0:
                    # Recompute digest in publish insertion order (rowid ASC).
                    verify_rows = db.execute(
                        "SELECT entry_id,kind,verified,executable_runbook,payload "
                        "FROM operational_knowledge_entries WHERE version_id=? ORDER BY rowid ASC",
                        (target["version_id"],),
                    ).fetchall()
                    normalized = []
                    for vrow in verify_rows:
                        try:
                            payload = json.loads(vrow["payload"])
                        except (TypeError, ValueError):
                            payload = {}
                            corruption = True
                        if not isinstance(payload, dict):
                            payload = {}
                            corruption = True
                        normalized.append(
                            {
                                "entry_id": vrow["entry_id"],
                                "kind": vrow["kind"],
                                "verified": int(vrow["verified"]),
                                "executable_runbook": int(vrow["executable_runbook"]),
                                "payload": payload,
                            }
                        )
                    recomputed = _sha(normalized)
                    checksum_ok = isinstance(expected, str) and recomputed == expected
                    if not checksum_ok:
                        corruption = True
                else:
                    # Paginated reads cannot claim full checksum; count still checked.
                    checksum_ok = None

    versions_continuation = None
    next_versions = versions_offset + len(versions)
    if next_versions < versions_total:
        versions_continuation = {
            "versions_offset": next_versions,
            "versions_limit": versions_limit,
        }

    return {
        "ok": True,
        "latest": latest,
        "selected": target,
        "versions": versions,
        "versions_total": versions_total,
        "versions_offset": versions_offset,
        "versions_limit": versions_limit,
        "versions_continuation": versions_continuation,
        "entries": entries,
        "entries_total": entries_total,
        "entries_offset": entries_offset,
        "entries_limit": entries_limit,
        "entries_continuation": entries_continuation,
        "checksum_ok": checksum_ok,
        "corruption_detected": corruption,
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
    db = _knowledge_versioning_connect(database)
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
