"""FR-09 — versioned operational knowledge base.

Stores verified incident outcomes and strategy memory metadata. Unverified AI
suggestions never become executable runbooks. Automatic retraining stays off.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from contextlib import closing
from typing import Any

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
  entry_id TEXT PRIMARY KEY,
  version_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  verified INTEGER NOT NULL,
  executable_runbook INTEGER NOT NULL,
  payload TEXT NOT NULL,
  created REAL NOT NULL,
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


def ensure_knowledge_schema(database: str) -> dict[str, Any]:
    with closing(sqlite3.connect(database)) as db, db:
        db.executescript(SCHEMA)
    return {"ok": True, "tables": ["operational_knowledge_versions", "operational_knowledge_entries"]}


def _sha(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=True, default=str).encode()
    return hashlib.sha256(raw).hexdigest()


def knowledge_snapshot(database: str) -> dict[str, Any]:
    ensure_knowledge_schema(database)
    with closing(sqlite3.connect(database)) as db:
        db.row_factory = sqlite3.Row
        versions = [
            dict(row)
            for row in db.execute(
                "SELECT version_id,parent_version,created,summary,entry_count,content_sha256,authority "
                "FROM operational_knowledge_versions ORDER BY created DESC LIMIT 50"
            )
        ]
        latest = versions[0] if versions else None
        entries = []
        if latest:
            entries = [
                dict(row)
                for row in db.execute(
                    "SELECT entry_id,kind,verified,executable_runbook,payload,created "
                    "FROM operational_knowledge_entries WHERE version_id=? ORDER BY created DESC LIMIT 200",
                    (latest["version_id"],),
                )
            ]
            for row in entries:
                try:
                    row["payload"] = json.loads(row["payload"])
                except (TypeError, ValueError):
                    row["payload"] = {"raw": row["payload"]}
    return {
        "ok": True,
        "latest": latest,
        "versions": versions,
        "entries": entries,
        "automatic_retraining": False,
        "unverified_cannot_become_runbooks": True,
        "authority": "none",
        "invented_data": False,
    }


def publish_knowledge_version(
    database: str,
    *,
    entries: list[dict[str, Any]],
    summary: str,
    parent_version: str | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Publish a new knowledge version from curated entries only."""
    if not isinstance(summary, str) or not 1 <= len(summary) <= 500:
        raise ValueError("invalid_summary")
    if not isinstance(entries, list) or len(entries) > 500:
        raise ValueError("invalid_entries")
    now = time.time() if now is None else now
    ensure_knowledge_schema(database)

    normalized: list[dict[str, Any]] = []
    for raw in entries:
        if not isinstance(raw, dict):
            raise ValueError("invalid_entry")
        kind = raw.get("kind")
        if kind not in ENTRY_KINDS:
            raise ValueError("invalid_entry_kind")
        verified = bool(raw.get("verified"))
        # Unverified AI suggestions can be stored for review but never marked executable.
        executable = False
        if kind == "ai_suggestion_unverified":
            verified = False
            executable = False
        elif kind in ("verified_success", "verified_failure", "contraindication", "repeated_failure_pattern"):
            if not verified:
                raise ValueError("verified_entries_must_be_verified")
            executable = False  # still never auto-promotes to runbooks from this path
        payload = raw.get("payload") if isinstance(raw.get("payload"), dict) else {}
        entry_id = str(raw.get("entry_id") or f"{kind}:{_sha(payload)[:16]}")
        normalized.append(
            {
                "entry_id": entry_id[:128],
                "kind": kind,
                "verified": 1 if verified else 0,
                "executable_runbook": 1 if executable else 0,
                "payload": payload,
            }
        )

    version_id = f"kb-{_sha({'summary': summary, 'entries': normalized, 't': now})[:20]}"
    content_sha = _sha(normalized)
    with closing(sqlite3.connect(database)) as db, db:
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
            db.execute(
                "INSERT OR REPLACE INTO operational_knowledge_entries "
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
    return {
        "ok": True,
        "version_id": version_id,
        "entry_count": len(normalized),
        "content_sha256": content_sha,
        "automatic_retraining": False,
        "authority": "none",
        "executable_runbooks_promoted": 0,
    }


def learning_policy() -> dict[str, Any]:
    return {
        "automatic_retraining": False,
        "unverified_ai_suggestions_executable": False,
        "requires_human_curation": True,
        "versioned_knowledge_base": True,
        "authority": "none",
    }
