"""Durable twin historical states — advisory snapshots only."""
from __future__ import annotations

import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any, Mapping, Sequence


class SqliteTwinStateStore:
    def __init__(self, database: str | Path) -> None:
        self.path = Path(database)
        self.ensure_schema()

    def ensure_schema(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS twin_state_history (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    observed_at REAL NOT NULL,
                    payload TEXT NOT NULL,
                    fidelity REAL,
                    asset_count INTEGER,
                    link_count INTEGER
                )
                """
            )
            db.execute(
                "CREATE INDEX IF NOT EXISTS twin_state_history_observed ON twin_state_history(observed_at)"
            )
            db.commit()

    def save_snapshot(self, payload: Mapping[str, Any], *, observed_at: float) -> None:
        body = json.dumps(dict(payload), sort_keys=True, default=str)
        fidelity = payload.get("fidelity_score")
        assets = payload.get("nodes") or payload.get("assets") or []
        links = payload.get("edges") or payload.get("links") or []
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                """
                INSERT INTO twin_state_history(observed_at, payload, fidelity, asset_count, link_count)
                VALUES (?,?,?,?,?)
                """,
                (
                    float(observed_at),
                    body,
                    float(fidelity) if isinstance(fidelity, (int, float)) else None,
                    len(assets) if isinstance(assets, list) else 0,
                    len(links) if isinstance(links, list) else 0,
                ),
            )
            # Keep a bounded history window.
            db.execute(
                """
                DELETE FROM twin_state_history WHERE seq NOT IN (
                    SELECT seq FROM twin_state_history ORDER BY seq DESC LIMIT 500
                )
                """
            )

    def history(self, *, limit: int = 50) -> Sequence[Mapping[str, Any]]:
        lim = max(1, min(int(limit), 200))
        with closing(sqlite3.connect(self.path)) as db:
            rows = db.execute(
                """
                SELECT seq, observed_at, fidelity, asset_count, link_count, payload
                FROM twin_state_history ORDER BY seq DESC LIMIT ?
                """,
                (lim,),
            ).fetchall()
        out = []
        for seq, observed_at, fidelity, asset_count, link_count, payload in rows:
            try:
                body = json.loads(payload)
            except (TypeError, ValueError):
                body = {}
            out.append(
                {
                    "seq": seq,
                    "observed_at": observed_at,
                    "fidelity_score": fidelity,
                    "asset_count": asset_count,
                    "link_count": link_count,
                    "snapshot": body,
                    "authority": "none",
                    "physical_writes": False,
                }
            )
        return out

    def at(self, observed_at: float, *, max_age: float = 3600.0) -> Mapping[str, Any] | None:
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute(
                """
                SELECT seq, observed_at, fidelity, asset_count, link_count, payload
                FROM twin_state_history
                WHERE observed_at BETWEEN ? AND ?
                ORDER BY ABS(observed_at - ?) ASC LIMIT 1
                """,
                (float(observed_at) - float(max_age), float(observed_at), float(observed_at)),
            ).fetchone()
        if not row:
            return None
        seq, stamp, fidelity, asset_count, link_count, payload = row
        try:
            body = json.loads(payload)
        except (TypeError, ValueError):
            body = {}
        return {
            "seq": seq,
            "observed_at": stamp,
            "fidelity_score": fidelity,
            "asset_count": asset_count,
            "link_count": link_count,
            "snapshot": body,
            "historical": True,
            "authority": "none",
            "physical_writes": False,
        }
