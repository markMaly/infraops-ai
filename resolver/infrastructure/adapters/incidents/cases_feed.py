"""Real incident feed adapter — open resolver_cases / injectable rows.

Integrates Grafana firing cases into Phase 9 correlator (one owner). No Jira writes.
"""
from __future__ import annotations

import json
import sqlite3
import time
from contextlib import closing
from typing import Any, Callable, Mapping, Sequence

FeedFn = Callable[..., Sequence[Mapping[str, Any]]]


class ResolverCasesIncidentFeed:
    """IncidentFeedPort over resolver_cases (grafana=firing) or injectable loader."""

    def __init__(
        self,
        database: str | None = None,
        *,
        loader: FeedFn | None = None,
    ) -> None:
        self._database = database
        self._loader = loader

    def list_open_incidents(self, *, now: float | None = None) -> Sequence[Mapping[str, Any]]:
        stamp = now if now is not None else time.time()
        if self._loader is not None:
            rows = self._loader(now=stamp)
            return tuple(dict(r) for r in rows if isinstance(r, Mapping))

        if not self._database:
            return ()

        with closing(sqlite3.connect(self._database)) as db:
            if not db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='resolver_cases'"
            ).fetchone():
                return ()
            cols = {r[1] for r in db.execute("PRAGMA table_info(resolver_cases)")}
            select_cols = ["id", "fingerprint", "phase", "grafana", "detail"]
            if "started" in cols:
                select_cols.append("started")
            if "last_received" in cols:
                select_cols.append("last_received")
            sql = (
                f"SELECT {', '.join(select_cols)} FROM resolver_cases "
                "WHERE grafana='firing' AND phase NOT IN ('resolved') "
                "ORDER BY id LIMIT 200"
            )
            try:
                raw_rows = db.execute(sql).fetchall()
            except sqlite3.Error:
                return ()

        out: list[dict[str, Any]] = []
        for raw in raw_rows:
            row = dict(zip(select_cols, raw))
            detail = {}
            raw_detail = row.get("detail")
            if isinstance(raw_detail, str) and raw_detail:
                try:
                    parsed = json.loads(raw_detail)
                    if isinstance(parsed, dict):
                        detail = parsed
                except json.JSONDecodeError:
                    detail = {}
            labels = detail.get("labels") if isinstance(detail.get("labels"), dict) else {}
            alertname = (
                labels.get("alertname")
                or detail.get("alertname")
                or row.get("fingerprint")
                or row.get("id")
            )
            out.append(
                {
                    "id": str(row.get("id")),
                    "fingerprint": str(row.get("fingerprint") or row.get("id")),
                    "state": "firing",
                    "status": "firing",
                    "phase": row.get("phase"),
                    "grafana": row.get("grafana"),
                    "summary": str(alertname),
                    "labels": {
                        "alertname": str(alertname),
                        **{str(k): str(v) for k, v in labels.items()},
                    },
                    "observed": row.get("last_received") or row.get("started") or stamp,
                    "source": "resolver_cases",
                    "authority": "none",
                }
            )
        return tuple(out)


def seed_resolver_case(
    database: str,
    *,
    case_id: str,
    fingerprint: str,
    alertname: str,
    grafana: str = "firing",
    phase: str = "observing",
    observed: float | None = None,
) -> None:
    """Hermetic helper — seed a firing resolver_case without Grafana webhook I/O."""
    stamp = time.time() if observed is None else float(observed)
    detail = json.dumps({"labels": {"alertname": alertname}, "alertname": alertname})
    with closing(sqlite3.connect(database)) as db, db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS resolver_cases ("
            "id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, phase TEXT NOT NULL, "
            "generation INTEGER NOT NULL, attempts INTEGER NOT NULL, operation TEXT, "
            "next_at REAL NOT NULL, started REAL NOT NULL, attempt_at REAL, "
            "grafana TEXT NOT NULL, last_received REAL NOT NULL, detail TEXT NOT NULL)"
        )
        db.execute(
            "INSERT OR REPLACE INTO resolver_cases VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                case_id,
                fingerprint,
                phase,
                1,
                0,
                None,
                stamp + 60,
                stamp,
                None,
                grafana,
                stamp,
                detail,
            ),
        )
