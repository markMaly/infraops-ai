"""SQLite persistence for JARVIS 3.0 Phase 4 AI Memory (advisory-only).

Physical execution is never authorized. Missing/corrupt rows fail closed to
None/empty rather than inventing confidence or forecasts.
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any, Sequence

from resolver.domain.contracts.memory import (
    BehaviorBaseline,
    CapacityForecastRecord,
    EvidenceRecommendation,
    HistoricalCorrelationFact,
    IncidentMemoryRecord,
    LearningFeedback,
    MEMORY_SCHEMA_VERSION,
    RCAKnowledgeEntry,
    RemediationOutcomeMemory,
)

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS jarvis_incident_memory (
    id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL UNIQUE,
    fingerprint TEXT NOT NULL,
    payload TEXT NOT NULL,
    updated_at REAL NOT NULL,
    schema_version TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_jarvis_incident_memory_fp
    ON jarvis_incident_memory(fingerprint, updated_at DESC);

CREATE TABLE IF NOT EXISTS jarvis_correlation_facts (
    id TEXT PRIMARY KEY,
    left_key TEXT NOT NULL,
    right_key TEXT NOT NULL,
    relation TEXT NOT NULL,
    payload TEXT NOT NULL,
    last_seen_at REAL NOT NULL,
    schema_version TEXT NOT NULL,
    UNIQUE(left_key, right_key, relation)
);
CREATE INDEX IF NOT EXISTS idx_jarvis_correlation_keys
    ON jarvis_correlation_facts(left_key, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_jarvis_correlation_right
    ON jarvis_correlation_facts(right_key, last_seen_at DESC);

CREATE TABLE IF NOT EXISTS jarvis_rca_knowledge (
    id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL,
    payload TEXT NOT NULL,
    observed_at REAL NOT NULL,
    schema_version TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_jarvis_rca_incident
    ON jarvis_rca_knowledge(incident_id, observed_at DESC);

CREATE TABLE IF NOT EXISTS jarvis_remediation_memory (
    id TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    strategy_id TEXT NOT NULL,
    outcome TEXT NOT NULL,
    payload TEXT NOT NULL,
    observed_at REAL NOT NULL,
    schema_version TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_jarvis_remediation_fp
    ON jarvis_remediation_memory(fingerprint, observed_at DESC);

CREATE TABLE IF NOT EXISTS jarvis_behavior_baselines (
    id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL,
    metric TEXT NOT NULL,
    payload TEXT NOT NULL,
    observed_at REAL NOT NULL,
    schema_version TEXT NOT NULL,
    UNIQUE(asset_id, metric)
);

CREATE TABLE IF NOT EXISTS jarvis_evidence_recommendations (
    id TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    payload TEXT NOT NULL,
    observed_at REAL NOT NULL,
    schema_version TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_jarvis_recommendations_fp
    ON jarvis_evidence_recommendations(fingerprint, observed_at DESC);

CREATE TABLE IF NOT EXISTS jarvis_learning_feedback (
    id TEXT PRIMARY KEY,
    subject_id TEXT NOT NULL,
    subject_kind TEXT NOT NULL,
    verdict TEXT NOT NULL,
    payload TEXT NOT NULL,
    observed_at REAL NOT NULL,
    schema_version TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_jarvis_feedback_subject
    ON jarvis_learning_feedback(subject_id, observed_at DESC);

CREATE TABLE IF NOT EXISTS jarvis_capacity_forecasts (
    id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL,
    metric TEXT NOT NULL,
    payload TEXT NOT NULL,
    observed_at REAL NOT NULL,
    schema_version TEXT NOT NULL,
    UNIQUE(asset_id, metric)
);
"""


def _encode(record: Any) -> str:
    return json.dumps(asdict(record), separators=(",", ":"), sort_keys=True)


def _decode(cls: type, payload: str) -> Any | None:
    try:
        raw = json.loads(payload)
    except (TypeError, json.JSONDecodeError):
        return None
    if not isinstance(raw, dict):
        return None
    if raw.get("schema_version") != MEMORY_SCHEMA_VERSION:
        return None
    # Fail closed: never revive rows that claim write authority.
    if raw.get("authority") not in (None, "none"):
        return None
    if raw.get("authorizes_physical_execution") is True:
        return None
    if raw.get("automatic_write") is True:
        return None
    if raw.get("invented_data") is True:
        return None
    try:
        # Reconstruct nested failure if present.
        failure = raw.get("failure")
        if isinstance(failure, dict):
            from resolver.domain.contracts.memory import MemoryFailure

            raw = dict(raw)
            raw["failure"] = MemoryFailure(**failure)
        # Tuple fields arrive as lists from JSON.
        for key in ("correlation_ids", "evidence_ids", "action_ids"):
            if key in raw and isinstance(raw[key], list):
                raw[key] = tuple(raw[key])
        return cls(**raw)
    except (TypeError, ValueError):
        return None


class SqliteMemoryStore:
    """Durable Phase 4 memory store. Advisory-only; no physical writes."""

    def __init__(self, database: str | Path):
        self.database = str(database)

    def _connect(self) -> sqlite3.Connection:
        # Wait on writers instead of failing immediately under contention.
        conn = sqlite3.connect(self.database, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=30000")
        return conn

    def ensure_schema(self) -> None:
        with closing(self._connect()) as db:
            db.executescript(_SCHEMA_SQL)
            db.commit()

    # --- incidents ---------------------------------------------------------

    def upsert_incident(self, record: IncidentMemoryRecord) -> IncidentMemoryRecord:
        if record.authority != "none" or record.authorizes_physical_execution:
            raise ValueError("memory_physical_execution_forbidden")
        self.ensure_schema()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT payload FROM jarvis_incident_memory WHERE incident_id=?",
                (record.incident_id,),
            ).fetchone()
            if row is not None:
                existing = _decode(IncidentMemoryRecord, row["payload"])
                if existing is None:
                    db.rollback()
                    raise ValueError("incident_memory_corrupt")
                if existing.fingerprint != record.fingerprint:
                    db.rollback()
                    raise ValueError("incident_fingerprint_immutable")
                if existing.id != record.id or existing.opened_at != record.opened_at:
                    record = replace(
                        record, id=existing.id, opened_at=existing.opened_at
                    )
            db.execute(
                """
                INSERT INTO jarvis_incident_memory
                    (id, incident_id, fingerprint, payload, updated_at, schema_version)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(incident_id) DO UPDATE SET
                    id=excluded.id,
                    fingerprint=excluded.fingerprint,
                    payload=excluded.payload,
                    updated_at=excluded.updated_at,
                    schema_version=excluded.schema_version
                """,
                (
                    record.id,
                    record.incident_id,
                    record.fingerprint,
                    _encode(record),
                    record.updated_at,
                    record.schema_version,
                ),
            )
            db.commit()
        return record

    def get_incident(self, incident_id: str) -> IncidentMemoryRecord | None:
        self.ensure_schema()
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT payload FROM jarvis_incident_memory WHERE incident_id=?",
                (incident_id,),
            ).fetchone()
        if row is None:
            return None
        return _decode(IncidentMemoryRecord, row["payload"])

    def list_by_fingerprint(
        self, fingerprint: str, *, limit: int = 20
    ) -> Sequence[IncidentMemoryRecord]:
        limit = max(1, min(int(limit), 100))
        self.ensure_schema()
        with closing(self._connect()) as db:
            rows = db.execute(
                """
                SELECT payload FROM jarvis_incident_memory
                WHERE fingerprint=?
                ORDER BY updated_at DESC
                LIMIT ?
                """,
                (fingerprint, limit),
            ).fetchall()
        out: list[IncidentMemoryRecord] = []
        for row in rows:
            decoded = _decode(IncidentMemoryRecord, row["payload"])
            if decoded is not None:
                out.append(decoded)
        return out

    # --- correlations ------------------------------------------------------

    def upsert_correlation(self, fact: HistoricalCorrelationFact) -> HistoricalCorrelationFact:
        if fact.authority != "none" or fact.authorizes_physical_execution:
            raise ValueError("memory_physical_execution_forbidden")
        self.ensure_schema()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                """
                INSERT INTO jarvis_correlation_facts
                    (id, left_key, right_key, relation, payload, last_seen_at, schema_version)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(left_key, right_key, relation) DO UPDATE SET
                    id=excluded.id,
                    payload=excluded.payload,
                    last_seen_at=excluded.last_seen_at,
                    schema_version=excluded.schema_version
                """,
                (
                    fact.id,
                    fact.left_key,
                    fact.right_key,
                    fact.relation,
                    _encode(fact),
                    fact.last_seen_at,
                    fact.schema_version,
                ),
            )
            db.commit()
        return fact

    def list_correlations(
        self, key: str, *, limit: int = 50
    ) -> Sequence[HistoricalCorrelationFact]:
        limit = max(1, min(int(limit), 200))
        self.ensure_schema()
        with closing(self._connect()) as db:
            rows = db.execute(
                """
                SELECT payload FROM jarvis_correlation_facts
                WHERE left_key=? OR right_key=?
                ORDER BY last_seen_at DESC
                LIMIT ?
                """,
                (key, key, limit),
            ).fetchall()
        out: list[HistoricalCorrelationFact] = []
        for row in rows:
            decoded = _decode(HistoricalCorrelationFact, row["payload"])
            if decoded is not None:
                out.append(decoded)
        return out

    # --- RCA ---------------------------------------------------------------

    def upsert_rca(self, entry: RCAKnowledgeEntry) -> RCAKnowledgeEntry:
        if entry.authority != "none" or entry.authorizes_physical_execution:
            raise ValueError("memory_physical_execution_forbidden")
        self.ensure_schema()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                """
                INSERT INTO jarvis_rca_knowledge
                    (id, incident_id, payload, observed_at, schema_version)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    incident_id=excluded.incident_id,
                    payload=excluded.payload,
                    observed_at=excluded.observed_at,
                    schema_version=excluded.schema_version
                """,
                (
                    entry.id,
                    entry.incident_id,
                    _encode(entry),
                    entry.observed_at,
                    entry.schema_version,
                ),
            )
            db.commit()
        return entry

    def list_rca(self, incident_id: str, *, limit: int = 20) -> Sequence[RCAKnowledgeEntry]:
        limit = max(1, min(int(limit), 100))
        self.ensure_schema()
        with closing(self._connect()) as db:
            rows = db.execute(
                """
                SELECT payload FROM jarvis_rca_knowledge
                WHERE incident_id=?
                ORDER BY observed_at DESC
                LIMIT ?
                """,
                (incident_id, limit),
            ).fetchall()
        out: list[RCAKnowledgeEntry] = []
        for row in rows:
            decoded = _decode(RCAKnowledgeEntry, row["payload"])
            if decoded is not None:
                out.append(decoded)
        return out

    # --- remediation -------------------------------------------------------

    def record_remediation(self, record: RemediationOutcomeMemory) -> RemediationOutcomeMemory:
        if (
            record.authority != "none"
            or record.authorizes_physical_execution
            or record.automatic_write
        ):
            raise ValueError("memory_physical_execution_forbidden")
        self.ensure_schema()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                """
                INSERT INTO jarvis_remediation_memory
                    (id, fingerprint, strategy_id, outcome, payload, observed_at, schema_version)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    fingerprint=excluded.fingerprint,
                    strategy_id=excluded.strategy_id,
                    outcome=excluded.outcome,
                    payload=excluded.payload,
                    observed_at=excluded.observed_at,
                    schema_version=excluded.schema_version
                """,
                (
                    record.id,
                    record.fingerprint,
                    record.strategy_id,
                    record.outcome,
                    _encode(record),
                    record.observed_at,
                    record.schema_version,
                ),
            )
            db.commit()
        return record

    def list_remediations(
        self, fingerprint: str, *, limit: int = 50
    ) -> Sequence[RemediationOutcomeMemory]:
        limit = max(1, min(int(limit), 200))
        self.ensure_schema()
        with closing(self._connect()) as db:
            rows = db.execute(
                """
                SELECT payload FROM jarvis_remediation_memory
                WHERE fingerprint=?
                ORDER BY observed_at DESC
                LIMIT ?
                """,
                (fingerprint, limit),
            ).fetchall()
        out: list[RemediationOutcomeMemory] = []
        for row in rows:
            decoded = _decode(RemediationOutcomeMemory, row["payload"])
            if decoded is not None:
                out.append(decoded)
        return out

    # --- baselines ---------------------------------------------------------

    def upsert_baseline(self, baseline: BehaviorBaseline) -> BehaviorBaseline:
        if baseline.invented_data or baseline.authority != "none" or baseline.authorizes_physical_execution:
            raise ValueError("memory_physical_execution_forbidden")
        self.ensure_schema()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                """
                INSERT INTO jarvis_behavior_baselines
                    (id, asset_id, metric, payload, observed_at, schema_version)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(asset_id, metric) DO UPDATE SET
                    id=excluded.id,
                    payload=excluded.payload,
                    observed_at=excluded.observed_at,
                    schema_version=excluded.schema_version
                """,
                (
                    baseline.id,
                    baseline.asset_id,
                    baseline.metric,
                    _encode(baseline),
                    baseline.observed_at,
                    baseline.schema_version,
                ),
            )
            db.commit()
        return baseline

    def get_baseline(self, asset_id: str, metric: str) -> BehaviorBaseline | None:
        self.ensure_schema()
        with closing(self._connect()) as db:
            row = db.execute(
                """
                SELECT payload FROM jarvis_behavior_baselines
                WHERE asset_id=? AND metric=?
                """,
                (asset_id, metric),
            ).fetchone()
        if row is None:
            return None
        return _decode(BehaviorBaseline, row["payload"])

    # --- recommendations ---------------------------------------------------

    def upsert_recommendation(
        self, recommendation: EvidenceRecommendation
    ) -> EvidenceRecommendation:
        if (
            recommendation.authority != "none"
            or recommendation.authorizes_physical_execution
            or recommendation.automatic_write
        ):
            raise ValueError("memory_physical_execution_forbidden")
        self.ensure_schema()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                """
                INSERT INTO jarvis_evidence_recommendations
                    (id, fingerprint, payload, observed_at, schema_version)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    fingerprint=excluded.fingerprint,
                    payload=excluded.payload,
                    observed_at=excluded.observed_at,
                    schema_version=excluded.schema_version
                """,
                (
                    recommendation.id,
                    recommendation.fingerprint,
                    _encode(recommendation),
                    recommendation.observed_at,
                    recommendation.schema_version,
                ),
            )
            db.commit()
        return recommendation

    def list_recommendations(
        self, fingerprint: str, *, limit: int = 10
    ) -> Sequence[EvidenceRecommendation]:
        limit = max(1, min(int(limit), 50))
        self.ensure_schema()
        with closing(self._connect()) as db:
            rows = db.execute(
                """
                SELECT payload FROM jarvis_evidence_recommendations
                WHERE fingerprint=?
                ORDER BY observed_at DESC
                LIMIT ?
                """,
                (fingerprint, limit),
            ).fetchall()
        out: list[EvidenceRecommendation] = []
        for row in rows:
            decoded = _decode(EvidenceRecommendation, row["payload"])
            if decoded is not None:
                out.append(decoded)
        return out

    # --- feedback ----------------------------------------------------------

    def record_feedback(self, feedback: LearningFeedback) -> LearningFeedback:
        if feedback.authority != "none" or feedback.authorizes_physical_execution:
            raise ValueError("memory_physical_execution_forbidden")
        self.ensure_schema()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                """
                INSERT INTO jarvis_learning_feedback
                    (id, subject_id, subject_kind, verdict, payload, observed_at, schema_version)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    subject_id=excluded.subject_id,
                    subject_kind=excluded.subject_kind,
                    verdict=excluded.verdict,
                    payload=excluded.payload,
                    observed_at=excluded.observed_at,
                    schema_version=excluded.schema_version
                """,
                (
                    feedback.id,
                    feedback.subject_id,
                    feedback.subject_kind,
                    feedback.verdict,
                    _encode(feedback),
                    feedback.observed_at,
                    feedback.schema_version,
                ),
            )
            db.commit()
        return feedback

    def list_feedback(
        self, subject_id: str, *, limit: int = 50
    ) -> Sequence[LearningFeedback]:
        limit = max(1, min(int(limit), 200))
        self.ensure_schema()
        with closing(self._connect()) as db:
            rows = db.execute(
                """
                SELECT payload FROM jarvis_learning_feedback
                WHERE subject_id=?
                ORDER BY observed_at DESC
                LIMIT ?
                """,
                (subject_id, limit),
            ).fetchall()
        out: list[LearningFeedback] = []
        for row in rows:
            decoded = _decode(LearningFeedback, row["payload"])
            if decoded is not None:
                out.append(decoded)
        return out

    # --- capacity forecasts ------------------------------------------------

    def upsert_capacity_forecast(
        self, record: CapacityForecastRecord
    ) -> CapacityForecastRecord:
        if record.invented_data or record.authority != "none" or record.authorizes_physical_execution:
            raise ValueError("memory_physical_execution_forbidden")
        self.ensure_schema()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                """
                INSERT INTO jarvis_capacity_forecasts
                    (id, asset_id, metric, payload, observed_at, schema_version)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(asset_id, metric) DO UPDATE SET
                    id=excluded.id,
                    payload=excluded.payload,
                    observed_at=excluded.observed_at,
                    schema_version=excluded.schema_version
                """,
                (
                    record.id,
                    record.asset_id,
                    record.metric,
                    _encode(record),
                    record.observed_at,
                    record.schema_version,
                ),
            )
            db.commit()
        return record

    def get_capacity_forecast(
        self, asset_id: str, metric: str
    ) -> CapacityForecastRecord | None:
        self.ensure_schema()
        with closing(self._connect()) as db:
            row = db.execute(
                """
                SELECT payload FROM jarvis_capacity_forecasts
                WHERE asset_id=? AND metric=?
                """,
                (asset_id, metric),
            ).fetchone()
        if row is None:
            return None
        return _decode(CapacityForecastRecord, row["payload"])
