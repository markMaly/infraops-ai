"""V2.38 F1 — Hybrid AI Engine.

Unifies provider selection, complexity routing, GPU detection, health,
token/cost budgets, context compression, structured validation, caching,
and historical incident knowledge retrieval.

Does not authorize mutations. Cloud-only without GPU remains fully supported.
Never invents telemetry or evidence.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sqlite3
import time
from contextlib import closing
from dataclasses import dataclass, field
from typing import Any, Callable

from .adaptive_routing import AI_MODES, adaptive_route, adaptive_report_valid
from .architecture.ai_providers import (
    ALL_PROVIDER_KINDS,
    build_cloud_provider,
    build_local_provider,
    normalize_cloud_provider,
    normalize_local_provider,
    provider_allows_transport,
    provider_matrix,
    validate_ai_config_block,
)
from .chat_extensions import (
    artifact_security_rejected,
    attempt_parse_decision_artifact,
    extract_decision_artifact_json,
)
from .incident_retrieval import retrieve_related_incidents, symptom_concepts

COMPLEXITY_LEVELS = frozenset({"trivial", "standard", "complex", "critical"})
CACHE_SCHEMA = """
CREATE TABLE IF NOT EXISTS hybrid_ai_cache (
  cache_key TEXT PRIMARY KEY,
  mode TEXT NOT NULL,
  stage TEXT NOT NULL,
  response TEXT NOT NULL,
  provider TEXT NOT NULL,
  created REAL NOT NULL,
  expires REAL NOT NULL
)
"""
USAGE_SCHEMA = """
CREATE TABLE IF NOT EXISTS hybrid_ai_token_usage (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  session TEXT,
  backend TEXT NOT NULL,
  provider TEXT NOT NULL,
  prompt_tokens INTEGER NOT NULL,
  completion_tokens INTEGER NOT NULL,
  estimated_usd REAL NOT NULL,
  created REAL NOT NULL,
  estimated INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'ok'
)
"""
DIAGNOSTICS_SCHEMA = """
CREATE TABLE IF NOT EXISTS hybrid_ai_provider_diagnostics (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  session TEXT,
  backend TEXT NOT NULL,
  provider TEXT NOT NULL,
  error_type TEXT NOT NULL,
  reason TEXT NOT NULL,
  created REAL NOT NULL
)
"""

# Rough USD estimates for budget dashboards (operator guidance, not invoice).
_TOKEN_USD = {
    "local": 0.0,
    "cloud": 0.000002,
    "null": 0.0,
    "deterministic": 0.0,
}

_SECRET_PATTERNS = (
    re.compile(r"(?i)\b(api[_-]?key|access[_-]?token|refresh[_-]?token|password|secret|bearer)\s*[:=]\s*\S+"),
    re.compile(r"(?i)\b(authorization)\s*[:=]\s*bearer\s+\S+"),
    re.compile(r"\bsk-[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
)


class HybridAiProviderError(Exception):
    """Typed provider failure that must remain observable."""

    def __init__(self, backend: str, provider: str, reason: str, *, error_type: str | None = None):
        self.backend = backend
        self.provider = provider
        self.reason = reason
        self.error_type = error_type or type(self).__name__
        super().__init__(f"{backend}:{provider}:{reason}")


def sanitize_prompt(prompt: str) -> str:
    """Redact secrets/credentials from prompts before provider transport.

    BUG-FR-003: the sanitized prompt is the only text that may leave the engine.
    """
    if not isinstance(prompt, str):
        raise ValueError("invalid_prompt")

    def _labeled(match: re.Match[str]) -> str:
        label = match.group(1) if match.lastindex else "secret"
        return f"{label}=<redacted>"

    cleaned = prompt
    cleaned = _SECRET_PATTERNS[0].sub(_labeled, cleaned)
    cleaned = _SECRET_PATTERNS[1].sub(_labeled, cleaned)
    cleaned = _SECRET_PATTERNS[2].sub("<redacted-secret>", cleaned)
    cleaned = _SECRET_PATTERNS[3].sub("<redacted-secret>", cleaned)
    cleaned = _SECRET_PATTERNS[4].sub("<redacted-secret>", cleaned)
    return cleaned


@dataclass(frozen=True)
class HybridAiSelection:
    mode: str
    stage: str
    backends: tuple[str, ...]
    reason: str
    local_provider: str
    cloud_provider: str
    complexity: str
    gpu_available: bool | None
    cloud_only_without_gpu: bool


@dataclass
class HybridAiBudget:
    daily_usd: float = 1.0
    monthly_usd: float = 10.0
    daily_spent: float = 0.0
    monthly_spent: float = 0.0
    daily_remaining: float = 1.0
    monthly_remaining: float = 10.0
    blocked: bool = False
    authority: str = "none"


@dataclass
class HybridAiEngineResult:
    ok: bool
    report: str | None
    backend: str | None
    provider: str | None
    selection: HybridAiSelection
    evidence_class: str
    structured: dict[str, Any] | None = None
    cache_hit: bool = False
    related_incidents: list[dict[str, Any]] = field(default_factory=list)
    requires_safety_validation: bool = True
    invented_data: bool = False
    authority: str = "none"
    reason: str | None = None
    sanitized_prompt: str | None = None
    prompt_sanitized: bool = False
    provider_failures: list[dict[str, Any]] = field(default_factory=list)
    usage_estimated: bool = False


def detect_gpu_availability(observation: dict | None = None) -> bool | None:
    """Return True/False when observed, None when unknown — never invent a GPU."""
    if observation is None:
        env = os.environ.get("INFRAOPS_AI_GPU_OBSERVED", "").strip().lower()
        if env in ("1", "true", "yes"):
            return True
        if env in ("0", "false", "no"):
            return False
        return None
    if not isinstance(observation, dict):
        return None
    identity = observation.get("gpu_identity")
    if isinstance(identity, str) and identity.strip():
        return True
    present = observation.get("gpu_present")
    if present is True or present is False:
        return present
    vram = observation.get("vram_gb")
    if type(vram) in (int, float) and vram > 0:
        return True
    return None


def classify_complexity(incident: dict | None, prompt: str | None = None) -> str:
    """Heuristic complexity for routing — advisory only, not authority."""
    text_parts: list[str] = []
    if isinstance(prompt, str):
        text_parts.append(prompt.lower())
    labels = {}
    if isinstance(incident, dict):
        labels = incident.get("labels") if isinstance(incident.get("labels"), dict) else {}
        for key in ("alertname", "service", "job", "summary", "description"):
            value = labels.get(key) if key in labels else incident.get(key)
            if isinstance(value, str):
                text_parts.append(value.lower())
        severity = str(labels.get("severity") or incident.get("severity") or "").lower()
        if severity in ("critical", "fatal", "p1"):
            return "critical"
    blob = " ".join(text_parts)
    concepts = set(symptom_concepts(labels)) if labels else set()
    if any(tok in blob for tok in ("cascade", "multi-site", "malachov", "blast radius", "outage")):
        return "critical"
    if len(concepts) >= 3 or any(tok in blob for tok in ("root cause", "correlate", "topology")):
        return "complex"
    if len(blob) < 80 and len(concepts) <= 1:
        return "trivial"
    return "standard"


def complexity_prefers_cloud(complexity: str, gpu_available: bool | None) -> bool:
    if complexity in ("complex", "critical"):
        return True
    if complexity == "standard" and gpu_available is False:
        return True
    return False


def select_backends(
    *,
    mode: str | None = None,
    stage: str = "analysis",
    incident: dict | None = None,
    prompt: str | None = None,
    local_configured: bool | None = None,
    cloud_configured: bool | None = None,
    gpu_observation: dict | None = None,
    local_provider: str | None = None,
    cloud_provider: str | None = None,
) -> HybridAiSelection:
    resolved_mode = (mode or os.environ.get("INFRAOPS_AI_MODE") or "cloud_only").strip().lower()
    if resolved_mode not in AI_MODES:
        raise ValueError(f"invalid_ai_mode:{resolved_mode}")
    local_kind = normalize_local_provider(local_provider)
    cloud_kind = normalize_cloud_provider(cloud_provider)
    gpu = detect_gpu_availability(gpu_observation)
    complexity = classify_complexity(incident, prompt)

    if local_configured is None:
        local_configured = bool(os.environ.get("INFRAOPS_LOCAL_AI_URL", "").strip()) and provider_allows_transport(
            local_kind
        )
    if cloud_configured is None:
        cloud_configured = bool(
            os.environ.get("OPENAI_API_KEY", "").strip()
            or os.path.exists("/run/secrets/openai")
        ) and provider_allows_transport(cloud_kind)

    # Cloud-only without GPU must keep working even when local URL is unset.
    if resolved_mode == "cloud_only":
        local_configured = False
    if resolved_mode == "offline":
        local_configured = False
        cloud_configured = False

    supported = bool(incident and isinstance(incident, dict) and incident.get("supported") is True)
    known = bool(incident and isinstance(incident, dict) and incident.get("known") is True)

    # Complexity may prefer cloud-first when mode allows adaptive ordering.
    route_mode = resolved_mode
    if resolved_mode in ("hybrid", "local_first") and complexity_prefers_cloud(complexity, gpu) and cloud_configured:
        route_mode = "cloud_first"

    decision = adaptive_route(
        route_mode,
        stage,
        supported,
        known,
        bool(local_configured),
        bool(cloud_configured),
    )
    reason = decision["reason"]
    if route_mode != resolved_mode:
        reason = f"{reason}+complexity_{complexity}"
    return HybridAiSelection(
        mode=resolved_mode,
        stage=stage,
        backends=tuple(decision["backends"]),
        reason=reason,
        local_provider=local_kind,
        cloud_provider=cloud_kind,
        complexity=complexity,
        gpu_available=gpu,
        cloud_only_without_gpu=resolved_mode == "cloud_only" and gpu is not True,
    )


def compress_context(text: str, *, max_chars: int = 6000) -> str:
    """Deterministic context compression — drop redundancy, never invent facts."""
    if not isinstance(text, str):
        raise ValueError("context_not_string")
    cleaned = re.sub(r"[ \t]+", " ", text)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned).strip()
    if len(cleaned) <= max_chars:
        return cleaned
    head = cleaned[: max_chars // 2]
    tail = cleaned[-(max_chars // 2) :]
    return f"{head}\n\n…[compressed {len(cleaned) - max_chars} chars]…\n\n{tail}"


def validate_structured_response(report: str, *, stage: str | None = None) -> dict[str, Any]:
    """Validate advisory responses; structured artifacts remain non-authoritative."""
    if not adaptive_report_valid(report):
        return {
            "valid": False,
            "reason": "report_invalid",
            "artifact": None,
            "requires_safety_validation": True,
            "authority": "none",
        }
    # Reject poisoned JSON even when the advisory parser drops it (SEC-08).
    raw_artifact = extract_decision_artifact_json(report, stage=stage)
    reject = artifact_security_rejected(raw_artifact)
    if reject:
        return {
            "valid": False,
            "reason": reject,
            "artifact": raw_artifact,
            "requires_safety_validation": True,
            "authority": "none",
        }
    artifact = attempt_parse_decision_artifact(report, stage=stage)
    if artifact is None:
        return {
            "valid": True,
            "reason": "unstructured_ok",
            "artifact": None,
            "requires_safety_validation": True,
            "authority": "none",
        }
    confidence = artifact.get("confidence")
    if type(confidence) not in (int, float) or not 0.0 <= float(confidence) <= 1.0:
        return {
            "valid": False,
            "reason": "artifact_confidence_invalid",
            "artifact": artifact,
            "requires_safety_validation": True,
            "authority": "none",
        }
    return {
        "valid": True,
        "reason": "artifact_ok",
        "artifact": artifact,
        "requires_safety_validation": True,
        "authority": "none",
    }


def _cache_key(mode: str, stage: str, prompt: str, provider: str) -> str:
    material = json.dumps(
        {"mode": mode, "stage": stage, "provider": provider, "prompt": prompt},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(material.encode()).hexdigest()


def cache_get(database: str, key: str, *, now: float | None = None) -> str | None:
    now = time.time() if now is None else now
    with closing(_hybrid_ai_connect(database)) as db:
        db.execute(CACHE_SCHEMA)
        row = db.execute(
            "SELECT response, expires FROM hybrid_ai_cache WHERE cache_key=?",
            (key,),
        ).fetchone()
        if row is None:
            return None
        if row[1] < now:
            db.execute("DELETE FROM hybrid_ai_cache WHERE cache_key=?", (key,))
            db.commit()
            return None
        return row[0]


def cache_put(
    database: str,
    key: str,
    *,
    mode: str,
    stage: str,
    response: str,
    provider: str,
    ttl_seconds: int = 900,
    now: float | None = None,
) -> None:
    now = time.time() if now is None else now
    db = _hybrid_ai_connect(database)
    try:
        db.execute("BEGIN IMMEDIATE")
        db.execute(CACHE_SCHEMA)
        db.execute(
            "INSERT OR REPLACE INTO hybrid_ai_cache VALUES (?,?,?,?,?,?,?)",
            (key, mode, stage, response, provider, now, now + max(60, ttl_seconds)),
        )
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def _hybrid_ai_connect(database: str) -> sqlite3.Connection:
    """BUG-FR-017: busy timeout for hybrid SQLite access.

    Inline connect — staged agent artifacts forbid package-relative resolver imports.
    """
    fn = globals().get("sqlite_connect")
    if callable(fn):
        return fn(database)
    db = sqlite3.connect(database, timeout=30.0)
    db.execute("PRAGMA busy_timeout=30000")
    return db


def _finite_nonnegative_number(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(float(value)) and value >= 0
    except OverflowError:
        return False


def reserve_cloud_budget(
    database: str,
    *,
    estimate_usd: float,
    session: str | None,
    provider: str,
    daily_limit: float,
    monthly_limit: float,
    now: float | None = None,
) -> int | None:
    """BUG-FR-014: atomically reserve cloud spend under BEGIN IMMEDIATE.

    Returns the reservation row id, or None when the budget is exhausted.
    """
    if not _finite_nonnegative_number(estimate_usd):
        raise ValueError("invalid_estimate_usd")
    if not _finite_nonnegative_number(daily_limit):
        raise ValueError("invalid_daily_limit")
    if not _finite_nonnegative_number(monthly_limit):
        raise ValueError("invalid_monthly_limit")
    if now is None:
        now = time.time()
    elif not _finite_nonnegative_number(now):
        raise ValueError("invalid_timestamp")
    estimate_usd = float(estimate_usd)
    daily_limit = float(daily_limit)
    monthly_limit = float(monthly_limit)
    now = float(now)
    day_start = now - (now % 86400)
    month_start = now - 30 * 86400
    db = _hybrid_ai_connect(database)
    try:
        db.execute("BEGIN IMMEDIATE")
        db.execute(USAGE_SCHEMA)
        daily = float(
            db.execute(
                "SELECT COALESCE(SUM(estimated_usd),0) FROM hybrid_ai_token_usage WHERE created>=?",
                (day_start,),
            ).fetchone()[0]
            or 0.0
        )
        monthly = float(
            db.execute(
                "SELECT COALESCE(SUM(estimated_usd),0) FROM hybrid_ai_token_usage WHERE created>=?",
                (month_start,),
            ).fetchone()[0]
            or 0.0
        )
        row = db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='ai_cost'"
        ).fetchone()
        if row:
            daily += float(
                db.execute(
                    "SELECT COALESCE(SUM(usd),0) FROM ai_cost WHERE ts>=?",
                    (day_start,),
                ).fetchone()[0]
                or 0.0
            )
            monthly += float(
                db.execute(
                    "SELECT COALESCE(SUM(usd),0) FROM ai_cost WHERE ts>=?",
                    (month_start,),
                ).fetchone()[0]
                or 0.0
            )
        if daily + estimate_usd > daily_limit + 1e-12 or monthly + estimate_usd > monthly_limit + 1e-12:
            db.rollback()
            return None
        cur = db.execute(
            "INSERT INTO hybrid_ai_token_usage "
            "(session,backend,provider,prompt_tokens,completion_tokens,estimated_usd,created,estimated,status) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (session, "cloud", provider, 0, 0, float(estimate_usd), now, 1, "reserved"),
        )
        reservation_id = int(cur.lastrowid)
        db.commit()
        return reservation_id
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def settle_cloud_reservation(
    database: str,
    reservation_id: int,
    *,
    prompt_tokens: int,
    completion_tokens: int,
    status: str = "ok",
    billable: bool = True,
) -> float:
    """Convert a budget reservation into measured usage (or mark failed)."""
    if type(prompt_tokens) is not int or not 0 <= prompt_tokens <= 2_000_000:
        raise ValueError("invalid_prompt_tokens")
    if type(completion_tokens) is not int or not 0 <= completion_tokens <= 2_000_000:
        raise ValueError("invalid_completion_tokens")
    if status not in ("ok", "failed", "cancelled"):
        raise ValueError("invalid_usage_status")
    if type(billable) is not bool:
        raise ValueError("invalid_billable_flag")
    rate = _TOKEN_USD["cloud"] if billable else 0.0
    cost = round((prompt_tokens + completion_tokens) * rate, 8)
    db = _hybrid_ai_connect(database)
    try:
        db.execute("BEGIN IMMEDIATE")
        # Keep the reserved USD if settlement cost is lower — reservation already
        # gated the spend; never reduce ledger after concurrent callers checked it.
        row = db.execute(
            "SELECT estimated_usd, prompt_tokens, completion_tokens, status "
            "FROM hybrid_ai_token_usage WHERE id=?",
            (reservation_id,),
        ).fetchone()
        if row is None:
            db.rollback()
            raise ValueError("unknown_reservation")
        reserved, prior_prompt, prior_completion, prior_status = row
        if str(prior_status) != "reserved":
            if (
                str(prior_status) == status
                and int(prior_prompt) == prompt_tokens
                and int(prior_completion) == completion_tokens
            ):
                db.commit()
                return float(reserved or 0.0)
            db.rollback()
            raise ValueError("reservation_settlement_conflict")
        reserved_cost = float(reserved or 0.0)
        if not math.isfinite(reserved_cost) or reserved_cost < 0:
            db.rollback()
            raise ValueError("invalid_reservation_amount")
        final_cost = max(reserved_cost, cost) if billable else 0.0
        db.execute(
            "UPDATE hybrid_ai_token_usage SET prompt_tokens=?, completion_tokens=?, "
            "estimated_usd=?, estimated=?, status=? WHERE id=? AND status='reserved'",
            (prompt_tokens, completion_tokens, final_cost, 1, status, reservation_id),
        )
        db.commit()
        return final_cost
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def record_token_usage(
    database: str,
    *,
    session: str | None,
    backend: str,
    provider: str,
    prompt_tokens: int,
    completion_tokens: int,
    now: float | None = None,
    estimated: bool = True,
    status: str = "ok",
    billable: bool = True,
) -> float:
    if type(prompt_tokens) is not int or prompt_tokens < 0 or prompt_tokens > 2_000_000:
        raise ValueError("invalid_prompt_tokens")
    if type(completion_tokens) is not int or completion_tokens < 0 or completion_tokens > 2_000_000:
        raise ValueError("invalid_completion_tokens")
    if status not in ("ok", "failed", "cancelled", "reserved"):
        raise ValueError("invalid_usage_status")
    # Local inference never consumes cloud USD budget. When the runtime already
    # reserved via ai_cost/reserve_cost, billable=False prevents double-counting.
    if not billable or backend == "local":
        rate = 0.0
    else:
        rate = _TOKEN_USD.get(backend, _TOKEN_USD["cloud"])
    cost = round((prompt_tokens + completion_tokens) * rate, 8)
    now = time.time() if now is None else now
    db = _hybrid_ai_connect(database)
    try:
        db.execute("BEGIN IMMEDIATE")
        db.execute(USAGE_SCHEMA)
        db.execute(
            "INSERT INTO hybrid_ai_token_usage "
            "(session,backend,provider,prompt_tokens,completion_tokens,estimated_usd,created,estimated,status) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (
                session,
                backend,
                provider,
                prompt_tokens,
                completion_tokens,
                cost,
                now,
                1 if estimated else 0,
                status,
            ),
        )
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
    return cost


def record_provider_failure(
    database: str | None,
    *,
    session: str | None,
    backend: str,
    provider: str,
    error_type: str,
    reason: str,
    now: float | None = None,
) -> dict[str, Any]:
    """Persist observable provider diagnostics (BUG-FR-004)."""
    now = time.time() if now is None else now
    row = {
        "backend": backend,
        "provider": provider,
        "error_type": error_type,
        "reason": reason,
        "created": now,
    }
    if not database:
        return row
    db = _hybrid_ai_connect(database)
    try:
        db.execute("BEGIN IMMEDIATE")
        db.execute(DIAGNOSTICS_SCHEMA)
        db.execute(
            "INSERT INTO hybrid_ai_provider_diagnostics "
            "(session,backend,provider,error_type,reason,created) VALUES (?,?,?,?,?,?)",
            (session, backend, provider, error_type, reason, now),
        )
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
    return row


def _ai_cost_spend(database: str, *, since: float) -> float:
    """Include authoritative app ledger spend when present (unified budget view)."""
    try:
        with closing(_hybrid_ai_connect(database)) as db:
            row = db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='ai_cost'"
            ).fetchone()
            if not row:
                return 0.0
            value = db.execute(
                "SELECT COALESCE(SUM(usd),0) FROM ai_cost WHERE ts>=?",
                (since,),
            ).fetchone()[0]
        return float(value or 0.0)
    except sqlite3.Error:
        return 0.0


def budget_dashboard(
    database: str,
    *,
    daily_limit: float = 1.0,
    monthly_limit: float = 10.0,
    now: float | None = None,
    include_ai_cost_ledger: bool = True,
) -> HybridAiBudget:
    now = time.time() if now is None else now
    day_start = now - (now % 86400)
    # Approximate month window as last 30 days for hermetic installs.
    month_start = now - 30 * 86400
    with closing(_hybrid_ai_connect(database)) as db:
        db.execute(USAGE_SCHEMA)
        daily = db.execute(
            "SELECT COALESCE(SUM(estimated_usd),0) FROM hybrid_ai_token_usage WHERE created>=?",
            (day_start,),
        ).fetchone()[0]
        monthly = db.execute(
            "SELECT COALESCE(SUM(estimated_usd),0) FROM hybrid_ai_token_usage WHERE created>=?",
            (month_start,),
        ).fetchone()[0]
    daily = float(daily or 0.0)
    monthly = float(monthly or 0.0)
    if include_ai_cost_ledger:
        daily += _ai_cost_spend(database, since=day_start)
        monthly += _ai_cost_spend(database, since=month_start)
    blocked = daily >= daily_limit or monthly >= monthly_limit
    return HybridAiBudget(
        daily_usd=float(daily_limit),
        monthly_usd=float(monthly_limit),
        daily_spent=daily,
        monthly_spent=monthly,
        daily_remaining=max(0.0, float(daily_limit) - daily),
        monthly_remaining=max(0.0, float(monthly_limit) - monthly),
        blocked=blocked,
        authority="none",
    )


def provider_health_snapshot(probes: dict | None = None) -> dict[str, Any]:
    """Normalize health probes; missing backends are unknown, not fabricated healthy."""
    probes = probes if isinstance(probes, dict) else {}
    out: dict[str, Any] = {"schema": 1, "backends": {}, "authority": "none", "invented_data": False}
    for name in ("local", "cloud"):
        row = probes.get(name)
        if not isinstance(row, dict):
            out["backends"][name] = {"status": "unknown", "observed": None}
            continue
        status = row.get("status")
        out["backends"][name] = {
            "status": status if isinstance(status, str) else "unknown",
            "observed": row.get("observed") if type(row.get("observed")) in (int, float) else None,
            "latency_ms": row.get("latency_ms")
            if type(row.get("latency_ms")) in (int, float)
            else None,
            "error_type": row.get("error_type") if isinstance(row.get("error_type"), str) else None,
        }
    return out


def retrieve_incident_knowledge(
    database: str | None,
    labels: dict | None,
    fingerprint: str | None = None,
    *,
    limit: int = 5,
) -> list[dict[str, Any]]:
    if not database or not isinstance(labels, dict):
        return []
    try:
        return retrieve_related_incidents(database, labels, fingerprint or "", limit=limit)
    except (TypeError, ValueError, sqlite3.Error, OSError):
        return []


def run_hybrid_ai(
    *,
    prompt: str,
    stage: str = "analysis",
    mode: str | None = None,
    incident: dict | None = None,
    database: str | None = None,
    local_call: Callable[[str], str] | None = None,
    cloud_call: Callable[[str], str] | None = None,
    local_configured: bool | None = None,
    cloud_configured: bool | None = None,
    gpu_observation: dict | None = None,
    health_probes: dict | None = None,
    use_cache: bool = True,
    session: str | None = None,
    daily_budget: float = 1.0,
    monthly_budget: float = 10.0,
    now: float | None = None,
    cloud_usage_accounted_externally: bool = False,
) -> HybridAiEngineResult:
    """Execute one advisory Hybrid AI turn with safety invariants intact.

    BUG-FR-003: providers always receive the sanitized+compressed prompt.
    local_only never falls back to cloud. Cloud budget exhaustion does not
    block local inference. Usage is recorded even when caching is disabled.

    When ``cloud_usage_accounted_externally`` is True (runtime ``reserve_cost``
    already charged ``ai_cost``), cloud token rows are recorded with billable=False
    so Hybrid and app ledgers do not double-count USD.
    """
    now = time.time() if now is None else now
    if not isinstance(prompt, str) or not 1 <= len(prompt) <= 100_000:
        raise ValueError("invalid_prompt")
    sanitized = sanitize_prompt(prompt)
    # SEC-08: frame operator/alert/log content as untrusted evidence before transport.
    # Prefer globals (upgrade flatten); package import only for hermetic unit tests.
    wrap = globals().get("wrap_untrusted_prompt_section")
    if not callable(wrap):
        try:
            from resolver.cloud_prompt_privacy import wrap_untrusted_prompt_section as wrap  # type: ignore
        except Exception:
            wrap = None
    if callable(wrap):
        sanitized = wrap("hybrid_user_prompt", sanitized, limit=90_000)
    compressed = compress_context(sanitized)
    selection = select_backends(
        mode=mode,
        stage=stage,
        incident=incident,
        prompt=compressed,
        local_configured=local_configured if local_configured is not None else bool(local_call),
        cloud_configured=cloud_configured if cloud_configured is not None else bool(cloud_call),
        gpu_observation=gpu_observation,
    )
    # Hard invariant: local_only / offline never include cloud backends.
    if selection.mode == "local_only" and "cloud" in selection.backends:
        raise HybridAiProviderError("cloud", selection.cloud_provider, "local_only_cloud_forbidden")
    if selection.mode == "offline" and selection.backends:
        raise HybridAiProviderError("offline", "none", "offline_backends_forbidden")

    labels = incident.get("labels") if isinstance(incident, dict) else None
    related = retrieve_incident_knowledge(
        database,
        labels if isinstance(labels, dict) else {},
        (incident or {}).get("fingerprint") if isinstance(incident, dict) else None,
    )

    budget = None
    if database:
        budget = budget_dashboard(
            database, daily_limit=daily_budget, monthly_limit=monthly_budget, now=now
        )

    health = provider_health_snapshot(health_probes)
    callers = {
        "local": (local_call, selection.local_provider, build_local_provider(selection.local_provider)),
        "cloud": (cloud_call, selection.cloud_provider, build_cloud_provider(selection.cloud_provider)),
    }

    base_kwargs = {
        "selection": selection,
        "evidence_class": "hermetic",
        "related_incidents": related,
        "sanitized_prompt": compressed,
        "prompt_sanitized": sanitized != prompt or compressed != prompt,
    }

    if not selection.backends:
        return HybridAiEngineResult(
            ok=False,
            report=None,
            backend=None,
            provider=None,
            reason="no_available_backend",
            **base_kwargs,
        )

    last_reason = "backend_failed"
    failures: list[dict[str, Any]] = []
    for backend in selection.backends:
        call, provider_kind, provider_obj = callers[backend]
        reservation_id = None
        probe = health["backends"].get(backend) or {}
        if probe.get("status") in ("circuit_open", "unauthorized_endpoint"):
            last_reason = f"{backend}_circuit_open"
            failures.append(
                record_provider_failure(
                    database,
                    session=session,
                    backend=backend,
                    provider=provider_kind,
                    error_type="CircuitOpen",
                    reason=last_reason,
                    now=now,
                )
            )
            continue
        if call is None or not provider_allows_transport(provider_kind):
            last_reason = f"{backend}_unavailable"
            failures.append(
                record_provider_failure(
                    database,
                    session=session,
                    backend=backend,
                    provider=provider_kind,
                    error_type="Unavailable",
                    reason=last_reason,
                    now=now,
                )
            )
            continue
        # Serve cache hits before reserving cloud spend (Codex / budget honesty).
        cache_key = None
        if use_cache and database:
            cache_key = _cache_key(selection.mode, stage, compressed, provider_kind)
            hit = cache_get(database, cache_key, now=now)
            if hit is not None:
                validation = validate_structured_response(hit, stage=stage)
                if not validation["valid"]:
                    last_reason = f"cache_invalid:{validation['reason']}"
                else:
                    return HybridAiEngineResult(
                        ok=True,
                        report=hit,
                        backend=backend,
                        provider=provider_kind,
                        structured=validation.get("artifact"),
                        cache_hit=True,
                        reason="cache_hit",
                        provider_failures=failures,
                        **base_kwargs,
                    )
        # Cloud USD budget must not block local-only inference.
        # BUG-FR-014: reserve under IMMEDIATE before the cloud call (not check-then-act).
        if backend == "cloud" and database and not cloud_usage_accounted_externally:
            prompt_tokens_est = max(1, len(compressed) // 4)
            estimate_usd = round(prompt_tokens_est * _TOKEN_USD["cloud"], 8)
            # Floor estimate so near-limit races still serialize on one unit of spend.
            estimate_usd = max(estimate_usd, 0.000002)
            reservation_id = reserve_cloud_budget(
                database,
                estimate_usd=estimate_usd,
                session=session,
                provider=provider_kind,
                daily_limit=daily_budget,
                monthly_limit=monthly_budget,
                now=now,
            )
            if reservation_id is None:
                last_reason = "budget_exceeded"
                failures.append(
                    record_provider_failure(
                        database,
                        session=session,
                        backend=backend,
                        provider=provider_kind,
                        error_type="BudgetExceeded",
                        reason="budget_exceeded",
                        now=now,
                    )
                )
                continue
        elif backend == "cloud" and budget is not None and budget.blocked:
            last_reason = "budget_exceeded"
            failures.append(
                record_provider_failure(
                    database,
                    session=session,
                    backend=backend,
                    provider=provider_kind,
                    error_type="BudgetExceeded",
                    reason="budget_exceeded",
                    now=now,
                )
            )
            continue
        try:
            report = call(compressed)
        except Exception as exc:  # noqa: BLE001 — typed diagnostic, then next backend
            last_reason = f"{backend}_{type(exc).__name__}"
            failures.append(
                record_provider_failure(
                    database,
                    session=session,
                    backend=backend,
                    provider=provider_kind,
                    error_type=type(exc).__name__,
                    reason=last_reason,
                    now=now,
                )
            )
            if database:
                prompt_tokens = max(1, len(compressed) // 4)
                if reservation_id is not None:
                    settle_cloud_reservation(
                        database,
                        reservation_id,
                        prompt_tokens=prompt_tokens,
                        completion_tokens=0,
                        status="failed",
                        billable=True,
                    )
                else:
                    record_token_usage(
                        database,
                        session=session,
                        backend=backend,
                        provider=provider_kind,
                        prompt_tokens=prompt_tokens,
                        completion_tokens=0,
                        now=now,
                        estimated=True,
                        status="failed",
                        billable=not (backend == "cloud" and cloud_usage_accounted_externally),
                    )
            continue
        validation = validate_structured_response(report if isinstance(report, str) else "", stage=stage)
        if not validation["valid"]:
            last_reason = validation["reason"]
            failures.append(
                record_provider_failure(
                    database,
                    session=session,
                    backend=backend,
                    provider=provider_kind,
                    error_type="ValidationError",
                    reason=last_reason,
                    now=now,
                )
            )
            continue
        # Keep recommendation object for safety assertion surface.
        _ = provider_obj.recommend(incident or {}, knowledge={"related": related})
        prompt_tokens = max(1, len(compressed) // 4)
        completion_tokens = max(1, len(report) // 4)
        if database:
            # Always record usage independently of caching (FR-03 / BUG-FR-003).
            if reservation_id is not None:
                settle_cloud_reservation(
                    database,
                    reservation_id,
                    prompt_tokens=prompt_tokens,
                    completion_tokens=completion_tokens,
                    status="ok",
                    billable=True,
                )
            else:
                record_token_usage(
                    database,
                    session=session,
                    backend=backend,
                    provider=provider_kind,
                    prompt_tokens=prompt_tokens,
                    completion_tokens=completion_tokens,
                    now=now,
                    estimated=True,
                    status="ok",
                    billable=not (backend == "cloud" and cloud_usage_accounted_externally),
                )
            if cache_key:
                cache_put(
                    database,
                    cache_key,
                    mode=selection.mode,
                    stage=stage,
                    response=report,
                    provider=provider_kind,
                    now=now,
                )
        return HybridAiEngineResult(
            ok=True,
            report=report,
            backend=backend,
            provider=provider_kind,
            structured=validation.get("artifact"),
            related_incidents=related,
            reason=selection.reason,
            sanitized_prompt=compressed,
            prompt_sanitized=True,
            provider_failures=failures,
            usage_estimated=True,
            selection=selection,
            evidence_class="hermetic",
        )

    return HybridAiEngineResult(
        ok=False,
        report=None,
        backend=None,
        provider=None,
        reason=last_reason,
        provider_failures=failures,
        **base_kwargs,
    )


def hybrid_ai_engine_snapshot(
    *,
    mode: str | None = None,
    gpu_observation: dict | None = None,
    health_probes: dict | None = None,
    database: str | None = None,
    ai_config: dict | None = None,
) -> dict[str, Any]:
    """Operator-facing engine status for command center / settings."""
    errors = validate_ai_config_block(ai_config)
    try:
        selection = select_backends(mode=mode, gpu_observation=gpu_observation)
        selection_payload = {
            "mode": selection.mode,
            "backends": list(selection.backends),
            "reason": selection.reason,
            "local_provider": selection.local_provider,
            "cloud_provider": selection.cloud_provider,
            "complexity": selection.complexity,
            "gpu_available": selection.gpu_available,
            "cloud_only_without_gpu": selection.cloud_only_without_gpu,
        }
    except ValueError as exc:
        selection_payload = {"error": str(exc)}
    budget = None
    model_management = None
    capability_routes = {}
    if database:
        try:
            from .model_registry import MODEL_CAPABILITIES, model_management_snapshot, select_model_for_capability
            model_management = model_management_snapshot(database)
            capability_routes = {
                capability: select_model_for_capability(database, capability)
                for capability in sorted(MODEL_CAPABILITIES)
            }
        except Exception:
            model_management = {"feature": "JI-12.1", "fallback": "deterministic", "authority": "none"}
            capability_routes = {}
        budget_obj = budget_dashboard(database)
        budget = {
            "daily_usd": budget_obj.daily_usd,
            "monthly_usd": budget_obj.monthly_usd,
            "daily_spent": budget_obj.daily_spent,
            "monthly_spent": budget_obj.monthly_spent,
            "daily_remaining": budget_obj.daily_remaining,
            "monthly_remaining": budget_obj.monthly_remaining,
            "blocked": budget_obj.blocked,
        }
    return {
        "schema": 1,
        "feature": "F1",
        "matrix": provider_matrix(),
        "selection": selection_payload,
        "health": provider_health_snapshot(health_probes),
        "budget": budget,
        "model_management": model_management,
        "capability_routes": capability_routes,
        "config_errors": errors,
        "providers": sorted(ALL_PROVIDER_KINDS),
        "safety": {
            "recommendations_authorize_mutation": False,
            "requires_safety_validation": True,
            "physical_writes": False,
        },
        "authority": "none",
        "invented_data": False,
    }


def ensure_hybrid_ai_schema(database: str) -> dict[str, Any]:
    """Idempotent DB migration for V2.38 Hybrid AI tables."""
    db = _hybrid_ai_connect(database)
    try:
        db.execute(CACHE_SCHEMA)
        db.execute(USAGE_SCHEMA)
        db.execute(DIAGNOSTICS_SCHEMA)
        # Best-effort column upgrades for older usage tables.
        cols = {row[1] for row in db.execute("PRAGMA table_info(hybrid_ai_token_usage)")}
        if "estimated" not in cols:
            db.execute("ALTER TABLE hybrid_ai_token_usage ADD COLUMN estimated INTEGER NOT NULL DEFAULT 1")
        if "status" not in cols:
            db.execute("ALTER TABLE hybrid_ai_token_usage ADD COLUMN status TEXT NOT NULL DEFAULT 'ok'")
        tables = {
            row[0]
            for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name IN ('hybrid_ai_cache','hybrid_ai_token_usage','hybrid_ai_provider_diagnostics')"
            )
        }
        db.commit()
    finally:
        db.close()
    return {
        "ok": tables
        == {"hybrid_ai_cache", "hybrid_ai_token_usage", "hybrid_ai_provider_diagnostics"},
        "tables": sorted(tables),
        "authority": "none",
        "budget_authority": "hybrid_ai_token_usage",
        "dual_budget_fork": False,
    }
