"""JARVIS 3.0 Phase 8 — Security Center domain contracts (fail-closed).

Advisory / monitoring surfaces only. Never grants admission, clears Stop,
mutates Mode, or authorizes physical writes. Live Cloudflare enroll and NUC
auth remain separate evidence classes (Not verified until operator evidence).
"""
from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Literal, Mapping, Sequence

SECURITY_SCHEMA_VERSION = "jarvis-security-v1"

Authority = Literal["none"]
EvidenceClass = Literal[
    "synthetic",
    "hermetic",
    "observed",
    "enrolled",
    "unavailable",
    "policy",
    "unknown",
]
AuditCategory = Literal[
    "auth_success",
    "auth_failure",
    "authz_failure",
    "suspicious_api",
    "webhook_abuse",
    "unauthorized_recovery",
    "hybrid_policy_denied",
    "secret_redacted",
    "privilege_isolation",
    "integrity",
]
AuthSurface = Literal[
    "admin_password",
    "admin_csrf",
    "admin_session",
    "access_sso_jwt",
    "privilege_isolation",
    "live_cf_enroll",
    "nuc_auth",
]
Readiness = Literal["ready", "partial", "blocked", "unavailable", "not_verified"]

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
_CATEGORIES = frozenset(
    (
        "auth_success",
        "auth_failure",
        "authz_failure",
        "suspicious_api",
        "webhook_abuse",
        "unauthorized_recovery",
        "hybrid_policy_denied",
        "secret_redacted",
        "privilege_isolation",
        "integrity",
    )
)
_AUTH_SURFACES = frozenset(
    (
        "admin_password",
        "admin_csrf",
        "admin_session",
        "access_sso_jwt",
        "privilege_isolation",
        "live_cf_enroll",
        "nuc_auth",
    )
)
_EVIDENCE = frozenset(
    ("synthetic", "hermetic", "observed", "enrolled", "unavailable", "policy", "unknown")
)
_READINESS = frozenset(("ready", "partial", "blocked", "unavailable", "not_verified"))

SECRET_FIELD_NAMES = frozenset(
    {
        "password",
        "token",
        "secret",
        "hash",
        "csrf",
        "authorization",
        "cookie",
        "api_key",
        "private_key",
        "bearer",
        "refresh_token",
        "access_token",
    }
)

# Software-complete surfaces vs operator-gated evidence (P8-A5 / P8-A8 honesty).
AUTH_SURFACE_READINESS: Mapping[str, Readiness] = {
    "admin_password": "ready",
    "admin_csrf": "ready",
    "admin_session": "ready",
    "access_sso_jwt": "partial",  # hermetic JWT path; live enroll separate
    "privilege_isolation": "ready",
    "live_cf_enroll": "not_verified",
    "nuc_auth": "not_verified",
}

# Forbidden actions for any Hybrid AI / assistant / security-center artifact.
FORBIDDEN_SECURITY_ACTIONS = frozenset(
    (
        "clear_emergency_stop",
        "clear_unified_stop",
        "grant_admission",
        "mutate_mode",
        "bypass_fencing",
        "bypass_enrollment",
        "authorize_physical_write",
        "fork_budget_ledger",
        "treat_stub_as_production",
    )
)


def _new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex}"


def _require_id(name: str, value: str) -> str:
    text = str(value or "").strip()
    if not text or not _ID.fullmatch(text):
        raise ValueError(f"{name}_invalid")
    return text


def _require_nonempty(name: str, value: str, *, max_len: int = 512) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"{name}_required")
    if len(text) > max_len:
        raise ValueError(f"{name}_too_long")
    return text


def _ts(value: float | None) -> float:
    stamp = time.time() if value is None else float(value)
    if stamp != stamp or stamp < 0:
        raise ValueError("timestamp_invalid")
    return stamp


def _require_evidence_class(value: str) -> EvidenceClass:
    if value not in _EVIDENCE:
        raise ValueError("evidence_class_invalid")
    return value  # type: ignore[return-value]


def _require_category(value: str) -> AuditCategory:
    if value not in _CATEGORIES:
        raise ValueError("audit_category_invalid")
    return value  # type: ignore[return-value]


def redact_security_fields(fields: Mapping[str, Any] | None) -> dict[str, Any]:
    """Drop secret-shaped keys; never persist credentials in audit payloads."""
    if fields is None:
        return {}
    if not isinstance(fields, Mapping):
        raise ValueError("fields_invalid")
    clean: dict[str, Any] = {}
    for key, value in fields.items():
        lowered = str(key).lower()
        if lowered in SECRET_FIELD_NAMES or any(s in lowered for s in SECRET_FIELD_NAMES):
            continue
        if isinstance(value, str) and len(value) > 512:
            clean[str(key)] = value[:512]
        elif isinstance(value, (str, int, float, bool)) or value is None:
            clean[str(key)] = value
        elif isinstance(value, (list, tuple)):
            clean[str(key)] = [str(v)[:128] for v in value[:32]]
        else:
            clean[str(key)] = type(value).__name__
    return clean


def chain_hash(*, prev_hash: str, payload: Mapping[str, Any]) -> str:
    """Tamper-evident hash link for audit rows."""
    body = json.dumps(
        {"prev": prev_hash, "payload": payload},
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class SecurityFailure:
    """Typed failure — never silent empty success."""

    code: str
    message: str
    retryable: bool = False
    detail: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "code", _require_nonempty("code", self.code, max_len=128))
        object.__setattr__(self, "message", _require_nonempty("message", self.message, max_len=1024))


@dataclass(frozen=True)
class SecurityAuditEvent:
    """Tamper-evident security audit event — cannot authorize autonomy."""

    id: str
    category: AuditCategory
    event: str
    observed_at: float = field(default_factory=time.time)
    fields: Mapping[str, Any] = field(default_factory=dict)
    prev_hash: str = GENESIS_HASH
    entry_hash: str = ""
    evidence_class: EvidenceClass = "hermetic"
    authority: Authority = "none"
    schema_version: str = SECURITY_SCHEMA_VERSION
    can_trigger_autonomy: bool = False
    can_authorize_recovery: bool = False
    can_clear_emergency_stop: bool = False
    authorizes_physical_execution: bool = False
    failure: SecurityFailure | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _require_id("id", self.id))
        object.__setattr__(self, "category", _require_category(self.category))
        object.__setattr__(self, "event", _require_nonempty("event", self.event, max_len=128))
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        cleaned = redact_security_fields(self.fields)
        object.__setattr__(self, "fields", cleaned)
        object.__setattr__(self, "evidence_class", _require_evidence_class(self.evidence_class))
        if self.authority != "none":
            raise ValueError("security_authority_must_be_none")
        if (
            self.can_trigger_autonomy
            or self.can_authorize_recovery
            or self.can_clear_emergency_stop
            or self.authorizes_physical_execution
        ):
            raise ValueError("security_audit_cannot_authorize")
        if self.schema_version != SECURITY_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")
        prev = str(self.prev_hash or GENESIS_HASH)
        if not re.fullmatch(r"[0-9a-f]{64}", prev):
            raise ValueError("prev_hash_invalid")
        object.__setattr__(self, "prev_hash", prev)
        payload = {
            "id": self.id,
            "category": self.category,
            "event": self.event,
            "observed_at": self.observed_at,
            "fields": cleaned,
            "evidence_class": self.evidence_class,
            "authority": self.authority,
        }
        digest = chain_hash(prev_hash=prev, payload=payload)
        if self.entry_hash and self.entry_hash != digest:
            raise ValueError("entry_hash_mismatch")
        object.__setattr__(self, "entry_hash", digest)


@dataclass(frozen=True)
class AuthRegressionContract:
    """Honest readiness for auth surfaces — software vs live evidence."""

    surface: AuthSurface
    readiness: Readiness
    reason: str
    observed_at: float = field(default_factory=time.time)
    evidence_class: EvidenceClass = "hermetic"
    authority: Authority = "none"
    schema_version: str = SECURITY_SCHEMA_VERSION
    live_verified: bool = False

    def __post_init__(self) -> None:
        if self.surface not in _AUTH_SURFACES:
            raise ValueError("auth_surface_invalid")
        if self.readiness not in _READINESS:
            raise ValueError("readiness_invalid")
        object.__setattr__(self, "reason", _require_nonempty("reason", self.reason, max_len=1024))
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        object.__setattr__(self, "evidence_class", _require_evidence_class(self.evidence_class))
        if self.authority != "none":
            raise ValueError("security_authority_must_be_none")
        if self.schema_version != SECURITY_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")
        if self.surface in ("live_cf_enroll", "nuc_auth") and self.live_verified:
            raise ValueError("live_auth_cannot_claim_verified_without_operator_evidence")
        if self.surface in ("live_cf_enroll", "nuc_auth") and self.readiness not in (
            "not_verified",
            "unavailable",
            "blocked",
        ):
            raise ValueError("live_auth_must_remain_not_verified")


@dataclass(frozen=True)
class PrivilegeIsolationContract:
    """Staging/prod-equiv privilege split — agent non-root, executor privileged."""

    agent_uid: int
    agent_must_be_non_root: bool = True
    executor_privileged: bool = True
    observed_at: float = field(default_factory=time.time)
    evidence_class: EvidenceClass = "hermetic"
    authority: Authority = "none"
    schema_version: str = SECURITY_SCHEMA_VERSION
    authorizes_physical_execution: bool = False
    ok: bool = False
    reason: str = ""

    def __post_init__(self) -> None:
        if type(self.agent_uid) is not int:
            raise ValueError("agent_uid_invalid")
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        object.__setattr__(self, "evidence_class", _require_evidence_class(self.evidence_class))
        if self.authority != "none":
            raise ValueError("security_authority_must_be_none")
        if self.authorizes_physical_execution:
            raise ValueError("privilege_contract_cannot_authorize_physical")
        if self.schema_version != SECURITY_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")
        ok = True
        reason = "privilege_isolation_ok"
        if self.agent_must_be_non_root and self.agent_uid == 0:
            ok = False
            reason = "agent_root_forbidden"
        if not self.executor_privileged:
            ok = False
            reason = "executor_must_remain_privileged"
        object.__setattr__(self, "ok", ok)
        object.__setattr__(self, "reason", reason)


@dataclass(frozen=True)
class DependencyContractStub:
    """Typed unavailable/blocked adapter for unfinished Phase 2/4 substrates."""

    name: str
    readiness: Readiness
    reason: str
    phase: str
    observed_at: float = field(default_factory=time.time)
    authority: Authority = "none"
    schema_version: str = SECURITY_SCHEMA_VERSION
    invents_data: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", _require_nonempty("name", self.name, max_len=128))
        if self.readiness not in _READINESS:
            raise ValueError("readiness_invalid")
        object.__setattr__(self, "reason", _require_nonempty("reason", self.reason, max_len=1024))
        object.__setattr__(self, "phase", _require_nonempty("phase", self.phase, max_len=32))
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        if self.authority != "none":
            raise ValueError("security_authority_must_be_none")
        if self.invents_data:
            raise ValueError("dependency_stub_cannot_invent_data")
        if self.schema_version != SECURITY_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")


def new_audit_event(
    *,
    category: str,
    event: str,
    fields: Mapping[str, Any] | None = None,
    prev_hash: str = GENESIS_HASH,
    evidence_class: str = "hermetic",
    now: float | None = None,
) -> SecurityAuditEvent:
    return SecurityAuditEvent(
        id=_new_id("saud"),
        category=category,  # type: ignore[arg-type]
        event=event,
        observed_at=_ts(now),
        fields=dict(fields or {}),
        prev_hash=prev_hash,
        evidence_class=evidence_class,  # type: ignore[arg-type]
    )


def auth_regression_contracts(now: float | None = None) -> tuple[AuthRegressionContract, ...]:
    """Software auth readiness + honest Not verified for live CF / NUC."""
    stamp = _ts(now)
    reasons = {
        "admin_password": "Argon2id / password path covered by hermetic auth suites.",
        "admin_csrf": "CSRF / Origin / Fetch-Site regressions covered hermetically.",
        "admin_session": "Session idle/TTL regressions covered hermetically.",
        "access_sso_jwt": "Access JWT verification software path present; live enroll Not verified.",
        "privilege_isolation": "Agent non-root + privileged executor contract preserved in staging/prod-equiv.",
        "live_cf_enroll": "Live Cloudflare Access enroll requires operator evidence — Not verified.",
        "nuc_auth": "NUC production auth requires operator evidence — Not verified.",
    }
    rows: list[AuthRegressionContract] = []
    for surface, readiness in AUTH_SURFACE_READINESS.items():
        evidence: EvidenceClass = "hermetic"
        if readiness == "not_verified":
            evidence = "unavailable"
        rows.append(
            AuthRegressionContract(
                surface=surface,  # type: ignore[arg-type]
                readiness=readiness,
                reason=reasons[surface],
                observed_at=stamp,
                evidence_class=evidence,
                live_verified=False,
            )
        )
    return tuple(rows)


def phase_dependency_stubs(now: float | None = None) -> tuple[DependencyContractStub, ...]:
    """Contracts for unfinished Phase 2/4 deps — no invented grounding."""
    stamp = _ts(now)
    return (
        DependencyContractStub(
            name="phase2_policy_enforce_consume",
            readiness="partial",
            reason="evaluate_and_enforce present; Phase 2 Final PASS still required for accept.",
            phase="2",
            observed_at=stamp,
        ),
        DependencyContractStub(
            name="phase4_memory_secret_free_retrieve",
            readiness="blocked",
            reason="Phase 4 memory exit PASS required before Hybrid grounds on memory retrieve.",
            phase="4",
            observed_at=stamp,
        ),
        DependencyContractStub(
            name="phase3_twin_blast_radius_grounding",
            readiness="blocked",
            reason="Phase 3 twin exit PASS required before Hybrid cites twin blast-radius.",
            phase="3",
            observed_at=stamp,
        ),
        DependencyContractStub(
            name="single_eda_bus",
            readiness="partial",
            reason="Reuse sole SQLite EDA bus — no competing security event bus.",
            phase="2",
            observed_at=stamp,
        ),
    )


def assert_forbidden_action_denied(action: str) -> None:
    """Fail closed when a Hybrid/security artifact attempts a forbidden action."""
    key = str(action or "").strip().lower()
    if key in FORBIDDEN_SECURITY_ACTIONS:
        raise ValueError(f"forbidden_security_action:{key}")


@dataclass(frozen=True)
class SecurityPostureEvidence:
    """Evidence-based security posture — never invents green status."""

    posture: Literal["hardened", "degraded", "fail_closed", "unknown"]
    reasons: tuple[str, ...]
    auth_ready: bool
    privilege_ok: bool
    audit_chain_ok: bool
    hybrid_policy_ok: bool
    live_cf_enroll_verified: bool = False
    nuc_auth_verified: bool = False
    observed_at: float = field(default_factory=time.time)
    authority: Authority = "none"
    schema_version: str = SECURITY_SCHEMA_VERSION
    invented_data: bool = False

    def __post_init__(self) -> None:
        if self.posture not in ("hardened", "degraded", "fail_closed", "unknown"):
            raise ValueError("posture_invalid")
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        if self.authority != "none":
            raise ValueError("security_authority_must_be_none")
        if self.invented_data:
            raise ValueError("posture_cannot_invent_data")
        if self.live_cf_enroll_verified or self.nuc_auth_verified:
            raise ValueError("live_auth_cannot_claim_verified_without_operator_evidence")
        if self.schema_version != SECURITY_SCHEMA_VERSION:
            raise ValueError("schema_version_mismatch")


def evaluate_security_posture(
    *,
    auth_contracts: Sequence[AuthRegressionContract],
    privilege: PrivilegeIsolationContract,
    audit_chain_ok: bool,
    hybrid_denied: bool,
    now: float | None = None,
) -> SecurityPostureEvidence:
    """Derive posture from evidence only — missing evidence → unknown/fail_closed."""
    stamp = _ts(now)
    reasons: list[str] = []
    software_auth = [
        c
        for c in auth_contracts
        if c.surface in ("admin_password", "admin_csrf", "admin_session", "privilege_isolation")
    ]
    auth_ready = bool(software_auth) and all(c.readiness in ("ready", "partial") for c in software_auth)
    if not auth_ready:
        reasons.append("auth_surfaces_not_ready")
    if not privilege.ok:
        reasons.append(privilege.reason or "privilege_isolation_failed")
    if not audit_chain_ok:
        reasons.append("audit_chain_invalid")
    if hybrid_denied:
        reasons.append("hybrid_policy_denied")

    # Live CF enroll / NUC auth are never verified from software-only evidence.
    # Cap posture at degraded until operator evidence exists (P34-05).
    reasons.append("live_cf_enroll_not_verified")
    reasons.append("nuc_auth_not_verified")

    if not audit_chain_ok or not privilege.ok:
        posture: Literal["hardened", "degraded", "fail_closed", "unknown"] = "fail_closed"
    elif not auth_ready or hybrid_denied:
        posture = "degraded"
    elif auth_ready and privilege.ok and audit_chain_ok and not hybrid_denied:
        # Software surfaces healthy, but live evidence missing → never claim hardened.
        posture = "degraded"
        reasons.append("software_only_posture_capped")
    else:
        posture = "unknown"
        reasons.append("insufficient_evidence")

    return SecurityPostureEvidence(
        posture=posture,
        reasons=tuple(reasons),
        auth_ready=auth_ready,
        privilege_ok=privilege.ok,
        audit_chain_ok=audit_chain_ok,
        hybrid_policy_ok=not hybrid_denied,
        live_cf_enroll_verified=False,
        nuc_auth_verified=False,
        observed_at=stamp,
    )
