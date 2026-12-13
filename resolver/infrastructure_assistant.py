"""V2.38 F11 — AI Infrastructure Assistant.

Conversational Q&A grounded in telemetry, inventory, and incidents.
Always distinguishes confirmed evidence from hypothesis.
Never invents topology/telemetry/zeros; unknown when unavailable.
Never authorizes mutations or smart-home actuation.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any

from .intelligent_discovery import discovery_catalog, smart_home_actuation_blocked
from .nl_investigation import translate_question

_QUESTION = re.compile(r".{1,2000}", re.DOTALL)


@dataclass
class AssistantClaim:
    text: str
    kind: str  # confirmed | hypothesis | unknown
    source: str | None = None
    freshness: float | None = None


@dataclass
class AssistantAnswer:
    ok: bool
    question: str
    answer: str
    claims: list[AssistantClaim] = field(default_factory=list)
    matched_workflow: str | None = None
    invented_data: bool = False
    authority: str = "none"
    requires_safety_validation: bool = True
    smart_home_auto_act: bool = False
    reason: str | None = None


def _infra_assistant_claim(text: str, kind: str, source: str | None = None, freshness: float | None = None) -> dict[str, Any]:
    if kind not in ("confirmed", "hypothesis", "unknown"):
        raise ValueError("invalid_claim_kind")
    return {
        "text": text,
        "kind": kind,
        "source": source,
        "freshness": freshness if type(freshness) in (int, float) else None,
    }


def _inventory_claims(inventory: dict | None, question: str) -> list[dict[str, Any]]:
    if inventory is None:
        return [_infra_assistant_claim("Inventory evidence unavailable.", "unknown", "inventory")]
    if not isinstance(inventory, dict):
        return [_infra_assistant_claim("Inventory payload invalid.", "unknown", "inventory")]
    if inventory.get("status") == "unavailable":
        return [_infra_assistant_claim("Inventory collector unavailable — not fabricated.", "unknown", "inventory")]
    assets = inventory.get("assets") if isinstance(inventory.get("assets"), list) else None
    if assets is None:
        return [_infra_assistant_claim("Inventory assets unknown.", "unknown", "inventory")]
    q = question.lower()
    matched = []
    for asset in assets:
        if not isinstance(asset, dict):
            continue
        hay = " ".join(
            str(asset.get(k) or "")
            for k in ("hostname", "target_id", "mac", "device_class", "identity_key")
        ).lower()
        if q and not any(tok in hay for tok in re.findall(r"[a-z0-9_-]{3,}", q)[:8]):
            # Keep a short summary when no token match — still confirmed counts only.
            continue
        hostname = asset.get("hostname") or asset.get("target_id") or asset.get("identity_key")
        link = asset.get("link_type") or "unknown"
        cls = asset.get("device_class") or "unknown"
        matched.append(
            _infra_assistant_claim(
                f"Observed asset {hostname}: class={cls}, link={link}, status={asset.get('status')}.",
                "confirmed" if asset.get("status") in ("observed", "enrolled") else "unknown",
                "inventory",
                asset.get("observed") if type(asset.get("observed")) in (int, float) else None,
            )
        )
    if matched:
        return matched[:12]
    return [
        _infra_assistant_claim(
            f"Inventory has {len(assets)} recorded asset(s); none matched this question.",
            "confirmed",
            "inventory",
        )
    ]


def _incident_claims(incidents: list | None, question: str) -> list[dict[str, Any]]:
    if incidents is None:
        return [_infra_assistant_claim("Incident feed unavailable.", "unknown", "incidents")]
    if not isinstance(incidents, list):
        return [_infra_assistant_claim("Incident payload invalid.", "unknown", "incidents")]
    open_rows = [
        row
        for row in incidents
        if isinstance(row, dict) and row.get("state") not in ("resolved", "test")
    ]
    q = question.lower()
    hits = []
    for row in open_rows:
        labels = row.get("labels") if isinstance(row.get("labels"), dict) else {}
        alert = labels.get("alertname") or row.get("id") or "incident"
        hay = f"{alert} {row.get('state')} {labels}".lower()
        if any(tok in hay for tok in re.findall(r"[a-z0-9_-]{3,}", q)[:8]) or not q:
            hits.append(
                _infra_assistant_claim(
                    f"Open incident {alert} state={row.get('state')}.",
                    "confirmed",
                    "incidents",
                )
            )
        if len(hits) >= 8:
            break
    if hits:
        return hits
    return [
        _infra_assistant_claim(
            f"{len(open_rows)} open incident(s) observed; none specifically matched the question.",
            "confirmed",
            "incidents",
        )
    ]


def _telemetry_claims(telemetry: dict | None) -> list[dict[str, Any]]:
    if telemetry is None:
        return [_infra_assistant_claim("Telemetry unavailable.", "unknown", "telemetry")]
    if not isinstance(telemetry, dict):
        return [_infra_assistant_claim("Telemetry payload invalid.", "unknown", "telemetry")]
    claims = []
    for key, value in list(telemetry.items())[:20]:
        if value is None:
            claims.append(_infra_assistant_claim(f"{key}: unknown", "unknown", f"telemetry.{key}"))
            continue
        if isinstance(value, dict) and value.get("status") in ("unavailable", "unknown", None):
            claims.append(
                _infra_assistant_claim(
                    f"{key}: {value.get('status') or 'unknown'}",
                    "unknown",
                    f"telemetry.{key}",
                    value.get("observed") if type(value.get("observed")) in (int, float) else None,
                )
            )
            continue
        claims.append(
            _infra_assistant_claim(
                f"{key}: {value if not isinstance(value, dict) else value.get('status', value)}",
                "confirmed",
                f"telemetry.{key}",
                value.get("observed") if isinstance(value, dict) and type(value.get("observed")) in (int, float) else None,
            )
        )
    return claims or [_infra_assistant_claim("Telemetry object empty.", "unknown", "telemetry")]


def _demote_client_claims(claims: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """BUG-FR-010: client-supplied evidence may never be Confirmed."""
    out = []
    for claim in claims:
        if not isinstance(claim, dict):
            continue
        row = dict(claim)
        if row.get("kind") == "confirmed":
            row["kind"] = "hypothesis"
            row["text"] = f"[untrusted client evidence] {row.get('text')}"
            row["client_supplied"] = True
        out.append(row)
    return out


def ground_answer(
    question: str,
    *,
    inventory: dict | None = None,
    incidents: list | None = None,
    telemetry: dict | None = None,
    evidence_packs: dict | None = None,
    nl_enrollment: list | None = None,
    hybrid_report: str | None = None,
    evidence_authority: str = "server",
) -> dict[str, Any]:
    if not isinstance(question, str) or not _QUESTION.fullmatch(question.strip()):
        raise ValueError("invalid_question")
    if evidence_authority not in ("server", "client"):
        raise ValueError("invalid_evidence_authority")
    q = question.strip()
    claims: list[dict[str, Any]] = []
    claims.extend(_inventory_claims(inventory, q))
    claims.extend(_incident_claims(incidents, q))
    claims.extend(_telemetry_claims(telemetry))
    if evidence_authority == "client":
        claims = _demote_client_claims(claims)

    matched_workflow = None
    if evidence_packs is not None and nl_enrollment is not None:
        try:
            translated = translate_question(q, nl_enrollment, evidence_packs)
        except ValueError:
            translated = None
        if isinstance(translated, dict):
            matched_workflow = translated.get("workflow_id")
            if translated.get("answer"):
                claims.append(
                    _infra_assistant_claim(
                        str(translated["answer"]),
                        "confirmed" if translated.get("confidence") not in (None, "none") else "unknown",
                        translated.get("source") or "nl_investigation",
                        translated.get("freshness")
                        if type(translated.get("freshness")) in (int, float)
                        else None,
                    )
                )
            elif translated.get("reason") == "missing_evidence":
                claims.append(
                    _infra_assistant_claim(
                        f"Workflow {matched_workflow} matched but evidence pack missing.",
                        "unknown",
                        "nl_investigation",
                    )
                )

    if isinstance(hybrid_report, str) and hybrid_report.strip():
        claims.append(
            _infra_assistant_claim(
                "Model assistance is hypothesis until independently verified against live evidence.",
                "hypothesis",
                "hybrid_ai",
            )
        )
        claims.append(_infra_assistant_claim(hybrid_report.strip()[:2000], "hypothesis", "hybrid_ai"))

    # Smart-home safety: never suggest auto actuation.
    catalog_ids = {t["id"] for t in discovery_catalog()["targets"]}
    for token in re.findall(r"[a-z0-9_-]{3,}", q.lower()):
        if token in catalog_ids and smart_home_actuation_blocked(token):
            claims.append(
                _infra_assistant_claim(
                    f"{token}: smart-home actuation requires explicit authorization; assistant stays read-only.",
                    "confirmed",
                    "safety",
                )
            )
            break

    confirmed = [c for c in claims if c["kind"] == "confirmed"]
    hypotheses = [c for c in claims if c["kind"] == "hypothesis"]
    unknowns = [c for c in claims if c["kind"] == "unknown"]

    def _bullets(rows: list[dict[str, Any]], limit: int) -> list[str]:
        if not rows:
            return ["- (none)"]
        return [f"- {c['text']}" for c in rows[:limit]]

    lines = [
        "Confirmed:",
        *_bullets(confirmed, 8),
        "Hypothesis:",
        *_bullets(hypotheses, 6),
        "Unknown:",
        *_bullets(unknowns, 6),
    ]
    return {
        "ok": True,
        "question": q,
        "answer": "\n".join(lines),
        "claims": claims,
        "matched_workflow": matched_workflow,
        "counts": {
            "confirmed": len(confirmed),
            "hypothesis": len(hypotheses),
            "unknown": len(unknowns),
        },
        "invented_data": False,
        "authority": "none",
        "requires_safety_validation": True,
        "smart_home_auto_act": False,
        "physical_writes": False,
        "observed_at": time.time(),
    }


def assistant_capabilities() -> dict[str, Any]:
    return {
        "schema": 1,
        "feature": "F11",
        "grounding": ["telemetry", "inventory", "incidents", "nl_investigation", "hybrid_ai_hypothesis"],
        "claim_kinds": ["confirmed", "hypothesis", "unknown"],
        "never": [
            "invent_telemetry",
            "auto_act_locks_heating_cameras_security",
            "authorize_mutation",
            "fabricate_zeros",
        ],
        "authority": "none",
    }
