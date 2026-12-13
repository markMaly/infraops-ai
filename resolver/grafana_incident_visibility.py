"""UX-19 — derive Incident Center visibility from existing AutoResolver rows.

Alert state (Grafana) is independent of remediation state (resolver phase).
Never invents evidence. Does not open SQLite or execute repairs.
"""
from __future__ import annotations

import time
from typing import Any

from .grafana_annotation_sanitize import sanitize_mapping, sanitize_text

# Phases where JARVIS is actively working a case (concept: "V riešení").
_IN_RESOLUTION = frozenset(
    {
        "diagnosing",
        "diagnosing_running",
        "planning",
        "planning_running",
        "resolving",
        "dispatching",
        "awaiting_approval",
        "verifying",
        "verification_review",
        "rolling_back",
    }
)

_NO_ADAPTER_MARKERS = (
    "no enrolled repair/verification adapter",
    "no supported verification adapter",
)

_ADMISSION_BLOCK_MARKERS = (
    "service recovery blocked",
    "observation_not_stopped",
    "process_active",
    "active_unhealthy",
    "restart_forbidden_dns_timeout",
    "restart_policy_disabled",
    "emergency_stop",
    "grafana_not_firing",
    "service recovery prerequisites unavailable",
)

_EXCLUDED_LABEL_PAIRS = frozenset(
    {
        ("remediation", "manual_review"),
        ("component", "infraops-soak"),
        ("infraops_exclude_auto", "1"),
        ("infraops_exclude_auto", "true"),
    }
)

_STEP_ORDER = (
    "detected",
    "diagnosing",
    "planning",
    "resolving",
    "verifying",
    "resolved",
)


def _labels(item: dict[str, Any]) -> dict[str, str]:
    event = item.get("event") if isinstance(item.get("event"), dict) else {}
    labels = event.get("labels") if isinstance(event.get("labels"), dict) else {}
    if not labels and isinstance(item.get("labels"), dict):
        labels = item["labels"]
    return {str(k): str(v) for k, v in labels.items()}


def _resolver(item: dict[str, Any]) -> dict[str, Any]:
    r = item.get("resolver")
    return r if isinstance(r, dict) else {}


def alert_state(item: dict[str, Any]) -> str:
    """Grafana alert lifecycle only — never equal to remediation success."""
    r = _resolver(item)
    g = str(r.get("grafana") or "").lower()
    if g == "firing":
        return "firing"
    if g == "resolved":
        return "resolved"
    state = str(item.get("state") or "").lower()
    if state == "test":
        return "excluded"
    return "pending_unknown"


def remediation_state(item: dict[str, Any]) -> str:
    """JARVIS remediation lifecycle — independent of Grafana resolve."""
    r = _resolver(item)
    phase = str(r.get("phase") or "").lower()
    detail = str(r.get("detail") or "").lower()
    labels = _labels(item)
    if any(labels.get(k) == v for k, v in _EXCLUDED_LABEL_PAIRS):
        return "excluded_from_auto_remediation"
    if phase == "escalated" and any(m in detail for m in _NO_ADAPTER_MARKERS):
        return "no_remediation_adapter"
    if phase in ("resolving", "escalated") and any(m in detail for m in _ADMISSION_BLOCK_MARKERS):
        # Exact proposal rejection visible — not silent indefinite resolving.
        return "admission_blocked" if phase == "resolving" else "failed_remediation"
    if phase in _IN_RESOLUTION:
        return "in_resolution"
    if phase == "escalated":
        return "failed_remediation"
    if phase == "resolved":
        return "repaired"
    if phase in ("observing",):
        return "monitoring_only"
    if phase:
        return phase
    return "pending_unknown"


def visibility_tags(item: dict[str, Any]) -> list[str]:
    """Union of alert + remediation + recurrence/silence tags for filters."""
    tags: list[str] = []
    a = alert_state(item)
    rem = remediation_state(item)
    tags.append(a)
    if rem not in tags:
        tags.append(rem)

    # Firing without active repair → monitoring-only surface (concept card 2).
    # admission_blocked is an explicit rejection (not silent monitoring).
    if a == "firing" and rem not in (
        "in_resolution",
        "no_remediation_adapter",
        "failed_remediation",
        "excluded_from_auto_remediation",
        "repaired",
        "admission_blocked",
    ):
        if "monitoring_only" not in tags:
            tags.append("monitoring_only")

    recurrence = item.get("recurrence") if isinstance(item.get("recurrence"), dict) else {}
    occ = recurrence.get("occurrences")
    if type(occ) is int and occ > 1:
        tags.append("recurring")

    if item.get("grafana_silenced") is True or item.get("ack_silenced") is True:
        tags.append("ack_silenced")
    silence = item.get("silence") if isinstance(item.get("silence"), dict) else {}
    if silence.get("active") is True and "ack_silenced" not in tags:
        tags.append("ack_silenced")

    seen: set[str] = set()
    out: list[str] = []
    for t in tags:
        if t and t not in seen:
            seen.add(t)
            out.append(t)
    return out


def remediation_step_progress(item: dict[str, Any]) -> dict[str, Any]:
    """Map resolver phase to concept progress (e.g. Diagnostika · 2/5 krokov)."""
    r = _resolver(item)
    phase = str(r.get("phase") or "").lower()
    rem = remediation_state(item)
    if rem == "monitoring_only":
        return {"step": 0, "total": 5, "label": "monitoring_only", "active": False}
    if rem == "repaired" or phase == "resolved":
        return {"step": 5, "total": 5, "label": "resolved", "active": False}
    if phase == "escalated":
        return {"step": 0, "total": 5, "label": "requires_attention", "active": False}
    base = phase.replace("_running", "")
    if base in ("dispatching", "awaiting_approval"):
        base = "resolving"
    if base == "verification_review":
        base = "verifying"
    if base in _STEP_ORDER:
        idx = _STEP_ORDER.index(base) + 1
        return {
            "step": idx,
            "total": len(_STEP_ORDER),
            "label": base,
            "active": rem == "in_resolution",
        }
    if rem == "in_resolution":
        return {"step": 1, "total": 5, "label": "diagnosing", "active": True}
    return {"step": 0, "total": 5, "label": "pending", "active": False}


def independently_verified(item: dict[str, Any]) -> bool:
    """True only with independent verification evidence — never Grafana resolve alone."""
    if item.get("independently_verified") is True:
        return True
    r = _resolver(item)
    if r.get("independently_verified") is True:
        return True
    journal = item.get("resolver_journal")
    if isinstance(journal, list):
        for entry in journal:
            if not isinstance(entry, dict):
                continue
            phase = str(entry.get("phase") or "")
            data = entry.get("data")
            if phase in ("independent_verification", "verified_recovery", "verification_passed"):
                return True
            if isinstance(data, dict) and data.get("independent") is True and data.get("verified") is True:
                return True
            if isinstance(data, str) and "independently verified" in data.lower():
                return True
    episodes = item.get("episodes")
    if isinstance(episodes, list) and episodes:
        first = episodes[0]
        if isinstance(first, dict) and first.get("outcome") in (
            "verified",
            "independently_verified",
            "verified_recovery",
        ):
            return True
    return False


def _site(labels: dict[str, str]) -> str | None:
    for key in ("site", "location", "locality", "grafana_folder", "folder"):
        val = sanitize_text(labels.get(key) or "", max_len=64)
        if val:
            return val
    return None


def _severity(labels: dict[str, str]) -> str:
    raw = (labels.get("severity") or labels.get("priority") or "unknown").lower()
    if raw in ("critical", "crit", "p1", "1"):
        return "critical"
    if raw in ("high", "error", "p2", "2"):
        return "high"
    if raw in ("warning", "warn", "p3", "3"):
        return "warning"
    if raw in ("info", "information", "low", "p4", "4"):
        return "info"
    return "unknown"


def relative_age_sk(ts: float | None, *, now: float | None = None, prefix: str = "pred") -> str:
    """Slovak-capable relative age string (concept: 'pred 3 min')."""
    if type(ts) not in (int, float):
        return "čas neznámy"
    now = time.time() if now is None else float(now)
    delta = max(0, int(now - float(ts)))
    if delta < 60:
        return f"{prefix} {delta} s"
    if delta < 3600:
        return f"{prefix} {delta // 60} min"
    if delta < 86400:
        return f"{prefix} {delta // 3600} h"
    return f"{prefix} {delta // 86400} d"


def jarvis_activity_sk(item: dict[str, Any]) -> dict[str, str]:
    """Slovak UI copy for JARVIS activity strip — evidence-bound, never fake success."""
    rem = remediation_state(item)
    tags = visibility_tags(item)
    r = _resolver(item)
    detail = sanitize_text(r.get("detail") or "", max_len=240)
    # Exact admission rejection wins over monitoring_only tagging.
    if rem == "admission_blocked":
        return {
            "mode": "admission_blocked",
            "headline": "Obnova zablokovaná – chýba predpoklad",
            "detail": detail or "Presný rejection je v evidencii; čakám na prerekvizity alebo eskaláciu.",
        }
    if rem == "no_remediation_adapter":
        return {
            "mode": "no_adapter",
            "headline": "Bez remediation adaptera",
            "detail": detail or "No enrolled repair/verification adapter; operator required.",
        }
    if rem == "monitoring_only" or "monitoring_only" in tags:
        if rem not in (
            "in_resolution",
            "no_remediation_adapter",
            "failed_remediation",
            "excluded_from_auto_remediation",
            "repaired",
            "admission_blocked",
        ):
            return {
                "mode": "monitoring_only",
                "headline": "Monitorovanie – bez zásahu",
                "detail": detail or "Žiadny enrolled repair zásah nie je autorizovaný.",
            }
    if rem == "excluded_from_auto_remediation":
        return {
            "mode": "excluded",
            "headline": "Vylúčené z auto-remediácie",
            "detail": detail or "Alert je označený na manuálny review.",
        }
    if rem == "failed_remediation":
        return {
            "mode": "failed",
            "headline": "Remediácia zlyhala / eskalované",
            "detail": detail or "Vyžaduje operátora.",
        }
    if rem == "in_resolution":
        progress = remediation_step_progress(item)
        step = progress.get("step") or 1
        total = progress.get("total") or 5
        label = str(progress.get("label") or "diagnosing")
        label_sk = {
            "diagnosing": "Diagnostika",
            "planning": "Plánovanie",
            "resolving": "Oprava",
            "verifying": "Overenie",
            "detected": "Detekcia",
            "resolved": "Vyriešené",
        }.get(label, label)
        headline = "JARVIS analyzuje príčinu" if label in ("diagnosing", "detected") else f"JARVIS – {label_sk}"
        return {
            "mode": "analyzing",
            "headline": headline,
            "detail": detail or "Prebieha práca na incidente podľa enrolled dôkazov.",
            "progress_label": f"{label_sk} · {step}/{total} krokov",
        }
    if rem == "repaired":
        if independently_verified(item):
            return {
                "mode": "verified",
                "headline": "Automatická obnova nezávisle overená",
                "detail": detail or "Grafana resolve samotný nie je overením.",
            }
        return {
            "mode": "repaired_unverified",
            "headline": "Incident uzavretý – nezávislé overenie chýba",
            "detail": detail or "Nezávislé overenie nie je v evidencii.",
        }
    return {
        "mode": "pending",
        "headline": "JARVIS pripravuje odporúčanie.",
        "detail": detail or "Čaká sa na diagnostiku / dôkazy.",
    }


def is_active_incident(item: dict[str, Any]) -> bool:
    a = alert_state(item)
    rem = remediation_state(item)
    state = str(item.get("state") or "").lower()
    if state in ("test",):
        return False
    if a == "firing":
        return True
    if rem == "repaired" or a == "resolved" or state in ("resolved", "closed"):
        return False
    return True


def enrich_incident_center_item(item: dict[str, Any], *, now: float | None = None) -> dict[str, Any]:
    """Attach UX-19 projection fields onto an existing /incidents row (copy)."""
    if not isinstance(item, dict):
        return {"authority": "none", "invented_data": False}
    now = time.time() if now is None else float(now)
    out = dict(item)
    labels = _labels(item)
    event = item.get("event") if isinstance(item.get("event"), dict) else {}
    annotations = event.get("annotations") if isinstance(event.get("annotations"), dict) else {}
    out["alert_state"] = alert_state(item)
    out["remediation_state"] = remediation_state(item)
    # Surface exact admission rejection for Incident Center cards (no opaque stall).
    detail_raw = str((_resolver(item).get("detail") or ""))
    if out["remediation_state"] == "admission_blocked" or any(
        m in detail_raw.lower() for m in _ADMISSION_BLOCK_MARKERS
    ):
        out["admission_rejection"] = {
            "detail": sanitize_text(detail_raw, max_len=400),
            "blocked": True,
            "authority": "none",
            "invented_data": False,
        }
    else:
        out["admission_rejection"] = None
    out["visibility_tags"] = visibility_tags(item)
    out["severity"] = _severity(labels)
    out["site"] = _site(labels)
    out["source"] = "Grafana"
    started = None
    r = _resolver(item)
    for key in ("started", "last_received"):
        if type(r.get(key)) in (int, float):
            started = float(r[key])
            break
    if started is None and type(item.get("created")) in (int, float):
        started = float(item["created"])
    if started is None and type(item.get("updated")) in (int, float):
        started = float(item["updated"])
    out["age_seconds"] = max(0, int(now - started)) if started is not None else None
    out["age_label_sk"] = relative_age_sk(started, now=now, prefix="pred")
    if out["alert_state"] == "resolved" or out["remediation_state"] == "repaired":
        ended = item.get("updated") if type(item.get("updated")) in (int, float) else started
        out["resolved_age_label_sk"] = relative_age_sk(ended, now=now, prefix="vyriešené pred")
    out["progress"] = remediation_step_progress(item)
    out["jarvis_activity"] = jarvis_activity_sk(item)
    out["independently_verified"] = independently_verified(item)
    out["title"] = sanitize_text(
        labels.get("alertname") or item.get("summary") or item.get("id") or "Incident",
        max_len=200,
    )
    out["safe_labels"] = sanitize_mapping(labels)
    out["safe_annotations"] = sanitize_mapping(annotations)
    out["authority"] = "none"
    out["invented_data"] = False
    return out


def summarize_incident_center(rows: list[dict[str, Any]] | None, *, now: float | None = None) -> dict[str, Any]:
    """Summary counts matching locked concept: Active / In resolution / Resolved today."""
    now = time.time() if now is None else float(now)
    day_start = now - (now % 86400)
    active = 0
    in_resolution = 0
    resolved_today = 0
    enriched: list[dict[str, Any]] = []
    if not isinstance(rows, list):
        return {
            "active": None,
            "in_resolution": None,
            "resolved_today": None,
            "items": [],
            "authority": "none",
            "invented_data": False,
            "evidence": "unavailable",
            "ok": False,
        }
    for row in rows:
        if not isinstance(row, dict):
            continue
        if str(row.get("state") or "").lower() == "test":
            continue
        item = enrich_incident_center_item(row, now=now)
        enriched.append(item)
        if is_active_incident(item):
            active += 1
        if item["remediation_state"] == "in_resolution":
            in_resolution += 1
        updated = row.get("updated") if type(row.get("updated")) in (int, float) else None
        if updated is None and type(_resolver(row).get("last_received")) in (int, float):
            updated = float(_resolver(row)["last_received"])
        resolvedish = (
            item["remediation_state"] == "repaired"
            or item["alert_state"] == "resolved"
            or str(row.get("state") or "").lower() in ("resolved", "closed")
        )
        if resolvedish and updated is not None and float(updated) >= day_start:
            resolved_today += 1
    return {
        "active": active,
        "in_resolution": in_resolution,
        "resolved_today": resolved_today,
        "items": enriched,
        "authority": "none",
        "invented_data": False,
        "evidence": "incidents_list",
        "ok": True,
        "day_boundary": "utc",
        "labels_sk": {
            "active": "Aktívne",
            "in_resolution": "V riešení",
            "resolved_today": "Vyriešené dnes",
        },
    }
