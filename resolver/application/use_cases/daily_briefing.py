"""FR-12 — daily infrastructure briefing from existing evidence packs.

BUG-FR-008: overnight windows are timezone-aware (Europe/Bratislava) including DST.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone, tzinfo
from typing import Any

from resolver.application.use_cases.control_plane_brief import control_plane_brief
from resolver.application.use_cases.incident_explanations import explain_incidents
from resolver.application.use_cases.wan_policy_brief import wan_policy_brief

DEFAULT_TZ = "Europe/Bratislava"


class _EuropeBratislavaFallback(tzinfo):
    """EU DST rules for Europe/Bratislava when system/zoneinfo tzdata is absent.

    Uses local wall-clock transitions (no recursive utcoffset calls):
    last Sunday of March 02:00 → CEST; last Sunday of October 03:00 → CET.
    """

    def utcoffset(self, dt: datetime | None) -> timedelta:
        if dt is None:
            return timedelta(hours=1)
        return timedelta(hours=2) if self._is_dst(dt) else timedelta(hours=1)

    def dst(self, dt: datetime | None) -> timedelta:
        if dt is None:
            return timedelta(0)
        return timedelta(hours=1) if self._is_dst(dt) else timedelta(0)

    def tzname(self, dt: datetime | None) -> str:
        return "CEST" if self.dst(dt) else "CET"

    @staticmethod
    def _last_sunday(year: int, month: int) -> datetime:
        day = 31
        while day >= 1:
            candidate = datetime(year, month, day)
            if candidate.weekday() == 6:
                return candidate
            day -= 1
        raise ValueError("no_sunday")

    def _is_dst(self, dt: datetime) -> bool:
        wall = dt.replace(tzinfo=None)
        start = self._last_sunday(wall.year, 3).replace(hour=2, minute=0, second=0, microsecond=0)
        end = self._last_sunday(wall.year, 10).replace(hour=3, minute=0, second=0, microsecond=0)
        return start <= wall < end


def resolve_timezone(tz_name: str = DEFAULT_TZ) -> tzinfo:
    try:
        from zoneinfo import ZoneInfo

        return ZoneInfo(tz_name)
    except Exception:
        if tz_name in (DEFAULT_TZ, "Europe/Bratislava", "CET", "CEST"):
            return _EuropeBratislavaFallback()
        raise


def overnight_window(
    *,
    now: float | None = None,
    tz_name: str = DEFAULT_TZ,
    start_hour: int = 18,
    end_hour: int = 8,
) -> dict[str, Any]:
    """Return the local overnight window ending at today's `end_hour`.

    Example (Europe/Bratislava): yesterday 18:00 → today 08:00, DST-safe.
    Before end_hour the same window is still "current overnight".
    """
    if not (0 <= start_hour <= 23 and 0 <= end_hour <= 23 and start_hour != end_hour):
        raise ValueError("invalid_overnight_hours")
    tz = resolve_timezone(tz_name)
    if now is None:
        local_now = datetime.now(tz)
    else:
        local_now = datetime.fromtimestamp(now, tz=timezone.utc).astimezone(tz)

    end_local = local_now.replace(hour=end_hour, minute=0, second=0, microsecond=0)
    if local_now < end_local:
        # Before end_hour: overnight still ending at today's end_hour.
        pass
    # After end_hour: last completed overnight ended at today's end_hour.
    start_local = (end_local - timedelta(days=1)).replace(
        hour=start_hour, minute=0, second=0, microsecond=0
    )
    return {
        "timezone": tz_name,
        "start_local": start_local.isoformat(),
        "end_local": end_local.isoformat(),
        "start_unix": start_local.timestamp(),
        "end_unix": end_local.timestamp(),
        "dst_active_start": bool(start_local.dst()),
        "dst_active_end": bool(end_local.dst()),
    }


def _in_window(ts: float | None, window: dict[str, Any]) -> bool:
    if type(ts) not in (int, float):
        return False
    return window["start_unix"] <= float(ts) <= window["end_unix"]


def _incident_timestamp(incident: dict[str, Any]) -> float | None:
    for key in ("observed", "created", "updated", "started", "opened_at"):
        value = incident.get(key)
        if type(value) in (int, float):
            return float(value)
    event = incident.get("event")
    if isinstance(event, dict):
        for key in ("startsAt", "updated", "observed"):
            value = event.get(key)
            if type(value) in (int, float):
                return float(value)
            if isinstance(value, str):
                try:
                    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
                except ValueError:
                    continue
    return None


def daily_infrastructure_briefing(
    *,
    incidents: list | None = None,
    wan: dict | list | None = None,
    ready: dict | None = None,
    resolver: dict | None = None,
    platform: dict | None = None,
    question: str = "What happened overnight?",
    now: float | None = None,
    tz_name: str = DEFAULT_TZ,
    wan_enrollment: list | None = None,
    multiwan_snapshot: dict | None = None,
    repairs: list | None = None,
) -> dict[str, Any]:
    window = overnight_window(now=now, tz_name=tz_name)
    all_incidents = [i for i in (incidents or []) if isinstance(i, dict)]
    overnight_incidents = []
    unresolved = []
    for incident in all_incidents:
        state = str(incident.get("state") or "").lower()
        if state not in ("resolved", "test", "closed"):
            unresolved.append(incident)
        ts = _incident_timestamp(incident)
        if ts is None or _in_window(ts, window):
            # Missing timestamps stay in overnight candidate set as unknown timing.
            overnight_incidents.append(incident)

    incident_block = explain_incidents(overnight_incidents)
    # Shared packs for JI-* / RCA consumers — same overnight incident evidence.
    evidence_packs = None
    try:
        build_packs = globals().get("build_incident_evidence_packs")
        if not callable(build_packs):
            import importlib

            build_packs = getattr(
                importlib.import_module("resolver.incident_evidence_pack"),
                "build_incident_evidence_packs",
            )

        evidence_packs = build_packs(
            overnight_incidents, now=window.get("end_unix") or now
        )
    except Exception:
        evidence_packs = None
    wan_block = wan_policy_brief(
        probes=wan,
        enrollment=wan_enrollment,
        multiwan_snapshot=multiwan_snapshot,
    )
    control_block = control_plane_brief(
        ready=ready,
        resolver=resolver,
        platform=platform,
        allow_caller_platform=True,
    )

    completed_repairs: list[dict[str, Any]] = []
    for repair in repairs or []:
        if not isinstance(repair, dict):
            continue
        outcome = str(repair.get("outcome") or repair.get("status") or "").lower()
        ts = repair.get("observed") or repair.get("completed") or repair.get("created")
        if outcome in ("verified", "verified_repair", "resolved", "success") and (
            ts is None or _in_window(ts if type(ts) in (int, float) else None, window)
        ):
            completed_repairs.append(repair)

    lines = [
        f"Briefing: {question}",
        f"Window ({window['timezone']}): {window['start_local']} → {window['end_local']}",
        "Confirmed / hypothesis / unknown claims below are evidence-bound only.",
    ]
    if incident_block.get("ok"):
        lines.append(f"Overnight incidents explained: {incident_block.get('count', 0)}")
    else:
        lines.append(f"Incidents: {incident_block.get('reason', 'unavailable')}")
    lines.append(f"Unresolved problems (open): {len(unresolved)}")
    lines.append(f"Completed repairs in window: {len(completed_repairs)}")
    if wan_block.get("active_wan"):
        lines.append(f"Active WAN: {wan_block['active_wan']}")
    else:
        lines.append("Active WAN: unknown")

    structured = {
        "overnight": {
            "incident_count": len(overnight_incidents),
            "unresolved_count": len(unresolved),
            "completed_repair_count": len(completed_repairs),
            "window": window,
        },
        "wan": {
            "active_wan": wan_block.get("active_wan"),
            "preferred_wan": wan_block.get("preferred_wan"),
            "failover_wan": wan_block.get("failover_wan"),
            "overwrites_multiwan_v10": False,
            "feature": "JI-06",
        },
        "control_plane": {
            "ok": control_block.get("ok"),
            "claim_count": len(control_block.get("claims") or [])
            if isinstance(control_block, dict)
            else 0,
        },
        "evidence": {
            "pack_count": (evidence_packs or {}).get("count")
            if isinstance(evidence_packs, dict)
            else 0,
            "contract": "ux19_ji_shared_v1",
            "parallel_db": False,
        },
    }

    return {
        "ok": True,
        "feature": "JI-14",
        "question": question,
        "answer": "\n".join(lines),
        "structured": structured,
        "window": window,
        "incidents": incident_block,
        "overnight_incident_count": len(overnight_incidents),
        "evidence_packs": evidence_packs,
        "ji_contract": "ux19_ji_shared_v1",
        "unresolved_problems": [
            {
                "id": i.get("id"),
                "state": i.get("state"),
                "summary": (i.get("event") or {}).get("labels", {}).get("alertname")
                if isinstance(i.get("event"), dict)
                else i.get("summary"),
            }
            for i in unresolved[:50]
        ],
        "completed_repairs": completed_repairs[:50],
        "wan": wan_block,
        "control_plane": control_block,
        "authority": "none",
        "invented_data": False,
        "requires_safety_validation": True,
        "physical_writes": False,
        "execution_authorization": False,
        "timezone": tz_name,
    }


def _call_panel(module: str, name: str, *args, **kwargs):
    fn = globals().get(name)
    if not callable(fn):
        try:
            import importlib

            fn = getattr(importlib.import_module(module), name)
        except Exception:
            return None
    try:
        return fn(*args, **kwargs)
    except Exception:
        return None


def _feature_run(feature_id: str, *, ran: bool, detail: str | None = None) -> dict[str, Any]:
    row = _call_panel(
        "resolver.domain.contracts.capability",
        "feature_run_record",
        feature_id,
        ran=ran,
        unavailable=not ran,
        authority="none",
        evidence_class="observed" if ran else "unavailable",
        detail=detail,
    )
    if isinstance(row, dict):
        return row
    return {
        "id": feature_id,
        "ran": bool(ran),
        "unavailable": not bool(ran),
        "authority": "none",
        "evidence_class": "observed" if ran else "unavailable",
        **({"detail": detail} if detail else {}),
    }


def _apply_stamp(payload: dict[str, Any], runs: list[dict[str, Any]]) -> dict[str, Any]:
    stamped = _call_panel(
        "resolver.domain.contracts.capability",
        "apply_capability_stamp",
        payload,
        runs,
    )
    if isinstance(stamped, dict):
        return stamped
    payload["features_extended"] = [r["id"] for r in runs if r.get("ran") is True]
    payload["feature_runs"] = runs
    return payload


def _panel_ran(panel: Any) -> bool:
    result = _call_panel("resolver.domain.contracts.capability", "panel_ran", panel)
    if isinstance(result, bool):
        return result
    if not isinstance(panel, dict):
        return False
    status = str(panel.get("status") or "").strip().lower()
    return status not in {"unavailable", "missing", "not_run", "skipped"} and panel.get("unavailable") is not True


def _load_security_posture(
    security_posture: dict | None = None,
    security_posture_path: str | None = None,
) -> dict[str, Any]:
    """AUD-R3-08: optional continuous-scan feed for daily briefing (advisory only)."""
    if isinstance(security_posture, dict):
        payload = security_posture
    else:
        import json
        import os
        from pathlib import Path

        candidates: list[str] = []
        if security_posture_path:
            candidates.append(security_posture_path)
        env = (os.environ.get("INFRAOPS_SECURITY_BRIEFING_FEED") or "").strip()
        if env:
            candidates.append(env)
        candidates.extend(
            [
                "security-evidence/jarvis-daily-briefing-security.json",
                "deploy/continuous-security-latest.json",
            ]
        )
        payload = None
        for path in candidates:
            try:
                loaded = json.loads(Path(path).read_text(encoding="utf-8"))
            except Exception:
                continue
            if isinstance(loaded, dict):
                payload = loaded
                break
    if not isinstance(payload, dict):
        return {
            "feature": "AUD-R3-08",
            "status": "unavailable",
            "actionable_count": 0,
            "auto_merge": False,
            "auto_deploy": False,
            "waived_critical_high": False,
            "authority": "none",
            "invented_data": False,
        }
    return {
        "feature": "AUD-R3-08",
        "status": "present",
        "headline": payload.get("headline"),
        "actionable_count": payload.get("actionable_count") or 0,
        "actionable": payload.get("actionable") or [],
        "production_image_id": payload.get("production_image_id"),
        "production_severity_counts": payload.get("production_severity_counts"),
        "staging_severity_counts": payload.get("staging_severity_counts"),
        "failed_or_missing_lanes": payload.get("failed_or_missing_lanes") or [],
        "generated_at": payload.get("generated_at"),
        "auto_merge": False,
        "auto_deploy": False,
        "waived_critical_high": False,
        "authority": "none",
        "invented_data": False,
        "note": payload.get("note")
        or "Continuous security feed; never authorizes merge/deploy.",
    }


def _extend_briefing_panels(
    brief: dict[str, Any],
    *,
    database: str | None = None,
    capacity: dict | None = None,
    twin: dict | None = None,
    recommendations: dict | None = None,
    security_posture: dict | None = None,
    security_posture_path: str | None = None,
) -> dict[str, Any]:
    """Attach JI-04/05/09/10 + AUD-R3-08 security panels onto JI-14 briefing."""
    structured = brief.setdefault("structured", {})
    packs = brief.get("evidence_packs") if isinstance(brief.get("evidence_packs"), dict) else None

    # JI-04 RCA slim views from shared packs.
    rca_rows = []
    if packs:
        for pack in packs.get("packs") or []:
            if not isinstance(pack, dict):
                continue
            slim = _call_panel(
                "resolver.incident_evidence_pack", "evidence_pack_for_rca_context", pack
            )
            if isinstance(slim, dict):
                rca_rows.append(slim)
    structured["rca"] = {
        "feature": "JI-04",
        "count": len(rca_rows),
        "items": rca_rows[:25],
        "grafana_resolved_is_not_verification": True,
        "authority": "none",
    }

    # JI-05 predictive / capacity — evidence-gated; never invent confidence.
    if capacity is None and database:
        capacity = _call_panel(
            "resolver.application.use_cases.capacity_predictions",
            "capacity_predictions_report",
            database,
        )
    if isinstance(capacity, dict):
        structured["predictive"] = {
            "feature": "JI-05",
            "enabled": capacity.get("enabled"),
            "forecasts": capacity.get("forecasts") or [],
            "stale_count": capacity.get("stale_count"),
            "invented_data": False,
            "authority": "none",
        }
    else:
        structured["predictive"] = {
            "feature": "JI-05",
            "status": "unavailable",
            "forecasts": [],
            "invented_data": False,
            "authority": "none",
        }

    # JI-10 twin blast-radius briefing (existing twin_brief).
    if twin is None and database:
        twin = _call_panel(
            "resolver.application.use_cases.digital_twin_brief",
            "twin_brief",
            database=database,
        )
    if isinstance(twin, dict):
        structured["twin"] = {
            "feature": "JI-10",
            "ok": twin.get("ok"),
            "claims": twin.get("claims") or [],
            "physical_writes": False,
            "authority": "none",
        }
    else:
        structured["twin"] = {
            "feature": "JI-10",
            "status": "unavailable",
            "claims": [],
            "authority": "none",
        }

    # JI-09 personalized recommendations — never execution authorization.
    if recommendations is None and database:
        recommendations = _call_panel(
            "resolver.personalized_awareness",
            "personalized_awareness_snapshot",
            database,
        )
    if isinstance(recommendations, dict):
        structured["recommendations"] = {
            "feature": "JI-09",
            "confirmed": recommendations.get("confirmed") or [],
            "planned": recommendations.get("planned") or [],
            "execution_authorization": False,
            "authority": "none",
        }
    else:
        structured["recommendations"] = {
            "feature": "JI-09",
            "status": "unavailable",
            "execution_authorization": False,
            "authority": "none",
        }

    structured["security_posture"] = _load_security_posture(
        security_posture=security_posture,
        security_posture_path=security_posture_path,
    )

    wan_panel = structured.get("wan") if isinstance(structured.get("wan"), dict) else None
    # JI-04 ran only when at least one RCA slim row was produced from packs.
    rca = structured.get("rca") if isinstance(structured.get("rca"), dict) else {}
    pack_rows = (packs.get("packs") if isinstance(packs, dict) else None) or []
    ji04_ran = int(rca.get("count") or 0) > 0 and len(pack_rows) > 0
    ji05_ran = _panel_ran(structured.get("predictive"))
    ji06_ran = isinstance(wan_panel, dict) and wan_panel.get("feature") == "JI-06"
    ji09_ran = _panel_ran(structured.get("recommendations"))
    ji10_ran = _panel_ran(structured.get("twin"))
    sec = structured.get("security_posture") if isinstance(structured.get("security_posture"), dict) else {}
    aud_ran = _panel_ran(sec) and str(sec.get("status") or "") == "present"

    brief["parallel_authorities"] = False
    return _apply_stamp(
        brief,
        [
            _feature_run("JI-04", ran=ji04_ran, detail="evidence_pack_for_rca_context"),
            _feature_run("JI-05", ran=ji05_ran, detail="capacity_predictions_report"),
            _feature_run("JI-06", ran=ji06_ran, detail="wan_policy_brief"),
            _feature_run("JI-09", ran=ji09_ran, detail="personalized_awareness_snapshot"),
            _feature_run("JI-10", ran=ji10_ran, detail="twin_brief"),
            _feature_run("AUD-R3-08", ran=aud_ran, detail="continuous_security_feed"),
        ],
    )


def homepage_daily_brief(
    *,
    incidents: list | None = None,
    wan: dict | list | None = None,
    ready: dict | None = None,
    resolver: dict | None = None,
    platform: dict | None = None,
    now: float | None = None,
    tz_name: str = DEFAULT_TZ,
    wan_enrollment: list | None = None,
    multiwan_snapshot: dict | None = None,
    repairs: list | None = None,
    database: str | None = None,
    capacity: dict | None = None,
    twin: dict | None = None,
    recommendations: dict | None = None,
    security_posture: dict | None = None,
    security_posture_path: str | None = None,
) -> dict[str, Any]:
    """JI-14 homepage-facing structured daily briefing (API only; no UI edits)."""
    brief = daily_infrastructure_briefing(
        incidents=incidents,
        wan=wan,
        ready=ready,
        resolver=resolver,
        platform=platform,
        question="Homepage daily infrastructure briefing",
        now=now,
        tz_name=tz_name,
        wan_enrollment=wan_enrollment,
        multiwan_snapshot=multiwan_snapshot,
        repairs=repairs,
    )
    brief = _extend_briefing_panels(
        brief,
        database=database,
        capacity=capacity,
        twin=twin,
        recommendations=recommendations,
        security_posture=security_posture,
        security_posture_path=security_posture_path,
    )
    brief["consumer"] = "homepage"
    brief["feature"] = "JI-14"
    brief["ui_owned_by"] = "pic_ux19"
    brief["note"] = (
        "Structured daily briefing for homepage consumption. "
        "Distinct from UX-19 /homepage-incident-brief; shares ux19_ji_shared_v1 packs."
    )
    return brief
