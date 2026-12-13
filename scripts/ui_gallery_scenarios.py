#!/usr/bin/env python3
"""Labeled SYNTHETIC gallery scenarios for RC-05 populated captures (UX-FIX-10/20).

Not production telemetry. Grafana unavailable must never imply healthy infrastructure.

Shared by:
  - scripts/capture_pic_fix20_gallery.py → store media/pic-ux-fix-20-gallery (PIC-owned)
  - scripts/capture_ui_acceptance_gallery.py → GHA artifact pr19-ui-acceptance-gallery/populated/

Do not conflate those output paths. RC-05 stays REOPENED.
"""
from __future__ import annotations

import copy
from typing import Any

# GHA acceptance populated lane viewports (artifact keys).
POPULATED_VIEWPORTS = {
    "phone390": {"width": 390, "height": 844, "is_mobile": True, "has_touch": True},
    "tablet768": {"width": 768, "height": 1024, "is_mobile": True, "has_touch": True},
    "ipadLand1024": {"width": 1024, "height": 768, "is_mobile": True, "has_touch": True},
    "desktop1440": {"width": 1440, "height": 900, "is_mobile": False, "has_touch": False},
    "ultrawide1920": {"width": 1920, "height": 1080, "is_mobile": False, "has_touch": False},
}

# PIC UX-FIX-20 operator matrix viewports (store media/pic-ux-fix-20-gallery keys).
FIX20_VIEWPORTS = {
    "iphone": {"width": 390, "height": 844, "is_mobile": True, "has_touch": True},
    "ipad-portrait": {"width": 768, "height": 1024, "is_mobile": True, "has_touch": True},
    "ipad-landscape": {"width": 1024, "height": 768, "is_mobile": True, "has_touch": True},
    "desktop1440": {"width": 1440, "height": 900, "is_mobile": False, "has_touch": False},
    "desktop1920": {"width": 1920, "height": 1080, "is_mobile": False, "has_touch": False},
}

# Pages that matter for locked PIC direction + FIX-10/20 states.
POPULATED_ROUTES = ("home", "incidents", "jarvis", "topology", "infrastructure")
FIX20_ROUTES = ("home", "incidents", "jarvis", "infrastructure")

# Forbidden when Grafana / evidence is unavailable (must not fake healthy).
HEALTHY_FALSE_POSITIVES = (
    "všetko pod kontrolou",
    "everything under control",
    "99.98%",
    "42/42",
    "availability: 100",
)

# Operator FIX-20 state names → fixture implementations.
SCENARIO_ALIASES = {
    "critical": "active",
    "recovering": "remediating",
}

# Operator-facing FIX-20 state matrix (PIC store gallery + GHA matrix folders).
FIX20_SCENARIO_NAMES = (
    "healthy",
    "degraded",
    "critical",
    "recovering",
    "verified",
)

# Extra honesty / surface scenarios for GHA acceptance artifact only.
HONESTY_SCENARIO_NAMES = (
    "grafana_unavailable",
    "offline",
    "topology",
    "ai",
)

# GHA capture order: FIX-20 matrix first, then honesty extras.
SCENARIO_NAMES = FIX20_SCENARIO_NAMES + HONESTY_SCENARIO_NAMES


def _deep(base: dict[str, Any]) -> dict[str, Any]:
    return copy.deepcopy(base)


def resolve_scenario(name: str) -> str:
    """Map FIX-20 operator names to fixture implementations."""
    return SCENARIO_ALIASES.get(name, name)


def apply_scenario(base_fixtures: dict[str, Any], name: str) -> dict[str, Any]:
    """Return a deep-copied fixture map for a named populated gallery scenario."""
    folder = name
    impl = resolve_scenario(name)
    fx = _deep(base_fixtures)
    label = f"SYNTHETIC gallery scenario={folder} — not live / not production"
    name = impl

    if name == "healthy":
        fx["/incidents"] = []
        fx["/homepage-incident-brief"] = {
            "banner": {
                "tone": "healthy",
                "headline_sk": "Všetko pod kontrolou",
                "detail_sk": "Žiadny kritický incident · " + label,
            },
            "briefing": {
                "headline_sk": "Kľudná noc.",
                "detail_sk": "Žiadne otvorené incidenty v okne. " + label,
                "evidence": "empty_active",
            },
            "summary": {"active": 0, "in_resolution": 0, "resolved_today": 2},
            "grafana_health": {
                "status": "ok",
                "note_sk": "Grafana OK — nie je to stav infraštruktúry.",
                "infra_implication": "unknown_not_healthy",
            },
            "authority": "none",
            "invented_data": False,
            "synthetic_label": label,
        }
        fx["/incident-center"] = {
            "ok": True,
            "summary": {
                "active": 0,
                "in_resolution": 0,
                "resolved_today": 2,
                "labels_sk": {
                    "active": "Aktívne",
                    "in_resolution": "V riešení",
                    "resolved_today": "Vyriešené dnes",
                },
            },
            "active_incidents": [],
            "recently_resolved": [
                {
                    "id": "inc-resolved-1",
                    "title": "Cloudflare Tunnel degraded",
                    "severity": "warning",
                    "alert_state": "resolved",
                    "remediation_state": "verified",
                    "site": "Bernolákovo",
                    "independently_verified": True,
                    "visibility_tags": ["resolved"],
                }
            ],
            "invented_data": False,
            "authority": "none",
            "synthetic_label": label,
        }
        fx["/daily-briefing"] = {
            **fx.get("/daily-briefing", {}),
            "headline_sk": "Pokojný briefing",
            "answer": "Unresolved: 0 · Completed repairs: 2\n" + label,
            "structured": {
                "overnight": {
                    "incident_count": 0,
                    "unresolved_count": 0,
                    "completed_repair_count": 2,
                },
                "wan": {"active_wan": "starlink", "overwrites_multiwan_v10": False},
                "evidence": {
                    "pack_count": 1,
                    "contract": "ux19_ji_shared_v1",
                    "parallel_db": False,
                },
            },
            "synthetic_label": label,
        }
        return fx

    if name == "active":
        # Critical firing — populated Incident Center (UX-FIX-05).
        fx["/homepage-incident-brief"] = {
            "banner": {
                "tone": "critical",
                "headline_sk": "Kritický incident aktívny",
                "detail_sk": "1 kritických · Technitium DNS unavailable · " + label,
            },
            "briefing": {
                "headline_sk": "Aktívne incidenty v Incident Center.",
                "detail_sk": "Technitium DNS unavailable · Grafana firing.",
                "evidence": "active_incidents",
            },
            "summary": {"active": 3, "in_resolution": 1, "resolved_today": 8},
            "grafana_health": {
                "status": "ok",
                "note_sk": "Grafana platform health ≠ infrastructure health.",
                "infra_implication": "unknown_not_healthy",
            },
            "authority": "none",
            "invented_data": False,
            "synthetic_label": label,
        }
        fx["/incident-center"] = {
            "ok": True,
            "summary": {
                "active": 3,
                "in_resolution": 1,
                "resolved_today": 8,
                "labels_sk": {
                    "active": "Aktívne",
                    "in_resolution": "V riešení",
                    "resolved_today": "Vyriešené dnes",
                },
            },
            "active_incidents": [
                {
                    "id": "inc-dns",
                    "title": "Technitium DNS unavailable",
                    "severity": "critical",
                    "alert_state": "firing",
                    "remediation_state": "diagnosing",
                    "site": "Bernolákovo",
                    "source": "Grafana",
                    "jarvis_activity": {
                        "mode": "analyzing",
                        "detail_sk": "JARVIS analyzuje príčinu — DNS + sieť.",
                        "progress": 0.4,
                        "steps_label": "Diagnostika · 2/5 krokov",
                    },
                    "visibility_tags": ["firing", "critical"],
                    "safe_labels": {"alertname": "Technitium DNS unavailable"},
                    "independently_verified": False,
                },
                {
                    "id": "inc-starlink",
                    "title": "Starlink high latency",
                    "severity": "warning",
                    "alert_state": "firing",
                    "remediation_state": "monitoring",
                    "site": "Bernolákovo",
                    "source": "Grafana",
                    "jarvis_activity": {
                        "mode": "monitoring",
                        "detail_sk": "Monitorovanie – bez zásahu",
                        "progress": 0.1,
                        "steps_label": "Monitoring",
                    },
                    "visibility_tags": ["firing"],
                    "independently_verified": False,
                },
                {
                    "id": "inc-qnap",
                    "title": "QNAP storage warning",
                    "severity": "warning",
                    "alert_state": "firing",
                    "remediation_state": "recommending",
                    "site": "Malachov",
                    "source": "Grafana",
                    "jarvis_activity": {
                        "mode": "recommending",
                        "detail_sk": "JARVIS pripravuje odporúčanie.",
                        "progress": 0.25,
                        "steps_label": "Odporúčanie",
                    },
                    "visibility_tags": ["firing"],
                    "independently_verified": False,
                },
            ],
            "recently_resolved": [],
            "invented_data": False,
            "authority": "none",
            "synthetic_label": label,
        }
        return fx

    if name == "remediating":
        fx["/homepage-incident-brief"]["banner"] = {
            "tone": "warn",
            "headline_sk": "Remediácia prebieha",
            "detail_sk": "1 v riešení · " + label,
        }
        fx["/homepage-incident-brief"]["summary"] = {
            "active": 1,
            "in_resolution": 1,
            "resolved_today": 3,
        }
        fx["/homepage-incident-brief"]["synthetic_label"] = label
        fx["/incident-center"] = {
            "ok": True,
            "summary": {
                "active": 1,
                "in_resolution": 1,
                "resolved_today": 3,
                "labels_sk": {
                    "active": "Aktívne",
                    "in_resolution": "V riešení",
                    "resolved_today": "Vyriešené dnes",
                },
            },
            "active_incidents": [
                {
                    "id": "inc-rem",
                    "title": "Technitium DNS unavailable",
                    "severity": "critical",
                    "alert_state": "firing",
                    "remediation_state": "in_resolution",
                    "site": "Bernolákovo",
                    "jarvis_activity": {
                        "mode": "remediating",
                        "detail_sk": "Obnova DNS služby — krok 3/5.",
                        "progress": 0.6,
                        "steps_label": "Remediácia · 3/5 krokov",
                    },
                    "visibility_tags": ["firing", "remediating"],
                    "independently_verified": False,
                }
            ],
            "recently_resolved": [],
            "invented_data": False,
            "authority": "none",
            "synthetic_label": label,
        }
        return fx

    if name == "verified":
        fx["/homepage-incident-brief"] = {
            "banner": {
                "tone": "healthy",
                "headline_sk": "Oprava overená",
                "detail_sk": "Independent verification OK · " + label,
            },
            "briefing": {
                "headline_sk": "Nedávno vyriešené.",
                "detail_sk": "Cloudflare Tunnel — automatická obnova overená.",
                "evidence": "independently_verified",
            },
            "summary": {"active": 0, "in_resolution": 0, "resolved_today": 1},
            "grafana_health": {
                "status": "ok",
                "note_sk": "Grafana OK — nie je to stav infraštruktúry.",
                "infra_implication": "unknown_not_healthy",
            },
            "authority": "none",
            "invented_data": False,
            "synthetic_label": label,
        }
        fx["/incident-center"] = {
            "ok": True,
            "summary": {
                "active": 0,
                "in_resolution": 0,
                "resolved_today": 1,
                "labels_sk": {
                    "active": "Aktívne",
                    "in_resolution": "V riešení",
                    "resolved_today": "Vyriešené dnes",
                },
            },
            "active_incidents": [],
            "recently_resolved": [
                {
                    "id": "inc-cf",
                    "title": "Cloudflare Tunnel degraded",
                    "severity": "warning",
                    "alert_state": "resolved",
                    "remediation_state": "verified",
                    "site": "Bernolákovo",
                    "source": "Grafana",
                    "independently_verified": True,
                    "visibility_tags": ["resolved", "verified"],
                    "jarvis_activity": {
                        "mode": "verified",
                        "detail_sk": "Automatická obnova nezávisle overená",
                        "progress": 1.0,
                        "steps_label": "Overené",
                    },
                }
            ],
            "invented_data": False,
            "authority": "none",
            "synthetic_label": label,
        }
        return fx

    if name == "degraded":
        fx["/health"] = {"status": "degraded", "version": "2.38", "synthetic_label": label}
        fx["/homepage-incident-brief"] = {
            "banner": {
                "tone": "warn",
                "headline_sk": "Pozor — degradácia",
                "detail_sk": "WAN / služba degradovaná · " + label,
            },
            "briefing": {
                "headline_sk": "Degraded evidence.",
                "detail_sk": "Starlink latency elevated.",
                "evidence": "degraded",
            },
            "summary": {"active": 1, "in_resolution": 0, "resolved_today": 0},
            "grafana_health": {
                "status": "ok",
                "note_sk": "Grafana OK — infra môže byť degradovaná.",
                "infra_implication": "unknown_not_healthy",
            },
            "authority": "none",
            "invented_data": False,
            "synthetic_label": label,
        }
        fx["/wan-health"] = {
            "probes": [{"name": "starlink", "ok": False, "latency_ms": 812}],
            "synthetic_label": label,
        }
        return fx

    if name == "grafana_unavailable":
        # Align with tip GRAFANA_UNAVAILABLE (UX-FIX-05/09): unavailable ≠ healthy zeros.
        note = "Nedostupný Grafana ≠ zdravá infraštruktúra."
        fx["/grafana-incident-health"] = {
            "status": "integration_unavailable",
            "last_sync_status": "unavailable",
            "pending_batches": 0,
            "discrepancies": 0,
            "note_sk": note,
            "infra_implication": "unknown_not_healthy",
            "authority": "none",
            "invented_data": False,
            "synthetic_label": label,
        }
        fx["/homepage-incident-brief"] = {
            "banner": {
                "tone": "warn",
                "headline_sk": "Grafana viditeľnosť degradovaná",
                "detail_sk": note + " Nula ≠ all-clear. · " + label,
            },
            "briefing": {
                "headline_sk": "Briefing bez dôveryhodnej Grafana viditeľnosti.",
                "detail_sk": "Neinterpretujem prázdny feed ako zdravú noc — " + label,
                "evidence": "grafana_visibility_degraded",
            },
            "summary": {
                "active": None,
                "in_resolution": None,
                "resolved_today": None,
                "counts_trusted": False,
                "alert_visibility": "integration_unavailable",
                "labels_sk": {
                    "active": "Aktívne",
                    "in_resolution": "V riešení",
                    "resolved_today": "Vyriešené dnes",
                },
            },
            "grafana_health": {
                "status": "integration_unavailable",
                "note_sk": note,
                "infra_implication": "unknown_not_healthy",
            },
            "alert_visibility": {
                "status": "integration_unavailable",
                "counts_trusted": False,
                "zero_alerts_means_healthy": False,
            },
            "zero_alerts_assumed": False,
            "grafana_unavailable_means_healthy": False,
            "authority": "none",
            "invented_data": False,
            "synthetic_label": label,
        }
        fx["/incident-center"] = {
            "ok": True,
            "summary": {
                "active": None,
                "in_resolution": None,
                "resolved_today": None,
                "counts_trusted": False,
                "alert_visibility": "integration_unavailable",
                "labels_sk": {
                    "active": "Aktívne",
                    "in_resolution": "V riešení",
                    "resolved_today": "Vyriešené dnes",
                },
            },
            "active_incidents": [],
            "recently_resolved": [],
            "grafana_health": {
                "status": "integration_unavailable",
                "note_sk": note,
                "infra_implication": "unknown_not_healthy",
            },
            "alert_visibility": {
                "status": "integration_unavailable",
                "counts_trusted": False,
                "zero_alerts_means_healthy": False,
            },
            "zero_alerts_assumed": False,
            "grafana_unavailable_means_healthy": False,
            "invented_data": False,
            "authority": "none",
            "synthetic_label": label,
        }
        fx["/incident-analytics"] = {
            "status": "insufficient_evidence",
            "mttr_seconds": None,
            "mttd_seconds": None,
            "mttr": {"status": "insufficient_evidence"},
            "mttd": {"status": "insufficient_evidence"},
            "counts": {
                "firing": None,
                "independently_verified": 0,
                "grafana_resolved_without_repair": 0,
            },
            "note_sk": "Grafana unavailable — analytics not invented from empty feed.",
            "authority": "none",
            "invented_data": False,
            "synthetic_label": label,
        }
        fx["/unified-infrastructure-context"] = {
            **fx.get("/unified-infrastructure-context", {}),
            "grafana_unavailable_means_healthy": False,
            "note_sk": note,
            "synthetic_label": label,
        }
        return fx

    if name == "offline":
        # Partial / empty backends — honest empty, not invented healthy.
        fx["/unified-infrastructure-context"] = {
            "ok": False,
            "feature": "JI-01",
            "required_sites": ["bernolakovo", "malachov"],
            "missing_sites": ["bernolakovo", "malachov"],
            "sites": [],
            "devices": [],
            "device_count": 0,
            "stale_device_count": 0,
            "grafana_unavailable_means_healthy": False,
            "authority": "none",
            "invented_data": False,
            "note_sk": "Site evidence unavailable · " + label,
            "synthetic_label": label,
        }
        fx["/daily-briefing"] = {
            "ok": False,
            "feature": "JI-14",
            "headline_sk": "Briefing nedostupný",
            "answer": "JI /daily-briefing unavailable — " + label,
            "authority": "none",
            "invented_data": False,
            "synthetic_label": label,
        }
        fx["/topology"] = {
            "nodes": [],
            "edges": [],
            "dependency_status": "unavailable",
            "wifi_clients": [],
            "synthetic_label": label,
        }
        return fx

    if name == "topology":
        # Keep default topology edges — verified relationships only in fixture.
        fx["/topology"]["synthetic_label"] = label
        fx["/topology"]["dependency_status"] = "observed"
        return fx

    if name == "ai":
        fx["/daily-briefing"] = {
            **fx.get("/daily-briefing", {}),
            "headline_sk": "Počas noci som vyriešil jeden problém.",
            "answer": (
                "DNS služba dočasne nedostupná; obnova overená. "
                "Preventívne: Wi-Fi klient so zhoršujúcim sa signálom.\n" + label
            ),
            "synthetic_label": label,
        }
        return fx

    raise KeyError(f"unknown gallery scenario: {name}")
