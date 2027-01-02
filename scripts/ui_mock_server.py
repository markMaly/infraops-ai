#!/usr/bin/env python3
"""Shared mock agent HTTP server for UI screenshots and Playwright E2E."""
from __future__ import annotations

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parents[1]
UI = ROOT / "ui"

# When set (e.g. populated gallery scenarios), GET handlers prefer this map.
ACTIVE_FIXTURES: dict | None = None

FIXTURES = {
    "/health": {"status": "ok", "version": "2.38"},
    "/auth/session": {
        "authenticated": True,
        "username": "admin",
        "csrf": "mock-csrf-token-for-ui-e2e",
    },
    "/health/inventory": {"devices": 14},
    "/device-operations": [{"id": "op-1", "status": "pending", "summary": "Approve DNS TTL change"}],
    "/incidents": [
        {
            "id": "inc-1",
            "state": "open",
            "event": {"labels": {"alertname": "WANLatencyHigh", "severity": "critical", "jira": "OPS-42"}},
            "resolver": {
                "phase": "resolving",
                "attempts": 1,
                "grafana": "pending",
                "generation": 3,
                "detail": "Planning multi-WAN fail-over verification.",
            },
            "resolver_journal": [{"step": "detected"}, {"step": "diagnosing"}],
            "root_cause_candidates": [{"id": "starlink", "score": 0.62}],
            "recurrence": {"occurrences": 2},
        }
    ],
    "/budget": {
        "monthly": 12.5,
        "daily": 1.2,
        "forecast": 18.0,
        "remaining": 37.5,
        "measured": 10.0,
        "reserved": 2.5,
        "model": "hybrid",
        "calls": 42,
        "timezone": "Europe/Bratislava",
        "settings": {
            "monthly": 50,
            "daily": 5,
            "incident": 2,
            "calls": 500,
            "attempts": 3,
            "interval": 15,
            "steps": 8,
            "reasoning_mode": 1,
            "eur_per_usd": 0.92,
            "prior_month_usd": 0,
            "prior_today_usd": 0,
        },
        "tokens": {},
        "days": {},
        "recent": [],
        "groups": {},
        "tariff": {},
        "weekly": {},
        "total": 12.5,
    },
    "/resolver": {
        "settings": {
            "ai_mode": "hybrid",
            "auto_mode": "safe",
            "emergency_stop": False,
            "analysis_model": "gpt-local",
            "resolution_model": "gpt-local",
            "verification_model": "gpt-local",
            "local_model": "qwen2.5:7b",
            "max_attempts": 3,
            "retry_seconds": 3600,
            "verify_seconds": 60,
            "deadline_seconds": 7200,
        },
        "models": ["gpt-local", "cloud-default"],
        "runbooks": [{"id": "alloy-start", "execution_status": "enrolled", "rollback_tested": True}],
        "workers": {"resolver": {"status": "ok", "age_seconds": 12, "consecutive_errors": 0}},
        "local_backend": {"status": "ok", "model": "qwen2.5:7b"},
    },
    "/ready": {
        "ready": True,
        "agent_version": "2.38",
        "available_version": "2.38",
        "release_sha": "df11bbaaeef407bd74aadb07c68f49fd725c6898",
        "unified_stop_active": False,
        "unresolved_claims": 0,
        "quarantined_claims": 0,
    },
    "/sessions": [{"id": "legacy", "title": "Default"}],
    "/history": [],
    "/integrations": {
        "schemas": {
            "ssh": {"help": "SSH private key stays server-side.", "fields": ["username", "private_key"]},
            "jira": {"help": "Create API token in Jira account settings.", "fields": ["email", "token", "project"]},
        },
        "profiles": [
            {
                "integration": "jira",
                "device": "ops",
                "connection": {"status": "ok", "checked_at": 1765540000},
            }
        ],
    },
    "/approvals": [{"id": "appr-1", "summary": "Approve DNS TTL change", "state": "pending"}],
    "/knowledge": [{"id": "kb-1", "title": "DNS recovery notes", "verified": True}],
    "/policy": {"chat_auto": False, "incident_auto": False},
    # Contract matches resolver.topology_graph: nodes are device-id strings, not site objects.
    # Site locality is NOT on /topology — UI must not invent sites from bare ids (UX-FIX-09).
    "/topology": {
        "nodes": ["ccr2004", "crs310", "starlink", "technitium"],
        "edges": [
            {"source": "ccr2004", "target": "crs310", "confidence": "reciprocal", "kind": "neighbor"},
            {
                "source": "ccr2004",
                "target": "starlink",
                "confidence": "single_sided",
                "kind": "mapping",
                "inferred": True,
            },
            {"source": "ccr2004", "target": "technitium", "kind": "enrolled_dependency"},
        ],
        "dependency_status": "observed",
        "wifi_clients": [],
        "authority": "none",
        "invented_data": False,
        "contract_note": "nodes are device ids (strings); site locality comes from JI-01 /unified-infrastructure-context or enrollment — not invented from node ids",
    },
    "/wan-health": [
        {
            "id": "starlink",
            "status": "ok",
            "reachable_probes": 3,
            "dns_success": True,
            "authority": "none",
        }
    ],
    "/recovery-readiness": [
        {
            "device": "qnap",
            "assessment": {"status": "metadata_only", "valid_exports": 1, "latest_age_hours": 6},
        }
    ],
    "/infrastructure-simulation": {
        "ok": True,
        "authority": "none",
        "physical_writes": False,
        "automatic_write": False,
        "invented_data": False,
    },
    "/ai-quality": {"score": 0.9},
    "/model-registry": {"feature": "JI-12.1", "models": [], "providers": [], "lifecycle": [], "authority": "none", "production_go": False},
    "/personal-automation": {"rules": []},
    "/platform-reliability": {"ok": True},
    "/hybrid-ai": {
        "selection": {"mode": "hybrid", "provider": "local"},
        "providers": {"local": {"available": True}, "cloud": {"available": True}},
        "gpu": {"available": False},
        "safety": {"execution_bypass": False},
    },
    "/capacity-predictions": {
        "enabled": True,
        "telemetry_gated": True,
        "api_success": True,
        "evidence_availability": "available",
        "stale_count": 0,
        "forecasts": [
            {
                "title": "QNAP volume growth",
                "resource": "qnap-volume1",
                "metric_type": "disk_pct",
                "observed_at": 1734070000.0,
                "source": "capacity_forecasts",
                "forecast": {"status": "projected_threshold"},
                "forecast_status": "projected_threshold",
                "freshness": "fresh",
                "confidence": 0.71,
                "evidence": "Observed free-space trend from enrolled telemetry",
            }
        ]
    },
    "/intelligent-discovery": {
        "catalog": {
            "schema": 1,
            "feature": "F2",
            "read_only_default": True,
            "auto_enroll": False,
            "physical_writes": False,
            "targets": [
                {"id": "mikrotik_ccr", "family": "MikroTik CCR", "category": "routing"},
                {"id": "starlink", "family": "Starlink", "category": "wan"},
                {"id": "fibaro", "family": "Fibaro", "category": "smarthome"},
                {"id": "hue", "family": "Philips Hue", "category": "smarthome"},
                {"id": "nuki", "family": "Nuki", "category": "smarthome"},
            ],
            "authority": "none",
            "invented_data": False,
        },
        "inventory": {
            "status": "observed",
            "assets": [
                {
                    "identity_key": "host:ccr2004-core",
                    "target_id": "mikrotik_ccr",
                    "hostname": "ccr2004-core",
                    "mac": "DC:2C:6E:AA:BB:CC",
                    "link_type": "wired",
                    "device_class": "network_infrastructure",
                    "confidence": 0.91,
                    "basis": "hostname+mac",
                    "dependencies": ["starlink"],
                    "status": "observed",
                },
                {
                    "identity_key": "host:starlink-dish",
                    "target_id": "starlink",
                    "hostname": "starlink-dish",
                    "mac": None,
                    "link_type": "wired",
                    "device_class": "network_infrastructure",
                    "confidence": 0.8,
                    "basis": "hostname",
                    "dependencies": [],
                    "status": "observed",
                },
                {
                    "identity_key": "host:fibaro-hc3",
                    "target_id": "fibaro",
                    "hostname": "fibaro-hc3",
                    "mac": None,
                    "link_type": "wired",
                    "device_class": "smart_home_controller",
                    "confidence": 0.74,
                    "basis": "hostname",
                    "dependencies": [],
                    "status": "observed",
                },
                {
                    "identity_key": "host:hue-bridge",
                    "target_id": "hue",
                    "hostname": "hue-bridge",
                    "mac": None,
                    "link_type": "wireless",
                    "device_class": "iot",
                    "confidence": 0.7,
                    "basis": "hostname",
                    "dependencies": [],
                    "status": "observed",
                },
            ],
            "read_only": True,
            "auto_enroll": False,
            "authority": "none",
            "invented_data": False,
        },
        "read_only": True,
        "authority": "none",
    },
    "/infrastructure-assistant": {
        "claim_kinds": ["confirmed", "hypothesis", "unknown"],
        "never": ["smart_home_actuation_without_policy"],
    },
    "/homepage-incident-brief": {
        "banner": {"tone": "critical", "headline_sk": "Kritický incident aktívny", "detail_sk": "1 kritických · Agent reachable; infrastructure unhealthy."},
        "briefing": {"headline_sk": "Aktívne incidenty v Incident Center.", "detail_sk": "WANLatencyHigh · Grafana firing. Remediácia oddelená.", "evidence": "active_incidents"},
        "summary": {
            "active": 1, "in_resolution": 1, "resolved_today": 0, "counts_trusted": True,
            "labels_sk": {"active": "Aktívne", "in_resolution": "V riešení", "resolved_today": "Vyriešené dnes"},
        },
        "grafana_health": {"status": "ok", "note_sk": "Grafana platform health ≠ infrastructure health.", "infra_implication": "unknown_not_healthy"},
        "alert_visibility": {"status": "ok", "counts_trusted": True, "zero_alerts_means_healthy": False},
        "grafana_unavailable_means_healthy": False,
        "authority": "none",
        "invented_data": False,
    },
    "/incident-center": {
        "ok": True,
        "summary": {
            "active": 1, "in_resolution": 1, "resolved_today": 0, "counts_trusted": True,
            "labels_sk": {"active": "Aktívne", "in_resolution": "V riešení", "resolved_today": "Vyriešené dnes"},
        },
        "active_incidents": [{
            "id": "inc-1", "title": "WANLatencyHigh", "severity": "critical", "alert_state": "firing",
            "remediation_state": "in_resolution", "site": "Bernolákovo",
            "jarvis_activity": {"mode": "diagnosing", "detail_sk": "Planning multi-WAN fail-over verification.", "progress": 0.4, "steps_label": "Diagnostika · 2/5 krokov"},
            "visibility_tags": ["firing"], "safe_labels": {"alertname": "WANLatencyHigh"},
            "independently_verified": False
        }],
        "recently_resolved": [],
        "alert_visibility": {"status": "ok", "counts_trusted": True, "zero_alerts_means_healthy": False},
        "grafana_unavailable_means_healthy": False,
        "invented_data": False,
        "authority": "none",
    },
    "/grafana-incident-health": {
        "status": "ok", "last_sync_status": "ok", "pending_batches": 0, "discrepancies": 0,
        "note_sk": "Grafana dostupný — nie je to stav infraštruktúry.",
        "infra_implication": "unknown_not_healthy", "authority": "none", "invented_data": False
    },
    "/incident-analytics": {
        "status": "insufficient_evidence", "mttr_seconds": None, "mttd_seconds": None,
        "mttr": {"status": "insufficient_evidence"}, "mttd": {"status": "insufficient_evidence"},
        "counts": {"firing": 1, "independently_verified": 0, "grafana_resolved_without_repair": 0},
        "note_sk": "Nedostatok vzoriek pre MTTD/MTTR.", "authority": "none", "invented_data": False
    },

    "/digital-twin-brief": {
        "ok": True,
        "claims": [
            {
                "kind": "confirmed",
                "text": "Observed twin loaded from digital_twin_snapshot.",
                "source": "digital_twin",
            },
            {
                "kind": "unknown",
                "text": "Desired state not supplied.",
                "source": "desired",
            },
            {
                "kind": "unknown",
                "text": "Blast-radius / change-impact evidence unavailable.",
                "source": "impact",
            },
        ],
        "authority": "none",
        "invented_data": False,
        "physical_writes": False,
        "requires_simulation_before_apply": True,
    },
    "/control-plane-brief": {
        "ok": True,
        "claims": [
            {
                "kind": "unknown",
                "text": "/ready evidence unavailable.",
                "source": "ready",
            },
            {
                "kind": "hypothesis",
                "text": "Caller-supplied platform snapshot is untrusted until loaded from platform_reliability_snapshot.",
                "source": "platform",
            },
        ],
        "authority": "none",
        "invented_data": False,
        "physical_writes": False,
        "automatic_repairs_authorized": False,
    },
    "/unified-infrastructure-context": {
        "ok": True,
        "feature": "JI-01",
        # P2-A honesty: mock fixtures do not execute panels → features_extended empty.
        "features_extended": [],
        "feature_runs": [
            {"id": "JI-02", "ran": False, "unavailable": True, "authority": "none", "evidence_class": "unavailable", "detail": "mock fixture"},
            {"id": "JI-03", "ran": False, "unavailable": True, "authority": "none", "evidence_class": "unavailable", "detail": "mock fixture"},
            {"id": "JI-07", "ran": False, "unavailable": True, "authority": "none", "evidence_class": "unavailable", "detail": "mock fixture"},
            {"id": "JI-08", "ran": False, "unavailable": True, "authority": "none", "evidence_class": "unavailable", "detail": "mock fixture"},
        ],
        "required_sites": ["bernolakovo", "malachov"],
        "missing_sites": [],
        "sites": [
            {"site_id": "bernolakovo", "display_name": "Bernolákovo", "role": "primary", "freshness": "fresh", "status": "online"},
            {"site_id": "malachov", "display_name": "Malachov", "role": "secondary", "freshness": "fresh", "status": "online"},
        ],
        "devices": [],
        "device_count": 2,
        "stale_device_count": 0,
        "intelligence": {
            "memory": {"feature": "JI-02", "status": "unavailable", "secret_free": True},
            "learning_policy": {"feature": "JI-03", "status": "unavailable", "expands_permissions": False},
            "config_drift": {"feature": "JI-07", "status": "unavailable"},
            "anomalies": {"feature": "JI-08", "status": "unavailable", "fabricated": False},
            "parallel_authorities": False,
        },
        "provenance": {"sites": "site_architecture_snapshot", "evidence_packs": "ux19_ji_shared_v1"},
        "grafana_unavailable_means_healthy": False,
        "authority": "none",
        "invented_data": False,
        "physical_writes": False,
        "parallel_db": False,
        "ji_contract": "ux19_ji_shared_v1",
    },
    "/daily-briefing": {
        "ok": True,
        "feature": "JI-14",
        "features_extended": [],
        "feature_runs": [
            {"id": "JI-04", "ran": False, "unavailable": True, "authority": "none", "evidence_class": "unavailable", "detail": "mock fixture"},
            {"id": "JI-05", "ran": False, "unavailable": True, "authority": "none", "evidence_class": "unavailable", "detail": "mock fixture"},
            {"id": "JI-06", "ran": False, "unavailable": True, "authority": "none", "evidence_class": "unavailable", "detail": "mock fixture"},
            {"id": "JI-09", "ran": False, "unavailable": True, "authority": "none", "evidence_class": "unavailable", "detail": "mock fixture"},
            {"id": "JI-10", "ran": False, "unavailable": True, "authority": "none", "evidence_class": "unavailable", "detail": "mock fixture"},
        ],
        "consumer": "homepage",
        "question": "What happened overnight?",
        "headline_sk": "Overnight briefing (SIMULATED fixture)",
        "answer": "Unresolved problems (open): 1\nCompleted repairs in window: 0\nSIMULATED — not live.",
        "structured": {
            "overnight": {"incident_count": 1, "unresolved_count": 1, "completed_repair_count": 0},
            "wan": {"feature": "JI-06", "status": "unavailable", "active_wan": None, "overwrites_multiwan_v10": False},
            "rca": {"feature": "JI-04", "status": "unavailable", "grafana_resolved_is_not_verification": True},
            "predictive": {"feature": "JI-05", "status": "unavailable"},
            "recommendations": {"feature": "JI-09", "status": "unavailable", "execution_authorization": False},
            "twin": {"feature": "JI-10", "status": "unavailable"},
            "evidence": {"pack_count": 0, "contract": "ux19_ji_shared_v1", "parallel_db": False},
        },
        "ji_contract": "ux19_ji_shared_v1",
        "authority": "none",
        "invented_data": False,
        "physical_writes": False,
        "execution_authorization": False,
    },
    "/hybrid-ai-optimization": {
        "ok": True,
        "feature": "JI-12",
        "features_extended": [],
        "feature_runs": [
            {"id": "JI-03", "ran": False, "unavailable": True, "authority": "none", "evidence_class": "unavailable", "detail": "mock fixture"},
        ],
        "fallback": None,
        "optimized_backends": ["local", "cloud"],
        "dual_budget_fork": False,
        "budget_authority": "hybrid_ai_token_usage",
        "recommendations_authorize_mutation": False,
        "learning_policy": {"expands_permissions": False, "status": "unavailable"},
        "authority": "none",
        "invented_data": False,
        "physical_writes": False,
    },
    "/cascade-protection": {
        "ok": True,
        "feature": "JI-15",
        "features_extended": [],
        "feature_runs": [
            {"id": "JI-11", "ran": False, "unavailable": True, "authority": "none", "evidence_class": "unavailable", "detail": "mock fixture"},
            {"id": "JI-13", "ran": False, "unavailable": True, "authority": "none", "evidence_class": "unavailable", "detail": "mock fixture"},
        ],
        "allowed": False,
        "blocked": True,
        "blocks": [{"code": "incomplete_precheck", "detail": "mock default fail-closed"}],
        "http_200_is_not_verification": True,
        "execution_authorization": False,
        "authority": "none",
        "invented_data": False,
        "ji_contract": "ux19_ji_shared_v1",
    },
    "/wan-policy-brief": {
        "ok": True,
        "feature": "JI-06",
        "active_wan": None,
        "preferred_wan": "starlink",
        "failover_wan": "teltonika",
        "overwrites_multiwan_v10": False,
        "execution_authorization": False,
        "authority": "none",
        "invented_data": False,
    },
}

# Mutable chat transcripts for hermetic UI acceptance (session_id -> [[role, text], ...]).
CHAT_HISTORY: dict[str, list[list[str]]] = {"legacy": []}

# UX-FIX-05/09: gallery degraded scenario — Grafana unavailable must not look like healthy zeros.
# Activate with INFRAOPS_UI_MOCK_SCENARIO=grafana_unavailable or ?scenario=grafana_unavailable.
GRAFANA_UNAVAILABLE = {
    "/homepage-incident-brief": {
        "banner": {
            "tone": "warn",
            "headline_sk": "Grafana viditeľnosť degradovaná",
            "detail_sk": "Nedostupný Grafana ≠ zdravá infraštruktúra. Nula ≠ all-clear.",
        },
        "briefing": {
            "headline_sk": "Briefing bez dôveryhodnej Grafana viditeľnosti.",
            "detail_sk": "Neinterpretujem prázdny feed ako zdravú noc — čakám na sync/dôkazy.",
            "evidence": "grafana_visibility_degraded",
        },
        "summary": {
            "active": None,
            "in_resolution": None,
            "resolved_today": None,
            "counts_trusted": False,
            "alert_visibility": "integration_unavailable",
            "labels_sk": {"active": "Aktívne", "in_resolution": "V riešení", "resolved_today": "Vyriešené dnes"},
        },
        "grafana_health": {
            "status": "integration_unavailable",
            "note_sk": "Nedostupný Grafana ≠ zdravá infraštruktúra.",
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
    },
    "/incident-center": {
        "ok": True,
        "summary": {
            "active": None,
            "in_resolution": None,
            "resolved_today": None,
            "counts_trusted": False,
            "alert_visibility": "integration_unavailable",
            "labels_sk": {"active": "Aktívne", "in_resolution": "V riešení", "resolved_today": "Vyriešené dnes"},
        },
        "active_incidents": [],
        "recently_resolved": [],
        "grafana_health": {
            "status": "integration_unavailable",
            "note_sk": "Nedostupný Grafana ≠ zdravá infraštruktúra.",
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
    },
    "/grafana-incident-health": {
        "status": "integration_unavailable",
        "last_sync_status": "unavailable",
        "pending_batches": 0,
        "discrepancies": 0,
        "note_sk": "Nedostupný Grafana ≠ zdravá infraštruktúra.",
        "infra_implication": "unknown_not_healthy",
        "authority": "none",
        "invented_data": False,
    },
    "/incident-analytics": {
        "status": "insufficient_evidence",
        "mttr_seconds": None,
        "mttd_seconds": None,
        "mttr": {"status": "insufficient_evidence"},
        "mttd": {"status": "insufficient_evidence"},
        "counts": {"firing": None, "independently_verified": 0, "grafana_resolved_without_repair": 0},
        "note_sk": "Grafana unavailable — analytics not invented from empty feed.",
        "authority": "none",
        "invented_data": False,
    },
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):  # noqa: A003
        return

    def _send(self, code: int, body: bytes, ctype: str, extra_headers: list[tuple[str, str]] | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        for key, value in extra_headers or ():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _deny_unauthenticated(self) -> None:
        payload = {
            "ok": False,
            "error": "administrator_authorization_required",
            "error_id": "administrator_authorization_required",
            "authority": "none",
            "physical_writes": False,
            "production_go": False,
            "final_acceptance": False,
        }
        self._send(403, json.dumps(payload).encode(), "application/json")

    def _scenario(self, qs: dict) -> str:
        env = (os.environ.get("INFRAOPS_UI_MOCK_SCENARIO") or "").strip().lower()
        q = ((qs.get("scenario") or [""])[0] or "").strip().lower()
        return q or env or "default"

    def do_GET(self):  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query or "")
        scenario = self._scenario(qs)
        if path in ("/", "/index.html"):
            built = UI / "dist" / "index.html"
            target = built if built.is_file() else (UI / "index.html")
            return self._send(200, target.read_bytes(), "text/html; charset=utf-8")
        if path.startswith("/assets/"):
            asset = UI / "dist" / path.lstrip("/")
            if asset.is_file() and UI / "dist" in asset.resolve().parents:
                ctype = "application/javascript; charset=utf-8" if asset.suffix == ".js" else "text/css; charset=utf-8"
                return self._send(200, asset.read_bytes(), ctype)
            return self._send(404, b'{"error":"not_found"}', "application/json")
        if path == "/sw.js":
            return self._send(200, (UI / "sw.js").read_bytes(), "application/javascript; charset=utf-8")
        if path == "/manifest.webmanifest":
            return self._send(200, (UI / "manifest.webmanifest").read_bytes(), "application/manifest+json")
        if path == "/ui-icon.svg":
            return self._send(200, (UI / "icon.svg").read_bytes(), "image/svg+xml")
        if path == "/offline.html":
            return self._send(200, (UI / "offline.html").read_bytes(), "text/html; charset=utf-8")
        if path == "/operations-workspace/events":
            body = b"event: snapshot\ndata: {\"cursor\":0}\n\nevent: heartbeat\ndata: {\"ok\":true,\"cursor\":0}\n\n"
            return self._send(200, body, "text/event-stream")
        if path.startswith("/operations-workspace"):
            if path == "/operations-workspace" or path.startswith("/operations-workspace?"):
                return self._send(200, json.dumps({"active_incidents": 1, "production_go": False, "health_statement": "degraded"}).encode(), "application/json")
            if path.startswith("/operations-workspace/cache"):
                return self._send(200, json.dumps({"cache": {"enabled": True, "hits": 0}, "production_go": False, "payloads_exposed": False}).encode(), "application/json")
            if path.startswith("/operations-workspace/intelligence"):
                return self._send(200, json.dumps({
                    "what_happened": "Vysoká latencia WAN",
                    "why": "UNKNOWN",
                    "affected": ["wan"],
                    "recommended_next_step": "collect_live_evidence",
                    "safe_to_resolve": False,
                    "lifecycle": "DIAGNOSED",
                    "autonomy_mode": "DISABLED",
                    "execution_authorized": False,
                    "candidates": [{"root_cause": "UNKNOWN", "claim_kind": "unknown", "confidence": {"assessment": "UNKNOWN", "sample_size": 0}}],
                    "evidence": [],
                    "jira": [],
                    "plan": {"actions": [], "restart_healthy_dependents": False},
                    "correlation": {"clusters": []},
                    "stability_windows_seconds": {"m5": 300, "m30": 1800},
                    "production_go": False,
                    "authority": "none",
                }).encode(), "application/json")
            if path.startswith("/operations-workspace/preferences"):
                return self._send(200, json.dumps({"revision": 1, "preferences": {"widget_order": ["recommendations", "recoveries", "wan", "integrations", "jira", "problems", "cache"], "widget_hidden": [], "widgets": ["recommendations", "wan"]}}).encode(), "application/json")
            if path.startswith("/operations-workspace/problems"):
                return self._send(200, json.dumps({"problems": [{"id": "prob-dns", "service": "dns", "occurrences": 3, "recommendation": "Collect scoped recovery evidence."}], "authority": "none"}).encode(), "application/json")
            if path.startswith("/operations-workspace/timeline"):
                return self._send(200, json.dumps({"events": [{"id": "evt-1", "kind": "incident.opened", "summary": "WANLatencyHigh"}], "authority": "none"}).encode(), "application/json")
            return self._send(200, json.dumps({"ok": True, "issues": [], "authority": "none"}).encode(), "application/json")
        if path == "/auth/session":
            # Issue a mock admin cookie so subsequent same-origin fetches are credentialed.
            # Missing cookie on later API reads still fail closed.
            session = FIXTURES["/auth/session"]
            return self._send(
                200,
                json.dumps(session).encode(),
                "application/json",
                extra_headers=[("Set-Cookie", "jarvis_session=mock-admin; Path=/; SameSite=Lax")],
            )
        if path == "/history":
            if not self._mock_admin_authorized():
                return self._deny_unauthenticated()
            session = (qs.get("session") or ["legacy"])[0] or "legacy"
            rows = CHAT_HISTORY.get(session, [])
            return self._send(200, json.dumps(rows).encode(), "application/json")
        # Populated gallery scenarios (ACTIVE_FIXTURES) win; else UX-FIX grafana_unavailable overlay.
        public = path in ("/health", "/health/inventory")
        if not public and not self._mock_admin_authorized():
            if (
                path in FIXTURES
                or (ACTIVE_FIXTURES is not None and path in ACTIVE_FIXTURES)
                or path in GRAFANA_UNAVAILABLE
                or path.startswith("/api/premium-ux")
                or path.startswith("/premium-ux")
            ):
                # Honesty premium-ux reads stay available; operations remain auth-gated in dispatch.
                if path.startswith("/api/premium-ux") or path.startswith("/premium-ux"):
                    return self._premium_ux(path)
                return self._deny_unauthenticated()
        if ACTIVE_FIXTURES is not None and path in ACTIVE_FIXTURES:
            return self._send(200, json.dumps(ACTIVE_FIXTURES[path]).encode(), "application/json")
        if scenario == "grafana_unavailable" and path in GRAFANA_UNAVAILABLE:
            return self._send(200, json.dumps(GRAFANA_UNAVAILABLE[path]).encode(), "application/json")
        if path in FIXTURES:
            return self._send(200, json.dumps(FIXTURES[path]).encode(), "application/json")
        if path.startswith("/api/premium-ux") or path.startswith("/premium-ux"):
            return self._premium_ux(path)
        return self._send(404, b'{"error":"not_found"}', "application/json")

    def _mock_admin_authorized(self) -> bool:
        cookie = self.headers.get("Cookie") or ""
        auth = self.headers.get("Authorization") or ""
        if os.environ.get("INFRAOPS_UI_MOCK_FORCE_UNAUTH") == "1":
            return False
        if "jarvis_session=" in cookie or auth.startswith("Bearer "):
            return True
        return False

    def _premium_ux_authorized(self) -> bool:
        return self._mock_admin_authorized()

    def _premium_ux(self, path: str) -> None:
        sys_path_scripts = str(ROOT)
        if sys_path_scripts not in __import__("sys").path:
            __import__("sys").path.insert(0, sys_path_scripts)
        from resolver.presentation.api.premium_ux import (
            default_operations_factory,
            default_pack_factory,
            premium_ux_http_dispatch,
        )

        authorized = self._premium_ux_authorized()
        status, payload = premium_ux_http_dispatch(
            path,
            pack_factory=default_pack_factory(ROOT, hermetic_ci_green=True),
            operations_factory=default_operations_factory(use_default_providers=False, providers={}),
            authorized=authorized,
        )
        self._send(int(status), json.dumps(payload, default=str).encode(), "application/json")

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        path = urlparse(self.path).path
        fixtures = ACTIVE_FIXTURES if ACTIVE_FIXTURES is not None else FIXTURES
        if path == "/auth/login":
            body = {
                "ok": True,
                "username": "admin",
                "csrf": "mock-csrf-token-for-ui-e2e",
                "next": "#home",
            }
            return self._send(
                200,
                json.dumps(body).encode(),
                "application/json",
                extra_headers=[("Set-Cookie", "jarvis_session=mock-admin; Path=/; SameSite=Lax")],
            )
        if path == "/auth/logout":
            return self._send(200, json.dumps({"ok": True}).encode(), "application/json")
        if path == "/chat":
            try:
                payload = json.loads(raw.decode("utf-8") or "{}")
            except Exception:
                payload = {}
            message = payload.get("message") if isinstance(payload, dict) else None
            session = "legacy"
            if isinstance(payload, dict) and isinstance(payload.get("session"), str) and payload["session"].strip():
                session = payload["session"].strip()
            if not isinstance(message, str) or not message.strip():
                return self._send(400, json.dumps({"error": "message_required"}).encode(), "application/json")
            reply = (
                "SIMULATED mock reply — no live infrastructure evidence. "
                "I received your request and can help review enrolled diagnostics when evidence is available."
            )
            CHAT_HISTORY.setdefault(session, []).append(["user", message.strip()])
            CHAT_HISTORY[session].append(["assistant", reply])
            return self._send(
                200,
                json.dumps({"status": "ok", "reply": reply, "session": session}).encode(),
                "application/json",
            )
        if path == "/infrastructure-assistant":
            # R7: grounded-answer envelope (not opaque ok) — client body is never Confirmed.
            try:
                payload = json.loads(raw.decode("utf-8") or "{}")
            except Exception:
                payload = {}
            question = payload.get("question") if isinstance(payload, dict) else None
            if not isinstance(question, str) or not question.strip():
                return self._send(400, json.dumps({"error": "question_required"}).encode(), "application/json")
            answer = {
                "ok": True,
                "question": question,
                "claims": [
                    {
                        "kind": "unknown",
                        "text": "Mock assistant has no server inventory — nothing Confirmed from client body.",
                        "source": "assistant",
                    }
                ],
                "authority": "server",
                "invented_data": False,
                "physical_writes": False,
                "evidence_authority": "server",
            }
            return self._send(200, json.dumps(answer).encode(), "application/json")
        if path in fixtures or path in {
            "/decision",
            "/device-decision",
            "/resolver-local-test",
            "/auth/password",
        }:
            return self._send(200, json.dumps({"status": "ok"}).encode(), "application/json")
        return self._send(404, b'{"error":"not_found"}', "application/json")


def set_active_fixtures(fixtures: dict | None) -> None:
    """Swap fixture map for gallery scenarios (None restores defaults)."""
    global ACTIVE_FIXTURES
    ACTIVE_FIXTURES = fixtures


def start_mock_server(host: str = "127.0.0.1", port: int = 0) -> tuple[ThreadingHTTPServer, str]:
    server = ThreadingHTTPServer((host, port), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    bound = server.server_address[1]
    return server, f"http://{host}:{bound}"
