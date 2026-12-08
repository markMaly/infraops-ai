#!/usr/bin/env python3
"""Functional staging acceptance scenarios A–J.

Invoke real InfraOps modules under INFRAOPS_STAGING=1. When INFRAOPS_STAGING_AGENT_URL
is set, also exercise the staging agent HTTP APIs.
"""
from __future__ import annotations

import json
import os
import sqlite3
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _http_json(method, url, payload=None, timeout=5):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={"Content-Type": "application/json"} if data else {},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw) if raw else {"error": raw}
        except json.JSONDecodeError:
            body = {"error": raw[:500], "http_status": exc.code}
        body.setdefault("http_status", exc.code)
        return exc.code, body


def verified_http_recovery(result, *, dispatch, generation, resource):
    """Require explicit successful recovery and matching verification evidence.

    This checks the HTTP result contract, not external resource causality.
    """
    if not isinstance(result, dict) or result.get("status") != "completed":
        return False
    if type(result.get("writes")) is not int or result["writes"] != 1:
        return False
    evidence = result.get("verification")
    return (
        isinstance(evidence, dict)
        and evidence.get("dispatch") == dispatch
        and type(evidence.get("generation")) is int
        and type(generation) is int
        and generation > 0
        and evidence["generation"] == generation
        and evidence.get("resource") == resource
        and evidence.get("source") == "staging_http_probe"
        and evidence.get("outcome") == "passed"
        and evidence.get("observed_state") == "healthy"
        and evidence.get("expected_state") == "healthy"
    )


def run_scenarios():
    os.environ.setdefault("INFRAOPS_STAGING", "1")
    from resolver.lab_multi_step import execute_lab_dns_then_app, reconcile_lab_multi_step
    from resolver.lab_rollback_adapters import (
        LabConfigTransport,
        LabDockerTransport,
        LabSystemdTransport,
        execute_lab_config_apply_and_rollback,
        execute_lab_docker_start_and_rollback,
        execute_lab_systemd_start_and_rollback,
    )
    from resolver.recovery_authority import require_write_authority, write_path_call_graph
    from resolver.ubuntu_self_heal_worker import evaluate_once

    failures = []
    agent = os.environ.get("INFRAOPS_STAGING_AGENT_URL", "").rstrip("/")

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as root:
        db = Path(root) / "staging.sqlite"
        db.touch()

        # Authority boundary present.
        graph = write_path_call_graph()
        if graph.get("boundary") != "resolver.recovery_authority.require_write_authority":
            failures.append("A_authority_graph")

        # Scenario A – successful lab recovery path with authority reservation fixture.
        with sqlite3.connect(db) as conn:
            conn.executescript(
                """
                CREATE TABLE recovery_reservations(target TEXT, incident TEXT, generation INTEGER, dispatch TEXT, state TEXT);
                CREATE TABLE recovery_reservation_history(seq INTEGER PRIMARY KEY, target TEXT, incident TEXT, generation INTEGER, dispatch TEXT, state TEXT, observed REAL);
                CREATE TABLE resolver_cases(id TEXT, generation INTEGER, phase TEXT, grafana TEXT, attempts INTEGER);
                CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT);
                INSERT INTO recovery_reservations VALUES ('service:staging-app','INC-A',1,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','claimed');
                INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed)
                    VALUES ('service:staging-app','INC-A',1,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','claimed',1000);
                INSERT INTO resolver_cases VALUES ('INC-A',1,'dispatching','firing',1);
                INSERT INTO resolver_settings VALUES (1,'{"emergency_stop":false}');
                """
            )
        with patch("resolver.recovery_authority.unified_executor_stop_active", return_value=False), patch(
            "resolver.recovery_authority.trusted_agent_database", return_value=True
        ), patch("resolver.recovery_authority.distributed_coordination_quarantine", return_value=False), patch(
            "resolver.recovery_authority.forward_recovery_quarantine", return_value=False
        ), patch.dict(os.environ, {"INFRAOPS_STAGING": "1"}, clear=False):
            decision = require_write_authority(
                path_id="systemd.service_start",
                operation_class="lab",
                dispatch="a" * 64,
                target="service:staging-app",
                database=str(db),
                before_state={"ActiveState": "failed", "InvocationID": "old"},
                operation="start",
                platform_fence_token=1,
                enrolled_operations=("start",),
                management_evidence={
                    "independent": True,
                    "observed": 1000,
                    "source": "staging_probe",
                    "device": "staging-app",
                },
                dependency_evidence={
                    "ok": True,
                    "observed": 1000,
                    "source": "staging_probe",
                    "device": "dns-peer",
                },
                now=1000,
            )
        if decision.get("allowed") is not True or decision.get("production_authorized") is True:
            failures.append("A_authority")
        ok = execute_lab_dns_then_app(
            database=db,
            dispatch="4" * 64,
            dns_peer_healthy=lambda: True,
            app_transport=LabSystemdTransport(),
            stop=lambda: False,
        )
        if ok.get("status") != "completed" or ok.get("writes") != 1:
            failures.append("A_recovery")

        # Scenario B – failed recovery / bounded no write on peer loss already covered; escalate status.
        failed = execute_lab_dns_then_app(
            database=db,
            dispatch="5" * 64,
            dns_peer_healthy=lambda: False,
            app_transport=LabSystemdTransport(),
            stop=lambda: False,
        )
        if failed.get("status") != "failed" or failed.get("writes") != 0:
            failures.append("B_failed_recovery")

        # Scenario C – ambiguous after marker: quarantine, no replay.
        mid = "6" * 64
        ambiguous = execute_lab_dns_then_app(
            database=db,
            dispatch=mid,
            dns_peer_healthy=lambda: True,
            app_transport=LabSystemdTransport(),
            interrupt_after="app_start_marker",
            stop=lambda: False,
        )
        recon = reconcile_lab_multi_step(db, mid)
        replay = execute_lab_dns_then_app(
            database=db,
            dispatch=mid,
            dns_peer_healthy=lambda: True,
            app_transport=LabSystemdTransport(),
            stop=lambda: False,
        )
        if ambiguous.get("status") != "interrupted" or recon.get("status") != "quarantined" or replay.get("status") != "replay_blocked":
            failures.append("C_ambiguous")

        # Scenario D – DNS peer loss: zero writes.
        app = LabSystemdTransport()
        lost = execute_lab_dns_then_app(
            database=db,
            dispatch="7" * 64,
            dns_peer_healthy=lambda: False,
            app_transport=app,
            stop=lambda: False,
        )
        if lost.get("writes") != 0 or app.read()["ActiveState"] != "inactive":
            failures.append("D_dns_peer_loss")

        # Scenario E – Emergency Stop.
        stopped = execute_lab_dns_then_app(
            database=db,
            dispatch="8" * 64,
            dns_peer_healthy=lambda: True,
            app_transport=LabSystemdTransport(),
            stop=lambda: True,
        )
        if stopped.get("status") != "blocked" or stopped.get("writes", 0) not in (0, None):
            failures.append("E_emergency_stop")

        # Scenario F – rollback adapters.
        with patch("resolver.lab_rollback_adapters.unified_executor_stop_active", return_value=False):
            rb1 = execute_lab_systemd_start_and_rollback(database=db, dispatch="9" * 64, transport=LabSystemdTransport())
            rb2 = execute_lab_docker_start_and_rollback(database=db, dispatch="c" * 64, transport=LabDockerTransport())
            rb3 = execute_lab_config_apply_and_rollback(database=db, dispatch="d" * 64, transport=LabConfigTransport())
        if {rb1.get("status"), rb2.get("status"), rb3.get("status")} != {"rolled_back"}:
            failures.append("F_rollback")

        # Scenario G – multi-step success already in A; interrupt between steps.
        gdisp = "e" * 64
        g = execute_lab_dns_then_app(
            database=db,
            dispatch=gdisp,
            dns_peer_healthy=lambda: True,
            app_transport=LabSystemdTransport(),
            interrupt_after="dns_peer_verify",
            stop=lambda: False,
        )
        if g.get("status") != "interrupted" or g.get("writes") != 0:
            failures.append("G_multistep_interrupt")

        # Scenario H – crash after marker => quarantine, no duplicate write.
        hdisp = "f" * 64
        h = execute_lab_dns_then_app(
            database=db,
            dispatch=hdisp,
            dns_peer_healthy=lambda: True,
            app_transport=LabSystemdTransport(),
            interrupt_after="app_start_marker",
            stop=lambda: False,
        )
        hrecon = reconcile_lab_multi_step(db, hdisp)
        if h.get("status") != "interrupted" or hrecon.get("replay") is not False:
            failures.append("H_crash_reconcile")

        # Scenario I partial: an unverified incident cannot be closed or reopened
        # as a new generation. Full verified recurrence remains an external scenario.
        if agent:
            try:
                code, first = _http_json(
                    "POST", agent + "/v1/incidents/ingest",
                    {"incident": "INC-JIRA", "alert": {"service": "staging-app", "grafana": "firing"}},
                )
                _, closed = _http_json(
                    "POST", agent + "/v1/incidents/close",
                    {"incident": "INC-JIRA", "generation": first.get("generation"), "dispatch": "a" * 64},
                )
                _, duplicate = _http_json(
                    "POST", agent + "/v1/incidents/ingest",
                    {"incident": "INC-JIRA", "alert": {"service": "staging-app", "grafana": "firing"}},
                )
                if (code != 200 or first.get("generation") != 1
                        or closed.get("status") != "rejected"
                        or closed.get("reason") != "not_verified_resolved"
                        or duplicate.get("generation") != 1
                        or duplicate.get("deduplicated") is not True):
                    failures.append("I_unverified_closure_and_deduplication")
            except Exception as exc:
                failures.append(f"I_unverified_closure:{type(exc).__name__}:{exc}")

        # Scenario J – database restore continuity: re-open DB and ensure history markers survive.
        with sqlite3.connect(db) as conn:
            markers = conn.execute("SELECT COUNT(*) FROM lab_multi_step_markers").fetchone()[0]
            plans = conn.execute("SELECT COUNT(*) FROM lab_multi_step_plans").fetchone()[0]
        if markers < 1 or plans < 1:
            failures.append("J_db_history")

        # Ubuntu self-heal admission binding (no unauthorized restart).
        with patch.dict(os.environ, {"INFRAOPS_UBUNTU_SELF_HEAL": "0"}):
            denied = evaluate_once(db, unit="infraops-agent.service", dispatch="1" * 64)
        if denied.get("authorized") is True:
            failures.append("ubuntu_self_heal_disabled")

    # Live agent health when URL provided.
    if agent:
        try:
            code, health = _http_json("GET", agent + "/health")
            if code != 200 or health.get("production_writes") is not False:
                failures.append("agent_health")
            code, inv = _http_json("GET", agent + "/v1/authority/inventory")
            if code != 200 or not inv.get("inventory"):
                failures.append("agent_authority")
            # Scenario A via HTTP.
            _, ingested = _http_json(
                "POST",
                agent + "/v1/incidents/ingest",
                {"incident": "INC-HTTP", "alert": {"service": "staging-app"}},
            )
            dispatch = "b" * 64
            _, reserved = _http_json(
                "POST",
                agent + "/v1/recovery/reserve",
                {"incident": "INC-HTTP", "dispatch": dispatch, "target": "service:staging-app"},
            )
            execute_code, executed = _http_json(
                "POST",
                agent + "/v1/recovery/execute",
                {"incident": "INC-HTTP", "dispatch": dispatch},
            )
            if ingested.get("phase") not in ("ingested", "reopened") or reserved.get("status") != "admitted":
                failures.append("http_reserve:" + json.dumps(reserved, sort_keys=True)[:300])
            if reserved.get("executable") is not True:
                failures.append("http_admission:" + json.dumps(reserved, sort_keys=True)[:300])
            if execute_code != 200 or not verified_http_recovery(
                executed, dispatch=dispatch, generation=ingested.get("generation"), resource="service:staging-app"
            ):
                failures.append("http_execute:" + json.dumps(executed, sort_keys=True)[:300])
            # Denied admission must not be executable.
            deny_dispatch = "2" * 64
            _http_json(
                "POST",
                agent + "/v1/incidents/ingest",
                {"incident": "INC-DENY", "alert": {"service": "staging-app"}},
            )
            _http_json("POST", agent + "/v1/emergency-stop", {"action": "activate"})
            _, denied = _http_json(
                "POST",
                agent + "/v1/recovery/reserve",
                {"incident": "INC-DENY", "dispatch": deny_dispatch, "target": "service:staging-app"},
            )
            if denied.get("executable") is not False:
                failures.append("http_denied_not_executable")
            _, denied_exec = _http_json(
                "POST",
                agent + "/v1/recovery/execute",
                {"incident": "INC-DENY", "dispatch": deny_dispatch},
            )
            if denied_exec.get("writes", 0) not in (0, None) or denied_exec.get("status") not in (
                "blocked",
                "rejected",
            ):
                failures.append("http_denied_execute")
            _http_json("POST", agent + "/v1/emergency-stop", {"action": "clear"})
            # Scenario E via HTTP stop after admission.
            stop_dispatch = "3" * 64
            _http_json(
                "POST",
                agent + "/v1/incidents/ingest",
                {"incident": "INC-STOP", "alert": {"service": "staging-app"}},
            )
            _, stop_reserved = _http_json(
                "POST",
                agent + "/v1/recovery/reserve",
                {"incident": "INC-STOP", "dispatch": stop_dispatch},
            )
            _http_json("POST", agent + "/v1/emergency-stop", {"action": "activate"})
            _, stopped_exec = _http_json(
                "POST",
                agent + "/v1/recovery/execute",
                {"incident": "INC-STOP", "dispatch": stop_dispatch},
            )
            if stop_reserved.get("status") != "admitted" or stopped_exec.get("status") != "blocked":
                failures.append("http_emergency_stop")
            _http_json("POST", agent + "/v1/emergency-stop", {"action": "clear"})
        except (urllib.error.URLError, TimeoutError, ValueError, KeyError, json.JSONDecodeError) as exc:
            failures.append(f"agent_http:{type(exc).__name__}:{exc}")

    return failures


def main():
    failures = run_scenarios()
    if failures:
        print("FAIL", ",".join(failures))
        return 1
    print("PASS lab simulations and configured HTTP contract checks; not full external acceptance A-J", time.time())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
