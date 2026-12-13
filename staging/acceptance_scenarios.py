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


def _staging_auth_headers() -> dict:
    token = (
        os.environ.get("INFRAOPS_STAGING_TOKEN")
        or os.environ.get("INFRAOPS_INTEGRATION_ADMIN_TOKEN")
        or ""
    )
    if isinstance(token, str) and len(token) >= 32:
        return {"Authorization": f"Bearer {token}"}
    return {}


def _http_json(method, url, payload=None, timeout=5):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = dict(_staging_auth_headers())
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers=headers,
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
        and isinstance(evidence.get("observed_state"), dict)
        and evidence["observed_state"].get("classification") == "healthy"
        and evidence["observed_state"].get("healthy") is True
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

    stop_patch = patch("resolver.lab_multi_step.unified_executor_stop_active", return_value=False)
    stop_patch.start()
    try:
        return _run_scenarios_body(
            failures,
            agent,
            execute_lab_dns_then_app,
            reconcile_lab_multi_step,
            LabConfigTransport,
            LabDockerTransport,
            LabSystemdTransport,
            execute_lab_config_apply_and_rollback,
            execute_lab_docker_start_and_rollback,
            execute_lab_systemd_start_and_rollback,
            require_write_authority,
            write_path_call_graph,
            evaluate_once,
        )
    finally:
        stop_patch.stop()


def _run_scenarios_body(
    failures,
    agent,
    execute_lab_dns_then_app,
    reconcile_lab_multi_step,
    LabConfigTransport,
    LabDockerTransport,
    LabSystemdTransport,
    execute_lab_config_apply_and_rollback,
    execute_lab_docker_start_and_rollback,
    execute_lab_systemd_start_and_rollback,
    require_write_authority,
    write_path_call_graph,
    evaluate_once,
):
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
                CREATE TABLE platform_fences(token INTEGER PRIMARY KEY, dispatch TEXT, target TEXT, owner TEXT, scope TEXT, state TEXT, incident TEXT, generation INTEGER);
                CREATE TABLE resolver_cases(id TEXT, generation INTEGER, phase TEXT, grafana TEXT, attempts INTEGER);
                CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT);
                CREATE TABLE recovery_execution_claims(dispatch TEXT PRIMARY KEY, incident TEXT, generation INTEGER, target TEXT, fence_token INTEGER, executor_id TEXT, operation TEXT, before_state TEXT, policy_version TEXT, state TEXT, observed REAL);
                CREATE TABLE recovery_execution_journal(seq INTEGER PRIMARY KEY, dispatch TEXT, state TEXT, observed REAL, detail TEXT);
                CREATE TABLE jira_outbox(seq INTEGER PRIMARY KEY, incident TEXT, generation INTEGER, action TEXT, payload TEXT, status TEXT, ticket TEXT, observed REAL, last_error TEXT);
                INSERT INTO recovery_reservations VALUES ('service:staging-app','INC-A',1,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','claimed');
                INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed)
                    VALUES ('service:staging-app','INC-A',1,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','claimed',1000);
                INSERT INTO platform_fences VALUES (1,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','service:staging-app','test','single_target','active','INC-A',1);
                INSERT INTO resolver_cases VALUES ('INC-A',1,'dispatching','firing',1);
                INSERT INTO resolver_settings VALUES (1,'{"emergency_stop":false}');
                """
            )
        with patch("resolver.recovery_authority.unified_executor_stop_active", return_value=False), patch(
            "resolver.lab_multi_step.unified_executor_stop_active", return_value=False
        ), patch(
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

        # Scenario C – ambiguous transport exception: quarantine, no replay.
        mid = "6" * 64

        class AmbiguousTransport:
            def start(self, dispatch):
                raise TimeoutError("response_lost_after_possible_apply")

            def read(self):
                return {"ActiveState": "unknown"}

        ambiguous = execute_lab_dns_then_app(
            database=db,
            dispatch=mid,
            dns_peer_healthy=lambda: True,
            app_transport=AmbiguousTransport(),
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
        if (
            ambiguous.get("status") != "quarantined"
            or ambiguous.get("mutation_outcome") != "UNCERTAIN"
            or ambiguous.get("writes") is not None
            or recon.get("status") != "quarantined"
            or recon.get("replay") is not False
            or replay.get("status") != "replay_blocked"
        ):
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

        # Scenario H – crash shapes: simulated marker interrupt AND running+executing.
        from resolver.lab_multi_step import reconcile_all_lab_multi_step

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
        # Real crash shape without interrupt_after flag.
        hcrash = "a1" + ("0" * 62)
        with sqlite3.connect(db) as conn:
            conn.execute(
                "INSERT INTO lab_multi_step_plans VALUES (?,?,?,?)",
                (hcrash, "lab-dns-then-app-v1", "running", time.time()),
            )
            conn.execute(
                "INSERT INTO lab_multi_step_markers VALUES (?,?,?,?)",
                (hcrash, "dns_peer_verify", "verified", time.time()),
            )
            conn.execute(
                "INSERT INTO lab_multi_step_markers VALUES (?,?,?,?)",
                (hcrash, "app_start", "executing", time.time()),
            )
        hall = reconcile_all_lab_multi_step(db)
        hcrash_row = next((p for p in hall.get("plans", []) if p.get("dispatch") == hcrash), None)
        if (
            h.get("status") != "interrupted"
            or hrecon.get("replay") is not False
            or not hcrash_row
            or hcrash_row.get("status") != "quarantined"
            or hcrash_row.get("replay") is not False
        ):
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

        # Scenario J – verified backup + isolated restore (not reconnect-only).
        from staging.backup_restore import create_verified_backup, restore_backup, validate_backup

        with sqlite3.connect(db) as conn:
            markers = conn.execute("SELECT COUNT(*) FROM lab_multi_step_markers").fetchone()[0]
            plans = conn.execute("SELECT COUNT(*) FROM lab_multi_step_plans").fetchone()[0]
        if markers < 1 or plans < 1:
            failures.append("J_db_history")
        else:
            backup_root = Path(root) / "backups"
            try:
                backup = create_verified_backup(db, backup_root)
                # Advance post-backup history / fencing so restore is meaningfully earlier.
                with sqlite3.connect(db) as conn:
                    conn.execute(
                        "INSERT INTO lab_multi_step_plans VALUES (?,?,?,?)",
                        ("1" * 64, "lab-dns-then-app-v1", "completed", time.time()),
                    )
                restored = Path(root) / "restored" / "agent.sqlite"
                result = restore_backup(backup=backup, destination=restored)
                check = validate_backup(restored)
                with sqlite3.connect(restored) as conn:
                    restored_plans = conn.execute(
                        "SELECT COUNT(*) FROM lab_multi_step_plans WHERE dispatch=?",
                        ("1" * 64,),
                    ).fetchone()[0]
                # External target ledger must retain replay protection after agent restore.
                from staging import recovery_target as rtarget

                tdata = Path(root) / "target-data"
                prev = {
                    "DATA": rtarget.DATA,
                    "DB_FILE": rtarget.DB_FILE,
                    "RESOURCE_ID": rtarget.RESOURCE_ID,
                    "STORAGE": dict(rtarget.STORAGE),
                }
                try:
                    rtarget.DATA = tdata
                    rtarget.DB_FILE = tdata / "target.sqlite"
                    rtarget.RESOURCE_ID = "recovery-target:scenario-j"
                    rtarget.STORAGE = {"ok": False, "reason": "uninitialized"}
                    rtarget.init_storage()
                    jdisp = "a2" + ("0" * 62)
                    applied = rtarget.mutate(action="fail", dispatch=jdisp)
                    mutations = rtarget.observe().get("mutation_count")
                    replay = rtarget.mutate(action="heal", dispatch=jdisp)
                    if (
                        result.get("status") != "ok"
                        or check.get("ok") is not True
                        or restored_plans != 0
                        or applied.get("status") != "applied"
                        or replay.get("status") != "replay_blocked"
                        or replay.get("writes") != 0
                        or rtarget.observe().get("mutation_count") != mutations
                    ):
                        failures.append("J_backup_restore")
                finally:
                    rtarget.DATA = prev["DATA"]
                    rtarget.DB_FILE = prev["DB_FILE"]
                    rtarget.RESOURCE_ID = prev["RESOURCE_ID"]
                    rtarget.STORAGE = prev["STORAGE"]
            except Exception as exc:
                failures.append(f"J_backup_restore:{type(exc).__name__}:{exc}")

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
            # PR6-AUD-013: harness induces target failure — never the recovery executor.
            target_url = os.environ.get("INFRAOPS_RECOVERY_TARGET_URL", "http://10.89.0.21:8092").rstrip("/")
            fail_code, fail_body = _http_json(
                "POST",
                target_url + "/fail",
                {"dispatch": "0" * 64},
            )
            if fail_code != 200 or fail_body.get("status") not in ("applied", "replay_blocked"):
                # Already-failed from a prior run is acceptable; applied is preferred.
                if fail_body.get("status") != "already_failed" and fail_body.get("healthy") is not False:
                    observe_code, observe = _http_json("GET", target_url + "/observe")
                    if observe_code == 200 and observe.get("healthy") is True:
                        failures.append("http_harness_induce_failure:" + json.dumps(fail_body, sort_keys=True)[:200])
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
            else:
                # Scenario I – verified recovery then recurrence reopen/reuse.
                time.sleep(0.5)  # allow jira worker drain for create confirmation
                _, closed_ok = _http_json(
                    "POST",
                    agent + "/v1/incidents/close",
                    {
                        "incident": "INC-HTTP",
                        "generation": ingested.get("generation"),
                        "dispatch": dispatch,
                    },
                )
                _, recur = _http_json(
                    "POST",
                    agent + "/v1/incidents/ingest",
                    {"incident": "INC-HTTP", "alert": {"service": "staging-app", "grafana": "firing"}},
                )
                if (
                    closed_ok.get("status") != "already_resolved"
                    or closed_ok.get("classification") != "verified_automatic_repair_ack"
                    or type(recur.get("generation")) is not int
                    or recur.get("generation") != (ingested.get("generation") or 0) + 1
                    or recur.get("recurrence") != 1
                    or recur.get("phase") != "reopened"
                ):
                    failures.append(
                        "I_jira_recurrence:"
                        + json.dumps({"close": closed_ok, "recur": recur}, sort_keys=True)[:400]
                    )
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
