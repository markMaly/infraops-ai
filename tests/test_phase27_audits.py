"""Phase XXVII audits — finalize hardening, topology priority, zero-touch deploy."""
from __future__ import annotations

import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
_TESTS = Path(__file__).resolve().parent
if str(_TESTS) not in sys.path:
    sys.path.insert(0, str(_TESTS))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from recovery_authority_fixtures import (  # noqa: E402
    lab_enrollment_revalidate,
    real_clear_emergency_stop,
    seed_isolated_claim_prerequisites,
)
from resolver import execution_admission as admission  # noqa: E402
from resolver import runtime_integration as p24  # noqa: E402
from resolver.adapter_priority import (  # noqa: E402
    ADAPTER_PRIORITY,
    classify_topology_level,
    discover_topology_edge,
    priority_marker_class,
    schedule_by_topology_priority,
    technitium_dual_disruptive_guard,
    topology_priority_metrics,
    enroll_wan_mutation_path,
    wan_mutation_guard,
)
from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS  # noqa: E402
from resolver.readiness_observability import (  # noqa: E402
    build_ready_snapshot,
    render_prometheus_metrics,
)
from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS  # noqa: E402
from resolver.root_cause import prioritize_due_cases  # noqa: E402
from scripts import zero_touch_deploy as ztd  # noqa: E402


def _private_db(folder: Path, name: str = "agent.sqlite") -> Path:
    path = (folder / name).resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch()
    os.chmod(path, 0o600)
    return path


class Phase27AuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="infraops-p27-", ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        os.chmod(self.base, 0o700)
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})

    def _agent(self, name="agent.sqlite"):
        db = _private_db(self.base, name)
        with sqlite3.connect(db) as conn:
            conn.execute("PRAGMA journal_mode=DELETE")
            conn.execute(
                "CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL)"
            )
            conn.execute(
                "INSERT INTO resolver_settings VALUES (1,?)",
                (json.dumps({"emergency_stop": False, "auto_mode": "full"}),),
            )
        admission.ensure_execution_schema(db)
        return db

    def test_aud002_003_004_mutation_outcome_and_contract_state(self):
        db = self._agent("aud2a.sqlite")
        dispatch = "a" * 64
        seed_isolated_claim_prerequisites(
            database=db,
            dispatch=dispatch,
            incident="INC-27-1",
            generation=1,
            target="http:external-app",
            fence_token=1,
            owner="p27",
            operation="start",
        )
        with real_clear_emergency_stop(stop_database=db, workdir=self.base):
            claim = p24.claim_or_reject_duplicate(
                database=db,
                dispatch=dispatch,
                incident="INC-27-1",
                generation=1,
                target="http:external-app",
                fence_token=1,
                operation="start",
                before_state={"ActiveState": "failed"},
                executor_id="p27:1",
            )
            self.assertEqual(claim.get("status"), "claimed", claim)
            rejected = p24.finalize_verified_claim(
                database=db,
                dispatch=dispatch,
                executor_id="p27:1",
                fence_token=1,
                verification={"ok": True},
                mutation_outcome=None,
                contract_expected_state={"healthy": True, "ActiveState": "active"},
            )
            self.assertEqual(rejected.get("reason"), "mutation_outcome_required")
            self.assertNotEqual(rejected.get("status"), "ok")

        db2 = self._agent("aud2b.sqlite")
        dispatch2 = "b" * 64
        seed_isolated_claim_prerequisites(
            database=db2,
            dispatch=dispatch2,
            incident="INC-27-2",
            generation=1,
            target="http:external-app",
            fence_token=2,
            owner="p27",
            operation="start",
        )
        with real_clear_emergency_stop(stop_database=db2, workdir=self.base):
            claim2 = p24.claim_or_reject_duplicate(
                database=db2,
                dispatch=dispatch2,
                incident="INC-27-2",
                generation=1,
                target="http:external-app",
                fence_token=2,
                operation="start",
                before_state={"ActiveState": "failed"},
                executor_id="p27:1",
            )
            self.assertEqual(claim2.get("status"), "claimed", claim2)
            bad = p24.finalize_verified_claim(
                database=db2,
                dispatch=dispatch2,
                executor_id="p27:1",
                fence_token=2,
                verification={
                    "dispatch": dispatch2,
                    "incident": "INC-27-2",
                    "generation": 1,
                    "resource": "http:external-app",
                    "operation": "start",
                    "executor_id": "p27:1",
                    "fence_token": 2,
                    "observed": 1.0,
                    "verifier": "x",
                    "expected_state": {"healthy": True},
                    "ok": True,
                },
                mutation_outcome="confirmed_applied",
                contract_expected_state={"healthy": True, "ActiveState": "active"},
                contract_version="v1",
            )
            self.assertEqual(bad.get("reason"), "verification_expected_state_forbidden")
            self.assertTrue(bad.get("reconcile"))
            self.assertNotEqual(bad.get("status"), "ok")

    def test_aud005_006_multistep_parent_plan_and_enrollment(self):
        db_deny = self._agent("ms-deny.sqlite")
        with real_clear_emergency_stop(stop_database=db_deny, workdir=self.base):
            for disp, fence, target, op, inc in (
                ("1" * 64, 11, "dns:isolated-peer", "dns_restore", "INC-27-MS.dns"),
                ("2" * 64, 12, "http:external-app", "start", "INC-27-MS.app"),
            ):
                seed_isolated_claim_prerequisites(
                    database=db_deny,
                    dispatch=disp,
                    incident=inc,
                    generation=1,
                    target=target,
                    fence_token=fence,
                    owner="p27",
                    operation=op,
                )
            denied = p24.multi_step_dns_fail_recover_then_app(
                dns_name="x.phase27.test.",
                dns_answer="10.27.0.1",
                claim_database=db_deny,
                incident="INC-27-MS",
                generation=1,
                dns_dispatch="1" * 64,
                dns_fence_token=11,
                app_dispatch="2" * 64,
                app_fence_token=12,
                executor_id="p27:ms",
                enrollment_revalidate=lambda *_a, **_k: {"allowed": False, "reason": "not_enrolled"},
            )
            self.assertEqual(denied.get("status"), "blocked")
            self.assertIn("enrollment", denied.get("reason", ""))

        db = self._agent("ms-ok.sqlite")
        with real_clear_emergency_stop(stop_database=db, workdir=self.base):
            for disp, fence, target, op, inc in (
                ("3" * 64, 21, "dns:isolated-peer", "dns_restore", "INC-27-OK.dns"),
                ("4" * 64, 22, "http:external-app", "start", "INC-27-OK.app"),
            ):
                seed_isolated_claim_prerequisites(
                    database=db,
                    dispatch=disp,
                    incident=inc,
                    generation=2,
                    target=target,
                    fence_token=fence,
                    owner="p27",
                    operation=op,
                )
            result = p24.multi_step_dns_fail_recover_then_app(
                dns_name="z.phase27.test.",
                dns_answer="10.27.0.3",
                claim_database=db,
                incident="INC-27-OK",
                generation=2,
                dns_dispatch="3" * 64,
                dns_fence_token=21,
                app_dispatch="4" * 64,
                app_fence_token=22,
                executor_id="p27:ok",
                enrollment_revalidate=lab_enrollment_revalidate,
            )
            self.assertEqual(result.get("status"), "ok", result)
            plan = result.get("parent_plan") or {}
            self.assertEqual(plan.get("status"), "completed")
            self.assertEqual(len(plan.get("steps") or []), 2)
            self.assertTrue(plan.get("unknown_is_not_success"))

    def test_aud007_app_alive_before_dns(self):
        db = self._agent("aud7.sqlite")
        with real_clear_emergency_stop(stop_database=db, workdir=self.base):
            seeds = (
                ("a" * 64, 31, "http:external-app-pre", "start", "INC-27-A7.app-pre"),
                ("b" * 64, 32, "dns:isolated-peer", "dns_restore", "INC-27-A7.dnsphase.dns"),
                ("c" * 64, 38, "http:external-app", "start", "INC-27-A7.dnsphase.app"),
            )
            for disp, fence, target, op, inc in seeds:
                seed_isolated_claim_prerequisites(
                    database=db,
                    dispatch=disp,
                    incident=inc,
                    generation=1,
                    target=target,
                    fence_token=fence,
                    owner="p27",
                    operation=op,
                )
            out = p24.topology_multistep_app_alive_before_dns(
                dns_name="aud7.phase27.test.",
                dns_answer="10.27.7.1",
                claim_database=db,
                incident="INC-27-A7",
                generation=1,
                dns_dispatch="b" * 64,
                dns_fence_token=32,
                app_dispatch="a" * 64,
                app_fence_token=31,
                executor_id="p27:a7",
                enrollment_revalidate=lab_enrollment_revalidate,
                topology_level="P3",
            )
            self.assertEqual(out.get("status"), "ok", out)
            self.assertTrue(out.get("app_still_healthy"))
            self.assertTrue(out.get("enrollment_unchanged_by_priority"))

    def test_topology_priority_markers_and_scheduler(self):
        self.assertEqual(priority_marker_class("SW-PRIORITY-CORE"), "priority")
        self.assertEqual(priority_marker_class("SW-NON-PRIORITY"), "negative")
        self.assertEqual(priority_marker_class("prioritybackup-edge"), "negative")
        p0 = classify_topology_level(device_id="ccr2004-main", role="wan")
        self.assertEqual(p0["level"], "P0")
        p1 = classify_topology_level(identity="CRS328 PRIORITY", is_switch=True)
        self.assertEqual(p1["level"], "P1")
        p4 = classify_topology_level(identity="CRS310 NONPRIORITY", is_switch=True)
        self.assertEqual(p4["level"], "P4")
        edge = discover_topology_edge(
            local_device="sw1",
            peer="host1",
            protocol="lldp",
            kind="neighbors",
        )
        self.assertEqual(edge["attach"], "neighbor")
        fdb = discover_topology_edge(
            local_device="sw1",
            peer=None,
            protocol=None,
            kind="fdb",
        )
        self.assertEqual(fdb["attach"], "UNKNOWN")
        self.assertFalse(fdb["fdb_direct_attach"])

        cases = [
            {"id": "c1", "device": "app1", "phase": "ready", "next_at": 2, "severity": "low"},
            {"id": "c0", "device": "core", "phase": "ready", "next_at": 5, "severity": "high"},
            {"id": "c2", "device": "sw-pri", "phase": "verifying", "next_at": 9, "severity": "medium"},
        ]
        topo = {
            "core": {"level": "P0", "rank": 0},
            "sw-pri": {"level": "P1", "rank": 1},
            "app1": {"level": "P3", "rank": 3},
        }
        ordered = prioritize_due_cases(cases, {}, topology_levels=topo)
        self.assertEqual(ordered[0]["id"], "c2")  # verifying first
        scheduled = schedule_by_topology_priority(cases, topology_by_device=topo, correlations={})
        self.assertEqual([c["id"] for c in scheduled][0], "c2")
        self.assertEqual(list(ADAPTER_PRIORITY)[:6][0], "systemd")

        now = time.time()
        guard = wan_mutation_guard(
            paths=[
                {
                    "id": "starlink",
                    "family": "starlink",
                    "status": "healthy",
                    "observed": now,
                    "management_ok": True,
                    "management_source": "independent_probe",
                    "reachability_ok": True,
                }
            ],
            target_path="starlink",
            contract={"disruptive": True, "operation": "disable_path"},
        )
        self.assertFalse(guard["allowed"])
        dual = technitium_dual_disruptive_guard(dns1_action="start", dns2_action="stop")
        self.assertFalse(dual["allowed"])
        metrics = topology_priority_metrics(
            [
                {"device_id": "core", "role": "wan", "confidence": 0.9, "observed": now, "generation": 1},
                {"identity": "x", "confidence": 0.1, "observed": now, "generation": 1},
                {
                    "device_id": "host-a",
                    "parent_level": "P1",
                    "is_switch": False,
                    "confidence": 0.8,
                    "observed": now,
                    "generation": 1,
                },
                {
                    "device_id": "svc-a",
                    "parent_level": "P2",
                    "is_service": True,
                    "confidence": 0.8,
                    "observed": now,
                    "generation": 1,
                },
                {
                    "device_id": "leaf",
                    "parent_level": "P4",
                    "is_service": True,
                    "confidence": 0.8,
                    "observed": now,
                    "generation": 1,
                },
                {
                    "device_id": "core-child",
                    "parent_level": "P0",
                    "is_switch": False,
                    "confidence": 0.8,
                    "observed": now,
                    "generation": 1,
                },
                {
                    "device_id": "elev",
                    "parent_level": "P1",
                    "is_switch": False,
                    "confidence": 0.8,
                    "observed": now,
                    "generation": 1,
                },
                "bad-row",
            ]
        )
        self.assertGreaterEqual(metrics["counts"]["P0"], 1)
        self.assertIn("P2", metrics["counts"])
        # Cover WAN allow path + service secondary ranks + uplink UNKNOWN.
        enroll_db = str(_private_db(self.base, "wan-enroll.sqlite"))
        lock_db = str(_private_db(self.base, "wan-lock.sqlite"))
        dual_paths = [
            {
                "id": "starlink",
                "family": "starlink",
                "status": "healthy",
                "observed": now,
                "management_ok": True,
                "management_source": "independent_probe",
                "reachability_ok": True,
            },
            {
                "id": "teltonika",
                "family": "teltonika",
                "status": "healthy",
                "observed": now,
                "management_ok": True,
                "management_source": "independent_probe",
                "reachability_ok": True,
            },
        ]
        for p in dual_paths:
            enroll_wan_mutation_path(
                enroll_db,
                path_id=p["id"],
                family=p["family"],
                device_id="ccr",
                operation="disable_path",
                release_commit_sha="a" * 40,
                now=now,
            )
        allow = wan_mutation_guard(
            paths=dual_paths,
            target_path="starlink",
            contract={
                "disruptive": True,
                "operation": "disable_path",
                "require_dual_path": True,
            },
            inventory=dual_paths,
            enrollment_database=enroll_db,
            device_id="ccr",
            resource_id="starlink",
            release_commit_sha="a" * 40,
            dispatch="d" * 64,
            fence_token=1,
            lock_database=lock_db,
            now=now,
        )
        self.assertTrue(allow["allowed"], allow)
        self.assertFalse(
            wan_mutation_guard(
                paths=[],
                target_path="",
                contract={"disruptive": True, "operation": "disable_path"},
            )["allowed"]
        )
        dual_ok = technitium_dual_disruptive_guard(dns1_action="start", dns2_action="observe")
        self.assertTrue(dual_ok["allowed"])
        uplink = discover_topology_edge(
            local_device="sw1",
            peer="core",
            protocol="cdp",
            kind="neighbors",
            port_role="uplink",
            observed=now,
            generation=1,
        )
        self.assertEqual(uplink["port_role"], "uplink_or_trunk")
        arp = discover_topology_edge(
            local_device="sw1",
            peer="10.0.0.1",
            protocol=None,
            kind="arp",
            observed=now,
            generation=1,
        )
        self.assertEqual(arp["attach"], "UNKNOWN")
        from resolver.adapter_priority import secondary_service_rank, adapter_priority_snapshot

        self.assertLess(secondary_service_rank("technitium"), secondary_service_rank("plex"))
        self.assertGreater(secondary_service_rank("unknown-adapter"), 100)
        snap = adapter_priority_snapshot()
        self.assertEqual(snap["phase"], 28)
        self.assertTrue(snap["enrollment_unchanged_by_priority"])
        # Elevated recovery-order path + access uncertainty.
        elev = classify_topology_level(
            device_id="cam1",
            parent_level="P1",
            is_switch=False,
            confidence=0.8,
            observed=now,
            generation=1,
            source="inventory",
        )
        self.assertIn(elev["intrinsic_priority"], ("P2", "P4", "P5", "UNKNOWN"))
        uncertain = classify_topology_level(
            uplink=False,
            confidence=0.2,
            observed=now,
            generation=1,
            source="inventory",
        )
        self.assertEqual(uncertain["level"], "UNKNOWN")

    def test_aud008_mode1_memory_jira_metrics(self):
        snap = build_ready_snapshot(
            database=self._agent("ready.sqlite"),
            stop_active=False,
            trusted_database=True,
        )
        self.assertIn("topology_aware_scheduler", snap)
        text = render_prometheus_metrics(snap)
        self.assertIn("infraops_topology_aware_scheduler", text)
        self.assertIn("infraops_topology_priority_p0", text)

        mem = p24.memory_assisted_plan_selection(
            database=self._agent("mem.sqlite"),
            fingerprint="fp-27",
            preferred_runbook="rb-27",
            topology_context={"level": "P1", "device_id": "sw1", "confidence": 0.9, "source": "lldp"},
        )
        self.assertFalse(mem.get("authorize_mutation"))
        self.assertEqual(mem["topology_context"]["level"], "P1")
        self.assertTrue(mem["topology_context"]["recommend_only"])

        class Handler(mock.MagicMock):
            pass

        # Isolated Jira lifecycle with topology/root-cause labels (hermetic HTTP).
        from http.server import BaseHTTPRequestHandler, HTTPServer
        import threading

        state = {"issues": {}}

        class JiraHandler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                return

            def _read(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b"{}"
                return json.loads(raw.decode() or "{}")

            def do_POST(self):
                body = self._read()
                parts = [p for p in self.path.split("/") if p]
                if self.path.endswith("/issue") and "/transitions" not in self.path and "/comment" not in self.path:
                    key = f"P27-{len(state['issues'])+1}"
                    state["issues"][key] = {"fields": {"summary": body.get("fields", {}).get("summary"), "labels": body.get("fields", {}).get("labels"), "resolution": None}}
                    self.send_response(201)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"key": key}).encode())
                    return
                if "/comment" in self.path:
                    self.send_response(201)
                    self.end_headers()
                    self.wfile.write(b"{}")
                    return
                if "/transitions" in self.path:
                    # /rest/api/3/issue/{key}/transitions
                    key = parts[parts.index("issue") + 1] if "issue" in parts else ""
                    tid = str((body.get("transition") or {}).get("id"))
                    issue = state["issues"].setdefault(key, {"fields": {"resolution": None}})
                    if tid == "21":
                        issue["fields"]["resolution"] = {"name": "Done"}
                    elif tid == "11":
                        issue["fields"]["resolution"] = None
                    self.send_response(204)
                    self.end_headers()
                    return
                self.send_response(404)
                self.end_headers()

            def do_GET(self):
                parts = [p for p in self.path.split("/") if p]
                key = parts[parts.index("issue") + 1] if "issue" in parts else self.path.rstrip("/").split("/")[-1]
                issue = state["issues"].get(key) or {"fields": {}}
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(issue).encode())

        server = HTTPServer(("127.0.0.1", 0), JiraHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_port}"
            jira = p24.jira_lifecycle_against_isolated_service(
                base_url=base,
                summary="phase27",
                labels=["infraops"],
                topology_priority="P0",
                root_cause_hypothesis="wan_upstream",
            )
            self.assertEqual(jira.get("status"), "ok", jira)
            self.assertEqual(jira.get("topology_priority"), "P0")
            self.assertTrue(jira.get("recurrence_handled"))
        finally:
            server.shutdown()
            server.server_close()

    def test_aud009_zero_touch_deploy_rollback_quarantine(self):
        auth = {
            "authorized": True,
            "scope": "software_install_only",
            "physical_writes": False,
            "authorized_by": "op",
        }
        sha = "f" * 40
        blocked = ztd.evaluate_in_transaction_gates(
            signature_ok=True,
            authorization=auth,
            candidate_sha=sha,
            authorized_sha=sha,
            emergency_stop_active=True,
            readiness_decision="GO",
        )
        self.assertEqual(blocked["decision"], "NO_GO")
        self.assertFalse(blocked["manual_preflight_required"])

        state = self.base / "deploy-state.json"
        stages = dict(
            backup=lambda: {"ok": True},
            migrate=lambda: {"ok": True},
            health=lambda: {"ok": True},
        )
        ok = ztd.run_zero_touch_deploy_transaction(
            signature_ok=True,
            authorization=auth,
            candidate_sha=sha,
            authorized_sha=sha,
            emergency_stop_probe=lambda: False,
            readiness_probe=lambda: "GO",
            apply=lambda: {"ok": True, "version": "2.37"},
            rollback=lambda meta: {"ok": True, "meta": meta, "verified": True},
            state_path=state,
            **stages,
        )
        self.assertEqual(ok.get("status"), "deployed")

        failed = ztd.run_zero_touch_deploy_transaction(
            signature_ok=True,
            authorization=auth,
            candidate_sha=sha,
            authorized_sha=sha,
            emergency_stop_probe=lambda: False,
            readiness_probe=lambda: "GO",
            apply=lambda: (_ for _ in ()).throw(RuntimeError("boom")),
            rollback=lambda meta: {"ok": True, "restored": True, "verified": True},
            state_path=self.base / "deploy-fail.json",
            **stages,
        )
        self.assertEqual(failed.get("status"), "quarantined")
        self.assertTrue(failed.get("rolled_back"))
        self.assertTrue(failed.get("quarantined"))


if __name__ == "__main__":
    unittest.main()
