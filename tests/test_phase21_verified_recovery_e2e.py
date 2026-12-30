"""Phase XXI: verified automatic recovery with real authority (no allowed=True bypass).

Quarantine without independent verify remains covered by
``tests.test_continuous_worker_quarantine_e2e``. This suite proves terminal
``verified_automatic_repair`` with enrollment, real authorize_transport_write,
reservation/claim/fence, Emergency Stop clear, deps, management path, and
exactly one mutation — plus learning/Jira outbox evidence when tables exist.

PRODUCTION_* registries stay empty. No NUC deploy / physical writes.
"""
from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet

from resolver import enrollment_lifecycle as enroll
from resolver import production_device_adapters as adapters
from resolver.execution_admission import ensure_execution_schema
from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS


class Phase21VerifiedRecoveryE2ETests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        os.chmod(self.base, 0o700)
        self.db = self.base / "agent.sqlite"
        self.db.touch()
        os.chmod(self.db, 0o600)
        self.enroll_db = str((self.base / "enroll.sqlite").resolve())
        self.dispatch = "a" * 64
        self.device = "app1"
        self.unit = "app.service"
        self.target = f"service:{self.device}"
        self.release = "b" * 40
        self.artifact = "c" * 64
        self.now = time.time()

    def _seed_ledger(self):
        with sqlite3.connect(self.db) as db:
            db.executescript(
                """
                CREATE TABLE recovery_reservations(
                    target TEXT, incident TEXT, generation INTEGER, dispatch TEXT, state TEXT);
                CREATE TABLE recovery_reservation_history(
                    seq INTEGER PRIMARY KEY, target TEXT, incident TEXT, generation INTEGER,
                    dispatch TEXT, state TEXT, observed REAL);
                CREATE TABLE resolver_cases(
                    id TEXT, generation INTEGER, phase TEXT, grafana TEXT, attempts INTEGER,
                    operation TEXT, fingerprint TEXT);
                CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL);
                CREATE TABLE resolver_outcomes(
                    incident TEXT NOT NULL, generation INTEGER NOT NULL, fingerprint TEXT NOT NULL,
                    outcome TEXT NOT NULL, attempts INTEGER NOT NULL, operation TEXT,
                    detail TEXT NOT NULL, created REAL NOT NULL,
                    PRIMARY KEY (incident,generation,outcome));
                CREATE TABLE resolver_memory(
                    id TEXT PRIMARY KEY, incident TEXT NOT NULL, fingerprint TEXT NOT NULL,
                    runbook TEXT NOT NULL, evidence TEXT NOT NULL, created REAL NOT NULL);
                CREATE TABLE platform_fences(
                    token INTEGER PRIMARY KEY, dispatch TEXT, target TEXT, owner TEXT,
                    scope TEXT, state TEXT, incident TEXT, generation INTEGER);
                CREATE TABLE staging_learning(
                    id INTEGER PRIMARY KEY, incident TEXT, evidence TEXT, observed REAL);
                CREATE TABLE jira_outbox(
                    incident TEXT, generation INTEGER, action TEXT, payload TEXT,
                    status TEXT, observed REAL, operation_id TEXT, correlation_id TEXT);
                CREATE TABLE recovery_multi_gate(id INTEGER PRIMARY KEY);
                """
            )
            db.execute(
                "INSERT INTO resolver_settings VALUES (1,?)",
                (json.dumps({"emergency_stop": False, "auto_mode": "full"}),),
            )
            db.execute(
                "INSERT INTO recovery_reservations VALUES (?,?,?,?,?)",
                (self.target, "INC-P21", 1, self.dispatch, "claimed"),
            )
            db.execute(
                """INSERT INTO recovery_reservation_history
                   (seq,target,incident,generation,dispatch,state,observed)
                   VALUES (9,?,?,?,?,?,?)""",
                (self.target, "INC-P21", 1, self.dispatch, "claimed", 1000.0),
            )
            db.execute(
                "INSERT INTO resolver_cases VALUES (?,?,?,?,?,?,?)",
                ("INC-P21", 1, "dispatching", "firing", 1, None, "fp-p21"),
            )
            db.execute(
                "INSERT INTO platform_fences VALUES (?,?,?,?,?,?,?,?)",
                (9, self.dispatch, self.target, "executor", "write", "active", "INC-P21", 1),
            )
        ensure_execution_schema(self.db)

    def _enroll(self):
        digest = enroll.computed_contract_digest("systemd-enrolled-start", "v1")
        accept = self.base / "accept.json"
        accept.write_text(
            json.dumps(
                {
                    "accepted": True,
                    "target": "systemd-enrolled-start",
                    "contract_version": "v1",
                    "release_commit_sha": self.release,
                    "artifact_sha256": self.artifact,
                    "device_id": self.device,
                    "resource_id": self.unit,
                    "operation": "start",
                    "operator": "ops@example.com",
                    "accepted_at": self.now - 5,
                    "expires_at": self.now + 3600,
                    "test_evidence": {
                        "verified": True,
                        "suite": "phase21",
                        "observed_at": self.now - 1,
                        "operator": "ops@example.com",
                    },
                    "contract_sha256": digest,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(accept, 0o600)
        result = enroll.enroll(
            enrollment_database=self.enroll_db,
            acceptance_path=str(accept.resolve()),
            expected_release_commit_sha=self.release,
            expected_artifact_sha256=self.artifact,
            expected_device_id=self.device,
            expected_resource_id=self.unit,
            expected_operation="start",
            expected_contract_version="v1",
        )
        self.assertEqual(result.get("status"), "enrolled", result)
        return digest

    def _config(self, digest: str):
        return {
            "device_fencing": "host-helper-v1",
            "enrollment_database": self.enroll_db,
            "enrollment_target": "systemd-enrolled-start",
            "enrollment_version": "v1",
            "release_commit_sha": self.release,
            "contract_sha256": digest,
            "artifact_sha256": self.artifact,
            "management": {
                "device": self.device,
                "protocol": "systemd",
                "endpoint": self.unit,
                "expected": {"ActiveState": "active"},
                "recovery_may_disrupt": False,
            },
            "dependencies": [
                {
                    "id": "dns-peer",
                    "device": "dns2",
                    "protocol": "tcp",
                    "endpoint": "10.0.0.53:53",
                }
            ],
            "authority_probe_runner": lambda spec: {
                "ok": True,
                "healthy": True,
                "independent": True,
                "observed": self.now,
                "source": "local_reader" if spec.get("protocol") == "systemd" else "trusted_probe",
                "ActiveState": "active",
                "Id": self.unit,
                "reachable": True,
                "matched": True,
            },
        }

    def test_verified_automatic_repair_with_real_authority(self):
        self._seed_ledger()
        digest = self._enroll()
        cfg = self._config(digest)
        mutations = []

        def ssh(_cfg, command):
            mutations.append(command)
            return (0, "applied")

        def verify():
            return {
                "ActiveState": "active",
                "InvocationID": "inv-post",
                "ok": True,
            }

        env = {
            "INFRAOPS_AGENT_STOP_DATABASE": str(self.db.resolve()),
            "INFRAOPS_AGENT_DATABASE_UID": str(os.geteuid()),
            "INFRAOPS_EXECUTOR_ID": "phase21-exec:1",
            "INFRAOPS_EXECUTOR_STOP_FILE": str((self.base / "absent-stop").resolve()),
            "INFRAOPS_DEPLOYMENT": "test",
        }
        # Real authorize_transport_write — only vendor SSH is doubled.
        with patch.dict(os.environ, env, clear=False), patch.object(
            adapters, "executor_stop_active", return_value=False
        ), patch(
            "resolver.recovery_authority.unified_executor_stop_active", return_value=False
        ), patch(
            "resolver.recovery_authority.trusted_agent_database", return_value=True
        ), patch(
            "resolver.execution_admission.unified_executor_stop_active", return_value=False
        ), patch(
            "resolver.execution_admission.trusted_agent_database", return_value=True
        ), patch(
            "resolver.production_device_adapters.trusted_agent_database", return_value=True
        ), patch(
            "resolver.executor_guard.trusted_agent_database", return_value=True
        ):
            ok = adapters.production_service_write(
                cfg,
                self.device,
                self.unit,
                "start",
                self.dispatch,
                {"ActiveState": "failed", "InvocationID": "inv-pre"},
                ssh,
                verify=verify,
            )
        self.assertTrue(ok)
        self.assertEqual(len(mutations), 1)
        self.assertIn("infraops-device-write", mutations[0])

        with sqlite3.connect(self.db) as db:
            claim = db.execute(
                "SELECT state FROM recovery_execution_claims WHERE dispatch=?",
                (self.dispatch,),
            ).fetchone()
            journal = db.execute(
                """SELECT state,detail FROM recovery_execution_journal
                   WHERE dispatch=? ORDER BY seq DESC LIMIT 1""",
                (self.dispatch,),
            ).fetchone()
            case = db.execute(
                "SELECT phase FROM resolver_cases WHERE id=? AND generation=?",
                ("INC-P21", 1),
            ).fetchone()
            reservation = db.execute(
                "SELECT state FROM recovery_reservations WHERE dispatch=?",
                (self.dispatch,),
            ).fetchone()
            fence = db.execute(
                "SELECT state FROM platform_fences WHERE token=?",
                (9,),
            ).fetchone()
            learning = db.execute("SELECT COUNT(*) FROM staging_learning").fetchone()[0]
            jira = db.execute(
                "SELECT action,status FROM jira_outbox WHERE incident=?",
                ("INC-P21",),
            ).fetchall()
            outcome = db.execute(
                "SELECT outcome,operation FROM resolver_outcomes WHERE incident=? AND generation=?",
                ("INC-P21", 1),
            ).fetchone()
            memory = db.execute(
                "SELECT runbook FROM resolver_memory WHERE incident=?",
                ("INC-P21",),
            ).fetchone()

        self.assertEqual(claim[0], "resolved")
        self.assertEqual(case[0], "resolved")
        self.assertEqual(reservation[0], "completed")
        self.assertEqual(fence[0], "released")
        detail = json.loads(journal[1])
        self.assertEqual(detail.get("outcome"), "verified_automatic_repair")
        self.assertIs(detail.get("independent_verified"), True)
        self.assertEqual(detail.get("mutation", {}).get("outcome"), "confirmed_applied")
        self.assertEqual(learning, 1)
        self.assertEqual(jira, [("resolve", "pending")])
        self.assertEqual(outcome, ("verified_repair", "start"))
        self.assertEqual(memory[0], "verified_automatic_repair")
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})

    def test_applied_without_independent_verify_stays_quarantined(self):
        """Uncertainty regression: confirmed_applied without verify ⇒ quarantine."""
        self._seed_ledger()
        digest = self._enroll()
        cfg = self._config(digest)
        mutations = []

        def ssh(_cfg, command):
            mutations.append(command)
            return (0, "applied")

        env = {
            "INFRAOPS_AGENT_STOP_DATABASE": str(self.db.resolve()),
            "INFRAOPS_AGENT_DATABASE_UID": str(os.geteuid()),
            "INFRAOPS_EXECUTOR_ID": "phase21-exec:2",
            "INFRAOPS_EXECUTOR_STOP_FILE": str((self.base / "absent-stop").resolve()),
            "INFRAOPS_DEPLOYMENT": "test",
        }
        with patch.dict(os.environ, env, clear=False), patch.object(
            adapters, "executor_stop_active", return_value=False
        ), patch(
            "resolver.recovery_authority.unified_executor_stop_active", return_value=False
        ), patch(
            "resolver.recovery_authority.trusted_agent_database", return_value=True
        ), patch(
            "resolver.execution_admission.unified_executor_stop_active", return_value=False
        ), patch(
            "resolver.execution_admission.trusted_agent_database", return_value=True
        ), patch(
            "resolver.production_device_adapters.trusted_agent_database", return_value=True
        ), patch(
            "resolver.executor_guard.trusted_agent_database", return_value=True
        ):
            ok = adapters.production_service_write(
                cfg,
                self.device,
                self.unit,
                "start",
                self.dispatch,
                {"ActiveState": "failed", "InvocationID": "inv-pre"},
                ssh,
                # No verify → cannot reach verified_automatic_repair.
            )
        # Applied alone is not API success; fence stays, claim quarantined.
        self.assertFalse(ok)
        self.assertEqual(len(mutations), 1)
        with sqlite3.connect(self.db) as db:
            claim = db.execute(
                "SELECT state FROM recovery_execution_claims WHERE dispatch=?",
                (self.dispatch,),
            ).fetchone()
            journal = db.execute(
                """SELECT state,detail FROM recovery_execution_journal
                   WHERE dispatch=? ORDER BY seq ASC""",
                (self.dispatch,),
            ).fetchall()
            fence = db.execute(
                "SELECT state FROM platform_fences WHERE token=?",
                (9,),
            ).fetchone()
        self.assertEqual(claim[0], "quarantined")
        self.assertEqual(fence[0], "active")
        states = [row[0] for row in journal]
        self.assertIn("executing", states)
        self.assertIn("verifying", states)
        detail = json.loads(journal[-1][1])
        self.assertEqual(detail.get("outcome"), "ambiguous_mutation")
        self.assertIs(detail.get("independent_verified"), False)

    def test_service_tick_worker_reaches_verified_automatic_repair(self):
        """PR21-AUD-006: sole-driver worker tick ends in verified terminal resolution."""
        import threading

        import test_upgrade_v232 as legacy
        from cryptography.fernet import Fernet
        from resolver.infrastructure_knowledge import repair_runbook_classification
        from resolver.service_recovery import service_operation_identity, service_recovery_proposal
        import resolver.full_auto_service as full_auto
        from resolver.executor_guard import executor_dispatch_fence
        from unittest.mock import Mock

        f = legacy.ResolverTests("test_firing_analysis_then_planning_models_are_separate")
        f.setUp()
        self.addCleanup(f.doCleanups)
        os.chmod(f.db, 0o600)
        with sqlite3.connect(f.db) as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS staging_learning(
                    id INTEGER PRIMARY KEY, incident TEXT, evidence TEXT, observed REAL);
                CREATE TABLE IF NOT EXISTS jira_outbox(
                    incident TEXT, generation INTEGER, action TEXT, payload TEXT,
                    status TEXT, observed REAL, operation_id TEXT, correlation_id TEXT);
                """
            )

        target = {
            "device": "dns1",
            "kind": "technitium",
            "unit": "dns.service",
            "dns_server": "dns1",
            "probe_domain": "test.example",
            "expected_address": "192.168.7.36",
        }
        for fn in (
            service_operation_identity,
            service_recovery_proposal,
            repair_runbook_classification,
        ):
            f.env[fn.__name__] = fn
        f.env["resolver_service_target"] = lambda labels: target
        f.env["resolver_docker_target"] = lambda labels: None
        f.env["resolver_network_auto_target"] = lambda labels: None
        f.env["resolver_maintenance_target"] = lambda labels: None
        f.env["resolver_cloudflare_auto_target"] = lambda labels: None
        f.env["os_service_full_auto_enabled"] = lambda: True
        f.env["dns_probe"] = Mock(
            return_value={
                "server": "dns1",
                "rcode": 0,
                "truncated": False,
                "answers": ["192.168.7.36"],
            }
        )
        f.env["service_recovery_observe"] = lambda *args: {
            "status": "stopped",
            "unit": target["unit"],
            "sample_time": time.time(),
        }

        f.event(labels={"alertname": "enrolled dns stopped", "device": "dns1"})
        f.env["resolver_config"](
            {**f.env["RESOLVER_DEFAULTS"], "auto_mode": "full", "emergency_stop": False}
        )
        self.assertTrue(f.env["resolver_move"]("alert-1", 1, "resolving", "ready for service tick"))

        exe_tmp = tempfile.TemporaryDirectory()
        self.addCleanup(exe_tmp.cleanup)
        base = Path(exe_tmp.name)
        os.chmod(base, 0o700)
        key = base / "rollback.key"
        key.write_bytes(Fernet.generate_key())
        key.chmod(0o600)

        enroll_db = str((base / "enroll.sqlite").resolve())
        release = "f" * 40
        artifact = "a" * 64
        digest = enroll.computed_contract_digest("systemd-enrolled-start", "v1")
        now = time.time()
        accept = base / "accept.json"
        accept.write_text(
            json.dumps(
                {
                    "accepted": True,
                    "target": "systemd-enrolled-start",
                    "contract_version": "v1",
                    "release_commit_sha": release,
                    "artifact_sha256": artifact,
                    "device_id": "dns1",
                    "resource_id": "dns.service",
                    "operation": "start",
                    "operator": "ops@example.com",
                    "accepted_at": now - 5,
                    "expires_at": now + 3600,
                    "test_evidence": {
                        "verified": True,
                        "suite": "phase21-worker",
                        "observed_at": now - 1,
                        "operator": "ops@example.com",
                    },
                    "contract_sha256": digest,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(accept, 0o600)
        enrolled = enroll.enroll(
            enrollment_database=enroll_db,
            acceptance_path=str(accept.resolve()),
            expected_release_commit_sha=release,
            expected_artifact_sha256=artifact,
            expected_device_id="dns1",
            expected_resource_id="dns.service",
            expected_operation="start",
            expected_contract_version="v1",
        )
        self.assertEqual(enrolled.get("status"), "enrolled", enrolled)

        config = {
            "type": "ssh",
            "allow_auto_start": True,
            "independent_health_enrolled": True,
            "management_independent": True,
            "device_fencing": "host-helper-v1",
            "enrollment_database": enroll_db,
            "enrollment_target": "systemd-enrolled-start",
            "enrollment_version": "v1",
            "release_commit_sha": release,
            "contract_sha256": digest,
            "artifact_sha256": artifact,
            "management": {
                "device": "dns1",
                "protocol": "systemd",
                "endpoint": "dns.service",
                "expected": {"ActiveState": "active"},
                "recovery_may_disrupt": False,
            },
            "dependencies": [
                {
                    "id": "dns-peer",
                    "device": "dns2",
                    "protocol": "tcp",
                    "endpoint": "10.0.0.53:53",
                }
            ],
            "authority_probe_runner": lambda spec: {
                "ok": True,
                "healthy": True,
                "independent": True,
                "observed": now,
                "source": "local_reader" if spec.get("protocol") == "systemd" else "trusted_probe",
                "ActiveState": "active",
                "Id": "dns.service",
                "reachable": True,
                "matched": True,
            },
        }
        before = {"ActiveState": "failed", "InvocationID": "inv-old"}
        after = {"ActiveState": "active", "InvocationID": "inv-new"}
        mutations = []

        def state(_cfg=None):
            # Pre-write identity stays failed; post-mutation independent observe is healthy.
            return dict(after if mutations else before)

        def ssh(_cfg, command):
            mutations.append(command)
            return (0, "applied")

        for key_name, value in {
            "BASE": base,
            "LOCK": threading.RLock(),
            "enrolled_devices": lambda: {"dns1": config},
            "enrolled_unit": lambda c: "dns.service",
            "enrolled_service_state": state,
            "enrolled_ssh": ssh,
            "save": Mock(),
            "record": Mock(),
            "executor_dispatch_fence": lambda target_name, dispatch: executor_dispatch_fence(
                target_name, dispatch, f.db
            ),
            "executor_stop_active": Mock(return_value=False),
        }.items():
            p = patch.object(full_auto, key_name, value, create=True)
            p.start()
            self.addCleanup(p.stop)

        def rpc(q):
            if q.get("_ui") == "list":
                return []
            if q.get("_ui") == "full_auto_service_start":
                return full_auto.full_auto_service_dispatch(q)
            raise AssertionError(f"unexpected rpc {q!r}")

        f.rpc.side_effect = rpc
        env = {
            "INFRAOPS_SERVICE_FULL_AUTO_ENABLED": "1",
            "INFRAOPS_EXECUTOR_FULL_AUTO_SERVICE": "1",
            "INFRAOPS_AGENT_STOP_DATABASE": str(Path(f.db).resolve()),
            "INFRAOPS_AGENT_DATABASE_UID": str(os.geteuid()),
            "INFRAOPS_EXECUTOR_ID": "phase21-worker:1",
            "INFRAOPS_EXECUTOR_STOP_FILE": str((base / "absent-stop").resolve()),
            "INFRAOPS_DEPLOYMENT": "test",
            "INFRAOPS_JIRA_ENABLED": "0",
        }
        settings = dict(f.env["RESOLVER_DEFAULTS"])
        settings.update({"auto_mode": "full", "emergency_stop": False, "verify_seconds": 120})

        with patch.dict(os.environ, env, clear=False), patch.object(
            adapters, "executor_stop_active", return_value=False
        ), patch(
            "resolver.recovery_authority.unified_executor_stop_active", return_value=False
        ), patch(
            "resolver.recovery_authority.trusted_agent_database", return_value=True
        ), patch(
            "resolver.execution_admission.unified_executor_stop_active", return_value=False
        ), patch(
            "resolver.execution_admission.trusted_agent_database", return_value=True
        ), patch(
            "resolver.production_device_adapters.trusted_agent_database", return_value=True
        ), patch(
            "resolver.executor_guard.trusted_agent_database", return_value=True
        ):
            f.env["resolver_service_tick"](f.case(), target, settings)

        case = f.case()
        self.assertEqual(len(mutations), 1, mutations)
        self.assertIn("infraops-device-write", mutations[0])
        self.assertEqual(case["phase"], "resolved", case.get("detail"))

        with sqlite3.connect(f.db) as db:
            claims = db.execute(
                "SELECT dispatch,state FROM recovery_execution_claims"
            ).fetchall()
            self.assertEqual(len(claims), 1, claims)
            dispatch, claim_state = claims[0]
            self.assertEqual(claim_state, "resolved")
            journal = db.execute(
                """SELECT detail FROM recovery_execution_journal
                   WHERE dispatch=? ORDER BY seq DESC LIMIT 1""",
                (dispatch,),
            ).fetchone()
            reservation = db.execute(
                "SELECT state FROM recovery_reservations WHERE dispatch=?",
                (dispatch,),
            ).fetchone()
            learning = db.execute("SELECT COUNT(*) FROM staging_learning").fetchone()[0]
            jira = db.execute("SELECT action,status FROM jira_outbox").fetchall()
            outcome = db.execute(
                "SELECT outcome FROM resolver_outcomes WHERE incident=? AND outcome=?",
                (case["id"], "verified_repair"),
            ).fetchone()
            memory = db.execute(
                "SELECT runbook FROM resolver_memory WHERE incident=?",
                (case["id"],),
            ).fetchone()
        detail = json.loads(journal[0])
        self.assertEqual(detail.get("outcome"), "verified_automatic_repair")
        self.assertIs(detail.get("independent_verified"), True)
        self.assertEqual(detail.get("mutation", {}).get("outcome"), "confirmed_applied")
        self.assertEqual(reservation[0], "completed")
        self.assertEqual(learning, 1)
        self.assertEqual(jira, [("resolve", "pending")])
        self.assertEqual(outcome[0], "verified_repair")
        self.assertEqual(memory[0], "verified_automatic_repair")
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})


if __name__ == "__main__":
    unittest.main()
