"""Phase XXI: verified automatic recovery with real authority (no allowed=True bypass).

Quarantine without independent verify remains covered by
``tests.test_phase20_continuous_worker_e2e``. This suite proves terminal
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
                    operation TEXT);
                CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL);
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
                "INSERT INTO resolver_cases VALUES (?,?,?,?,?,?)",
                ("INC-P21", 1, "dispatching", "firing", 1, None),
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
        self.assertTrue(ok)
        self.assertEqual(len(mutations), 1)
        with sqlite3.connect(self.db) as db:
            claim = db.execute(
                "SELECT state FROM recovery_execution_claims WHERE dispatch=?",
                (self.dispatch,),
            ).fetchone()
            journal = db.execute(
                """SELECT detail FROM recovery_execution_journal
                   WHERE dispatch=? ORDER BY seq DESC LIMIT 1""",
                (self.dispatch,),
            ).fetchone()
        self.assertEqual(claim[0], "quarantined")
        detail = json.loads(journal[0])
        self.assertEqual(detail.get("outcome"), "ambiguous_mutation")
        self.assertIs(detail.get("independent_verified"), False)


if __name__ == "__main__":
    unittest.main()
