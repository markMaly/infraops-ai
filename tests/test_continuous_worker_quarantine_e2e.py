"""Continuous worker as sole driver — uncertainty quarantine regression.

Drives recovery only through ``resolver_service_tick`` → ``device_rpc(full_auto_*)``
→ ``full_auto_service_dispatch`` → ``production_service_write``. The test never
calls ``production_service_write`` / ``decide`` directly.

Authority is real (no ``allowed=True`` bypass). Enrollment is mandatory.
Helper reports applied but independent observe stays unhealthy → quarantined.

Successful verified recovery is covered by ``tests.test_phase21_verified_recovery_e2e``.
Live NUC remains out of scope. PRODUCTION_* registries stay empty.
"""
from __future__ import annotations

from contextlib import closing
import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import test_upgrade_v232 as legacy
from cryptography.fernet import Fernet
from resolver.infrastructure_knowledge import repair_runbook_classification
from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS
from resolver.service_recovery import service_operation_identity, service_recovery_proposal
import resolver.enrollment_lifecycle as enroll
import resolver.full_auto_service as full_auto
import resolver.production_device_adapters as adapters
from resolver.executor_guard import executor_dispatch_fence


class Phase20ContinuousWorkerE2ETests(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "requires POSIX UID and mode-bit trust; mandatory on Linux")
    def test_service_tick_drives_full_auto_claim_and_one_mutation(self):
        f = legacy.ResolverTests("test_firing_analysis_then_planning_models_are_separate")
        f.setUp()
        self.addCleanup(f.doCleanups)
        os.chmod(f.db, 0o600)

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
        release = "d" * 40
        artifact = "e" * 64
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
                        "suite": "phase20-worker",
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
        # Helper applies, but unit never becomes independently healthy → quarantine.
        before = {"ActiveState": "failed", "InvocationID": "inv-old"}
        after_unhealthy = {"ActiveState": "failed", "InvocationID": "inv-new"}
        state_seq = [before, before, before, after_unhealthy, after_unhealthy, after_unhealthy]
        state = Mock(side_effect=lambda _cfg=None: state_seq.pop(0) if state_seq else after_unhealthy)
        mutations = []

        def ssh(_cfg, command):
            mutations.append(command)
            return (0, "applied")

        saved = Mock()
        stop = Mock(return_value=False)
        for key_name, value in {
            "BASE": base,
            "LOCK": threading.RLock(),
            "enrolled_devices": lambda: {"dns1": config},
            "enrolled_unit": lambda c: "dns.service",
            "enrolled_service_state": state,
            "enrolled_ssh": ssh,
            "save": saved,
            "record": Mock(),
            "executor_dispatch_fence": lambda target_name, dispatch: executor_dispatch_fence(
                target_name, dispatch, f.db
            ),
            "executor_stop_active": stop,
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
            "INFRAOPS_EXECUTOR_ID": "phase20-worker:1",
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
            # Sole driver: one service tick (never call production_service_write here).
            f.env["resolver_service_tick"](f.case(), target, settings)

        case = f.case()
        self.assertEqual(len(mutations), 1)
        self.assertIn("infraops-device-write", mutations[0])
        self.assertIn("dns.service", mutations[0])

        # Applied without independent healthy observe must quarantine.
        self.assertEqual(case["phase"], "quarantined", case.get("detail"))

        with closing(sqlite3.connect(f.db)) as db, db:
            claims = db.execute(
                "SELECT dispatch,state FROM recovery_execution_claims"
            ).fetchall()
            self.assertEqual(len(claims), 1, claims)
            dispatch, claim_state = claims[0]
            self.assertEqual(claim_state, "quarantined")
            journal = db.execute(
                """SELECT detail FROM recovery_execution_journal
                   WHERE dispatch=? ORDER BY seq DESC LIMIT 1""",
                (dispatch,),
            ).fetchone()
            reservation = db.execute(
                "SELECT state FROM recovery_reservations WHERE dispatch=?",
                (dispatch,),
            ).fetchone()
        self.assertIsNotNone(journal)
        detail = json.loads(journal[0])
        self.assertEqual(detail.get("mutation", {}).get("outcome"), "confirmed_applied")
        self.assertEqual(detail.get("source"), "production_device_adapters")
        self.assertEqual(detail.get("outcome"), "ambiguous_mutation")
        self.assertEqual(reservation[0], "quarantined")
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})


if __name__ == "__main__":
    unittest.main()
