"""PR7-AUD-012: actual observed before-state must satisfy authority gates."""
from __future__ import annotations

import importlib
import json
import os
import tempfile
import threading
import unittest
from contextlib import closing
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import sqlite3

from staging import recovery_target as rt


class ObservedBeforeStateAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.agent_data = root / "agent"
        self.target_data = root / "target"
        self.agent_data.mkdir()
        self.target_data.mkdir()
        self.stop = self.agent_data / "emergency-stop"

        self.prev = {
            "DATA": rt.DATA,
            "DB_FILE": rt.DB_FILE,
            "RESOURCE_ID": rt.RESOURCE_ID,
            "STORAGE": dict(rt.STORAGE),
        }
        rt.DATA = self.target_data
        rt.DB_FILE = self.target_data / "target.sqlite"
        rt.RESOURCE_ID = "recovery-target:staging-v1"
        rt.STORAGE = {"ok": False, "reason": "uninitialized"}
        rt.init_storage()
        self.assertEqual(rt.mutate(action="fail", dispatch="0" * 64)["status"], "applied")
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), rt.Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

        self.env = patch.dict(
            os.environ,
            {
                "INFRAOPS_STAGING": "1",
                "INFRAOPS_STAGING_DATA": str(self.agent_data),
                "INFRAOPS_AGENT_STOP_DATABASE": str(self.agent_data / "agent.sqlite"),
                "INFRAOPS_EXECUTOR_STOP_FILE": str(self.stop),
                "INFRAOPS_AGENT_DATABASE_UID": "0",
                "INFRAOPS_RECOVERY_TARGET_URL": self.base,
                "INFRAOPS_RECOVERY_TARGET_ID": "recovery-target:staging-v1",
                "INFRAOPS_STAGING_APP_PROBE": self.base + "/observe",
                "INFRAOPS_VERIFY_STABILIZE_SECONDS": "0",
            },
            clear=False,
        )
        self.env.start()
        self.addCleanup(self.env.stop)
        os.environ.pop("INFRAOPS_OPERATING_MODE", None)
        os.environ.pop("INFRAOPS_PRODUCTION_CONFIG", None)

        import staging.agent_entrypoint as agent

        importlib.reload(agent)
        self.agent = agent
        agent.ensure_layout()
        agent.init_database()
        with closing(sqlite3.connect(agent.DB)) as db, db:
            db.execute(
                "INSERT OR REPLACE INTO resolver_settings(id,data) VALUES (1,?)",
                (json.dumps({"emergency_stop": False, "auto_mode": "full"}),),
            )

    def tearDown(self):
        rt.DATA = self.prev["DATA"]
        rt.DB_FILE = self.prev["DB_FILE"]
        rt.RESOURCE_ID = self.prev["RESOURCE_ID"]
        rt.STORAGE = self.prev["STORAGE"]

    def test_execute_uses_observed_before_state_and_completes(self):
        with patch("staging.agent_entrypoint.staging_dns_peers_healthy", return_value=True), patch(
            "resolver.lab_multi_step.unified_executor_stop_active", return_value=False
        ), patch(
            "resolver.execution_admission.unified_executor_stop_active", return_value=False
        ), patch(
            "resolver.recovery_authority.unified_executor_stop_active", return_value=False
        ), patch(
            "resolver.executor_guard.unified_executor_stop_active", return_value=False
        ), patch(
            "resolver.executor_guard.executor_stop_active", return_value=False
        ), patch(
            "resolver.recovery_authority.trusted_agent_database", return_value=True
        ), patch(
            "resolver.execution_admission.trusted_agent_database", return_value=True
        ), patch(
            "resolver.recovery_authority.distributed_coordination_quarantine", return_value=False
        ), patch(
            "resolver.recovery_authority.forward_recovery_quarantine", return_value=False
        ), patch.object(self.agent, "STOP", self.stop):
            ingested = self.agent.ingest_incident(
                {"incident": "INC-OBS", "alert": {"service": "staging-app"}}
            )
            dispatch = "b" * 64
            reserved = self.agent.plan_and_reserve(
                {
                    "incident": "INC-OBS",
                    "dispatch": dispatch,
                    "target": "service:staging-app",
                }
            )
            executed = self.agent.execute_recovery(
                {"incident": "INC-OBS", "dispatch": dispatch}
            )
        self.assertEqual(reserved.get("status"), "admitted", reserved)
        self.assertEqual(executed.get("status"), "completed", executed)
        self.assertEqual(executed.get("writes"), 1)
        self.assertEqual(executed.get("outcome"), "verified_automatic_repair")
        before = executed.get("before") or {}
        self.assertEqual(before.get("ActiveState"), "failed")
        self.assertTrue(str(before.get("InvocationID", "")).startswith("mut:"))
        self.assertEqual(before.get("source"), "recovery_target_observe")
        self.assertEqual(before.get("mutation_count"), 1)
        self.assertEqual(ingested.get("generation"), 1)


if __name__ == "__main__":
    unittest.main()
