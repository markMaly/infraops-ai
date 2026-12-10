"""Phase XXIV: generated agent+executor lifecycle with artifact-bound enrollment.

Drives recovery through upgrade-chain artifacts and existing claim/admission
machinery. Does not treat recover_external_app_once as the primary success
driver for the continuous worker path.
"""
from __future__ import annotations

import hashlib
import json
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from resolver import phase24_runtime_integration as p24
from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS


ROOT = Path(__file__).resolve().parents[1]


class Phase24GeneratedRuntimeLifecycleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tests_dir = str(ROOT / "tests")
        if tests_dir not in sys.path:
            sys.path.insert(0, tests_dir)
        import test_v237_production_artifact_acceptance as artifact

        cls._chain = staticmethod(artifact._chain_v237_artifacts)
        cls._private_db = staticmethod(artifact._private_db)
        cls.agent_src, cls.executor_src = artifact._chain_v237_artifacts()
        cls.agent_sha256 = hashlib.sha256(cls.agent_src.encode()).hexdigest()
        cls.executor_sha256 = hashlib.sha256(cls.executor_src.encode()).hexdigest()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="infraops-p24-rt-", ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        os.chmod(self.base, 0o700)

    def test_artifact_hashes_match_upgrade_chain_files(self):
        hashes = p24.hash_upgrade_chain_artifacts(
            agent_src=self.agent_src, executor_src=self.executor_src
        )
        self.assertEqual(hashes["agent_sha256"], self.agent_sha256)
        self.assertEqual(hashes["executor_sha256"], self.executor_sha256)
        work = self.base / "artifacts"
        work.mkdir(mode=0o700)
        app_path = work / "app.py"
        exe_path = work / "executor.py"
        app_path.write_text(self.agent_src, encoding="utf-8")
        exe_path.write_text(self.executor_src, encoding="utf-8")
        self.assertEqual(
            hashlib.sha256(app_path.read_bytes()).hexdigest(), self.agent_sha256
        )
        self.assertEqual(
            hashlib.sha256(exe_path.read_bytes()).hexdigest(), self.executor_sha256
        )

    def test_crash_restart_blocks_duplicate_claim_for_same_dispatch(self):
        """Generated-process crash boundary: claim ledger blocks duplicate mutation."""
        from resolver import execution_admission as admission
        from resolver import phase23_acceptance as p23

        db = self.base / "agent.sqlite"
        db.touch()
        os.chmod(db, 0o600)
        with sqlite3.connect(db) as conn:
            conn.execute(
                "CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL)"
            )
            conn.execute(
                "INSERT INTO resolver_settings VALUES (1,?)",
                (json.dumps({"emergency_stop": False, "auto_mode": "full"}),),
            )
        admission.ensure_execution_schema(db)
        dispatch = "a" * 64
        with p23.IsolatedExternalApp() as app:
            with patch.object(admission, "unified_executor_stop_active", return_value=False), patch.object(
                admission, "trusted_agent_database", return_value=True
            ):
                first = p24.claim_or_reject_duplicate(
                    database=db,
                    dispatch=dispatch,
                    incident="INC-CRASH24",
                    generation=1,
                    target="http:external-app",
                    fence_token=3,
                    operation="http_recover",
                    before_state={"ActiveState": "failed"},
                    executor_id="phase24-crash:1",
                )
                self.assertEqual(first.get("status"), "claimed", first)
                # Simulate worker mutation after claim.
                transport = p24.HttpAppStartTransport(app)
                applied = transport.apply(dispatch)
                self.assertEqual(applied.outcome, "confirmed_applied")
                self.assertEqual(app.mutation_count, 1)
                # Crash/restart: same dispatch must not claim again → no second mutation.
                second = p24.claim_or_reject_duplicate(
                    database=db,
                    dispatch=dispatch,
                    incident="INC-CRASH24",
                    generation=1,
                    target="http:external-app",
                    fence_token=3,
                    operation="http_recover",
                    before_state={"ActiveState": "failed"},
                    executor_id="phase24-crash:2",
                )
                self.assertEqual(second.get("status"), "rejected")
                self.assertEqual(second.get("reason"), "duplicate_dispatch")
                if second.get("status") == "claimed":
                    transport.apply(dispatch)
                self.assertEqual(app.mutation_count, 1)
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})

    def test_dns_multi_step_not_primary_recover_helper(self):
        """DNS→app path uses claims; recover_external_app_once is not the driver."""
        from resolver import execution_admission as admission

        db = self.base / "agent2.sqlite"
        db.touch()
        os.chmod(db, 0o600)
        with sqlite3.connect(db) as conn:
            conn.execute(
                "CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL)"
            )
            conn.execute(
                "INSERT INTO resolver_settings VALUES (1,?)",
                (json.dumps({"emergency_stop": False, "auto_mode": "full"}),),
            )
        admission.ensure_execution_schema(db)
        with patch.object(admission, "unified_executor_stop_active", return_value=False), patch.object(
            admission, "trusted_agent_database", return_value=True
        ), patch.object(p24, "unified_executor_stop_active", return_value=False):
            result = p24.multi_step_dns_fail_recover_then_app(
                dns_name="runtime.phase24.test.",
                dns_answer="10.24.8.1",
                wrong_answer="10.24.8.8",
                dispatch="b" * 64,
                claim_database=db,
                incident="INC-DNS24",
                generation=1,
                fence_token=7,
                executor_id="phase24-rt:1",
                emergency_stop_active=False,
            )
        self.assertEqual(result["status"], "ok", result)
        self.assertIn("claim", result)
        self.assertEqual(result["claim"].get("status"), "claimed")
        self.assertTrue(result["duplicate_blocked"])


if __name__ == "__main__":
    unittest.main()
