"""Generated artifact and recovery claim lifecycle regressions."""
from __future__ import annotations

from contextlib import closing
import hashlib
import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_TESTS = Path(__file__).resolve().parent
if str(_TESTS) not in sys.path:
    sys.path.insert(0, str(_TESTS))
from recovery_authority_fixtures import (  # noqa: E402
    lab_enrollment_revalidate,
    real_clear_emergency_stop,
    seed_isolated_claim_prerequisites,
)
from resolver import execution_admission as admission  # noqa: E402
from resolver import runtime_acceptance as p23  # noqa: E402
from resolver import runtime_integration as p24  # noqa: E402
from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS  # noqa: E402
from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS  # noqa: E402


def _private_db(folder: Path, name: str) -> Path:
    path = (folder / name).resolve()
    path.touch()
    os.chmod(path, 0o600)
    return path


class GeneratedRecoveryClaimLifecycleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tests_dir = str(ROOT / "tests")
        if tests_dir not in sys.path:
            sys.path.insert(0, tests_dir)
        import test_v237_production_artifact_acceptance as artifact

        cls.agent_src, cls.executor_src = artifact._chain_v237_artifacts()
        cls.agent_sha256 = hashlib.sha256(cls.agent_src.encode()).hexdigest()
        cls.executor_sha256 = hashlib.sha256(cls.executor_src.encode()).hexdigest()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="infraops-p24-rt-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        os.chmod(self.base, 0o700)

    def test_artifact_hashes_match_upgrade_chain_files(self):
        hashes = p24.hash_upgrade_chain_artifacts(
            agent_src=self.agent_src, executor_src=self.executor_src
        )
        self.assertEqual(hashes["agent_sha256"], self.agent_sha256)
        self.assertEqual(hashes["executor_sha256"], self.executor_sha256)

    @unittest.skipIf(os.name == "nt", "requires POSIX UID and mode-bit trust; mandatory on Linux")
    def test_crash_restart_blocks_duplicate_claim_for_same_dispatch(self):
        db = _private_db(self.base, "agent.sqlite")
        with closing(sqlite3.connect(db)) as conn, conn:
            conn.execute("PRAGMA journal_mode=DELETE")
            conn.execute(
                "CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL)"
            )
            conn.execute(
                "INSERT INTO resolver_settings VALUES (1,?)",
                (json.dumps({"emergency_stop": False, "auto_mode": "full"}),),
            )
        admission.ensure_execution_schema(db)
        dispatch = "a" * 64
        seed_isolated_claim_prerequisites(
            database=db,
            dispatch=dispatch,
            incident="INC-CRASH24",
            generation=1,
            target="http:external-app",
            fence_token=3,
            owner="phase24-crash",
            operation="http_recover",
        )
        with real_clear_emergency_stop(stop_database=db, workdir=self.base):
            with p23.IsolatedExternalApp() as app:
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
                transport = p24.HttpAppStartTransport(app)
                self.assertEqual(transport.apply(dispatch).outcome, "confirmed_applied")
                self.assertEqual(app.mutation_count, 1)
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
                self.assertEqual(app.mutation_count, 1)
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})

    @unittest.skipIf(os.name == "nt", "requires POSIX UID and mode-bit trust; mandatory on Linux")
    def test_dns_multi_step_finalizes_claim(self):
        db = _private_db(self.base, "agent2.sqlite")
        with closing(sqlite3.connect(db)) as conn, conn:
            conn.execute("PRAGMA journal_mode=DELETE")
            conn.execute(
                "CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL)"
            )
            conn.execute(
                "INSERT INTO resolver_settings VALUES (1,?)",
                (json.dumps({"emergency_stop": False, "auto_mode": "full"}),),
            )
        admission.ensure_execution_schema(db)
        dns_dispatch = "b" * 64
        app_dispatch = "c" * 64
        seed_isolated_claim_prerequisites(
            database=db,
            dispatch=dns_dispatch,
            incident="INC-DNS24.dns",
            generation=1,
            target="dns:isolated-peer",
            fence_token=7,
            owner="phase24-rt",
            operation="dns_restore",
        )
        seed_isolated_claim_prerequisites(
            database=db,
            dispatch=app_dispatch,
            incident="INC-DNS24.app",
            generation=1,
            target="http:external-app",
            fence_token=8,
            owner="phase24-rt",
            operation="start",
        )
        with real_clear_emergency_stop(stop_database=db, workdir=self.base):
            result = p24.multi_step_dns_fail_recover_then_app(
                dns_name="runtime.phase24.test.",
                dns_answer="10.24.8.1",
                claim_database=db,
                incident="INC-DNS24",
                generation=1,
                dns_dispatch=dns_dispatch,
                dns_fence_token=7,
                app_dispatch=app_dispatch,
                app_fence_token=8,
                executor_id="phase24-rt:1",
                enrollment_revalidate=lab_enrollment_revalidate,
            )
        self.assertEqual(result["status"], "ok", result)
        self.assertEqual(result["claim"].get("status"), "claimed")
        self.assertEqual(result["claim_state"], "resolved")
        self.assertEqual(result["claim_states"]["dns"], "resolved")
        self.assertTrue(result["duplicate_blocked"])


if __name__ == "__main__":
    unittest.main()
