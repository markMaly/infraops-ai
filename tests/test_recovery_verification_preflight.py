"""Recovery verification, enrollment and multi-step preflight tests."""
from __future__ import annotations

from contextlib import closing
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


def _private_db(folder: Path, name: str = "agent.sqlite") -> Path:
    path = (folder / name).resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch()
    os.chmod(path, 0o600)
    return path


class RecoveryVerificationPreflightTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="infraops-verification-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        os.chmod(self.base, 0o700)
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})

    def _agent(self, name="agent.sqlite"):
        db = _private_db(self.base, name)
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
        return db

    @unittest.skipIf(os.name == "nt", "requires POSIX UID and mode-bit trust; mandatory on Linux")
    def test_aud001_verified_true_without_evidence_cannot_resolve(self):
        db = self._agent()
        dispatch = "1" * 64
        seed_isolated_claim_prerequisites(
            database=db,
            dispatch=dispatch,
            incident="INC-26-1",
            generation=1,
            target="http:external-app",
            fence_token=1,
            owner="p26",
            operation="start",
        )
        with real_clear_emergency_stop(stop_database=db, workdir=self.base):
            claim = p24.claim_or_reject_duplicate(
                database=db,
                dispatch=dispatch,
                incident="INC-26-1",
                generation=1,
                target="http:external-app",
                fence_token=1,
                operation="start",
                before_state={"ActiveState": "failed"},
                executor_id="p26:1",
            )
            self.assertEqual(claim.get("status"), "claimed", claim)
            # No verification payload ⇒ must not resolve as verified_automatic_repair.
            out = p24.finalize_verified_claim(
                database=db,
                dispatch=dispatch,
                executor_id="p26:1",
                fence_token=1,
                verification=None,
                mutation_outcome="confirmed_applied",
                contract_expected_state={"healthy": True, "ActiveState": "active"},
                contract_version="v1",
            )
            self.assertEqual(out.get("reason"), "verification_evidence_required")
            self.assertNotEqual((out.get("terminal") or {}).get("outcome"), "verified_automatic_repair")
            with closing(sqlite3.connect(db)) as conn:
                state = conn.execute(
                    "SELECT state FROM recovery_execution_claims WHERE dispatch=?",
                    (dispatch,),
                ).fetchone()[0]
            self.assertNotEqual(state, "resolved")

    def test_aud002_enrollment_required_for_software_adapter(self):
        denied = p24.execute_supported_software_adapter(
            adapter_id="http_external",
            transport=p24.HttpAppStartTransport(p23.IsolatedExternalApp()),
            dispatch="2" * 64,
            fence_token=1,
            fence_database=self.base / "f.sqlite",
            ledger_database=str(self.base / "l.sqlite"),
            incident="INC",
            generation=1,
            expected_owner="o",
            enrollment_database=None,  # type: ignore[arg-type]
            device_id="",
            release_commit_sha="",
            independent_verifier=lambda phase: {},
        )
        self.assertEqual(denied["status"], "blocked")
        self.assertEqual(denied["reason"], "enrollment_required")

    def test_aud006_http_evidence_uses_health_probe_not_transport_copy(self):
        with p23.IsolatedExternalApp() as app:
            app.recover()
            evidence = p24.http_independent_health_evidence(
                app,
                dispatch="3" * 64,
                incident="INC-26-6",
                generation=1,
                resource="http:external-app",
                operation="start",
                executor_id="p26:6",
                fence_token=3,
            )
        self.assertEqual(evidence["source"], "trusted_probe")
        self.assertEqual(evidence["verifier"], "http_get_health")
        self.assertTrue(evidence["ok"])
        self.assertEqual(evidence["observed_state"]["probe"], "GET /health")
        self.assertNotIn("from_transport", evidence)

    def test_aud004_shared_dispatch_or_fence_rejected(self):
        db = self.base / "not-opened.sqlite"
        blocked = p24.multi_step_dns_fail_recover_then_app(
            dns_name="x.phase26.test.",
            dns_answer="10.26.0.1",
            claim_database=db,
            incident="INC-26-S",
            generation=1,
            dns_dispatch="a" * 64,
            dns_fence_token=1,
            app_dispatch="a" * 64,
            app_fence_token=2,
            executor_id="p26:s",
            enrollment_revalidate=lab_enrollment_revalidate,
            test_stop_probe=lambda: False,
        )
        self.assertEqual(blocked["reason"], "shared_dispatch_forbidden")
        blocked2 = p24.multi_step_dns_fail_recover_then_app(
            dns_name="y.phase26.test.",
            dns_answer="10.26.0.2",
            claim_database=db,
            incident="INC-26-S2",
            generation=1,
            dns_dispatch="b" * 64,
            dns_fence_token=9,
            app_dispatch="c" * 64,
            app_fence_token=9,
            executor_id="p26:s2",
            enrollment_revalidate=lab_enrollment_revalidate,
            test_stop_probe=lambda: False,
        )
        self.assertEqual(blocked2["reason"], "shared_fence_forbidden")
        self.assertFalse(db.exists())

    def test_aud008_jira_isolated_lifecycle(self):
        with p23.IsolatedJiraLifecycle() as jira:
            out = p24.jira_lifecycle_against_isolated_service(
                base_url=jira.base_url,
                summary="Phase26 recurrence",
                labels=["fp-26", "phase26"],
                reopen=True,
            )
        self.assertEqual(out["status"], "ok", out)
        self.assertTrue(out["recurrence_handled"])
        self.assertFalse(out["production_jira"])


if __name__ == "__main__":
    unittest.main()
