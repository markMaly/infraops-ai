"""Phase XXI: multi-step DNS→app trusted runtime plan enrollment + acceptance."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from resolver import enrollment_lifecycle as enroll
from resolver import mode1_runtime_registration as mode1
from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS
from resolver import software_rollback_contracts as contracts


PLAN = "dns-then-app-start-v1"


def _verifier(state):
    def verify(phase):
        return {
            "source": "local_reader",
            "observed": time.time(),
            "observed_state": dict(state),
        }

    return verify


class Phase21MultiStepEnrollmentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="infraops-p21-ms-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        os.chmod(self.base, 0o700)
        self.enroll_db = self.base / "enroll.sqlite"
        self.enroll_db.touch()
        os.chmod(self.enroll_db, 0o600)
        self.ledger = str((self.base / "ledger.sqlite").resolve())
        self.release = "a" * 40
        self.artifact = "b" * 64
        self.device = "app1"
        self.digest = enroll.computed_contract_digest(PLAN, "v1")
        self.assertIsInstance(self.digest, str)

    def _acceptance(self) -> Path:
        now = time.time()
        path = self.base / "accept-plan.json"
        path.write_text(
            json.dumps(
                {
                    "accepted": True,
                    "target": PLAN,
                    "contract_version": "v1",
                    "release_commit_sha": self.release,
                    "artifact_sha256": self.artifact,
                    "device_id": self.device,
                    "resource_id": f"plan:{PLAN}",
                    "operation": "execute_plan",
                    "operator": "ops@example.com",
                    "accepted_at": now - 5,
                    "expires_at": now + 3600,
                    "test_evidence": {
                        "verified": True,
                        "suite": "phase21-multi-step",
                        "observed_at": now - 1,
                        "operator": "ops@example.com",
                    },
                    "contract_sha256": self.digest,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(path, 0o600)
        return path

    def _fence_db(self, plan_id: str, tokens: list[int]) -> str:
        path = self.base / "fences.sqlite"
        plan = contracts.SOFTWARE_MULTI_STEP_SPECS[PLAN]
        with sqlite3.connect(path) as db:
            db.execute(
                """CREATE TABLE platform_fences (
                    token INTEGER PRIMARY KEY, dispatch TEXT, target TEXT, owner TEXT, scope TEXT,
                    state TEXT, incident TEXT, generation INTEGER, operation TEXT, contract_version TEXT)"""
            )
            db.execute(
                "CREATE TABLE recovery_reservations (target TEXT, incident TEXT, generation INTEGER, dispatch TEXT, state TEXT)"
            )
            for index, step in enumerate(plan["steps"]):
                if step.get("reversible") is not True:
                    continue
                token = tokens[index]
                step_dispatch = hashlib.sha256(f"{plan_id}:{step['step_id']}".encode()).hexdigest()
                target = f"plan:{PLAN}:{step['step_id']}"
                db.execute(
                    "INSERT INTO platform_fences VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (
                        token,
                        step_dispatch,
                        target,
                        "exec",
                        "single_target",
                        "active",
                        "INC-MS",
                        1,
                        step["operation"],
                        "v1",
                    ),
                )
                db.execute(
                    "INSERT INTO recovery_reservations VALUES (?,?,?,?,?)",
                    (target, "INC-MS", 1, step_dispatch, "claimed"),
                )
        os.chmod(path, 0o600)
        return str(path.resolve())

    def test_unenrolled_plan_blocked_and_registries_empty(self):
        plan = contracts.SOFTWARE_MULTI_STEP_SPECS[PLAN]
        steps = [lambda: {"status": "verified", "outcome": "verified"} for _ in plan["steps"]]
        blocked = mode1.execute_mode1_enrolled_multi_step(
            plan_name=PLAN,
            steps=steps,
            stop_clear=lambda: True,
            ledger_database=self.ledger,
            plan_id="1" * 64,
            incident="INC-MS",
            generation=1,
            fence_database=str((self.base / "empty-fence.sqlite").resolve()),
            enrollment_database=self.enroll_db,
            device_id=self.device,
            release_commit_sha=self.release,
        )
        self.assertEqual(blocked["status"], "blocked")
        self.assertNotEqual(blocked.get("outcome"), "verified")
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})

    def test_enrolled_dns_then_app_reaches_verified(self):
        enrolled = mode1.register_isolated_multi_step_plan(
            enrollment_database=self.enroll_db,
            acceptance_path=self._acceptance(),
            expected_release_commit_sha=self.release,
            expected_artifact_sha256=self.artifact,
            expected_device_id=self.device,
            expected_plan_name=PLAN,
        )
        self.assertEqual(enrolled.get("status"), "enrolled", enrolled)
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})

        plan = contracts.SOFTWARE_MULTI_STEP_SPECS[PLAN]
        plan_id = "2" * 64
        tokens = [0] * len(plan["steps"])
        healthy = {"healthy": True, "ActiveState": "active"}
        verifiers = [None] * len(plan["steps"])
        steps = []
        for index, step in enumerate(plan["steps"]):
            if step.get("reversible") is True:
                tokens[index] = 40 + index
                verifiers[index] = _verifier(healthy)
                steps.append(
                    lambda: {
                        "status": "verified",
                        "outcome": "verified",
                        "expected_state": dict(healthy),
                    }
                )
            else:
                steps.append(
                    lambda: {
                        "status": "verified",
                        "outcome": "verified",
                        "expected_state": {"healthy": True},
                    }
                )

        fence = self._fence_db(plan_id, tokens)
        result = mode1.execute_mode1_enrolled_multi_step(
            plan_name=PLAN,
            steps=steps,
            stop_clear=lambda: True,
            ledger_database=self.ledger,
            plan_id=plan_id,
            incident="INC-MS",
            generation=1,
            fence_database=fence,
            step_fence_tokens=tokens,
            independent_step_verifiers=verifiers,
            enrollment_database=self.enroll_db,
            device_id=self.device,
            release_commit_sha=self.release,
        )
        self.assertEqual(result.get("status"), "verified", result)
        self.assertEqual(result.get("outcome"), "verified")
        self.assertTrue(result.get("production_registries_empty"))
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})
        self.assertEqual(len(result.get("completed") or []), len(plan["steps"]))


if __name__ == "__main__":
    unittest.main()
