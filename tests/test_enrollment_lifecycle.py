"""Enrollment lifecycle stays fail-closed; registries remain empty."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from resolver import enrollment_lifecycle as enroll
from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS
from resolver.software_rollback_contracts import contract_sha256


class EnrollmentLifecycleTests(unittest.TestCase):
    def test_default_fail_closed(self):
        status = enroll.list_unenrolled_software()
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})
        self.assertFalse(status["can_auto_enroll"])
        self.assertEqual(status["enrollment_default"], "fail_closed")
        self.assertFalse(status["automatic_recovery_authorized"])

    def test_acceptance_valid_still_unenrolled(self):
        payload = {
            "target": "systemd-enrolled-start",
            "version": "v1",
            "contract_sha256": contract_sha256(
                {
                    "target": "systemd-enrolled-start",
                    "version": "v1",
                    "unit": "infraops-agent.service",
                    "operation": "start",
                    "rollback_operation": "stop_if_started_by_recovery",
                }
            ),
            "accepted": True,
        }
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "acceptance.json"
            path.write_text(json.dumps(payload), encoding="utf-8")
            result = enroll.evaluate_enrollment_request(
                {
                    "target": "systemd-enrolled-start",
                    "version": "v1",
                    "contract_sha256": payload["contract_sha256"],
                },
                acceptance_path=str(path.resolve()),
            )
        self.assertEqual(result["status"], "acceptance_valid_unenrolled")
        self.assertFalse(result["enrolled"])
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})

    def test_missing_acceptance_pending(self):
        result = enroll.evaluate_enrollment_request(
            {
                "target": "docker-enrolled-start",
                "version": "v1",
                "contract_sha256": "a" * 64,
            }
        )
        self.assertEqual(result["status"], "pending_acceptance")
        self.assertFalse(result["enrolled"])


if __name__ == "__main__":
    unittest.main()
