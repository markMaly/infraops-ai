"""Enrollment lifecycle stays fail-closed; registries remain empty."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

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

    def test_reject_invalid_request_shapes(self):
        self.assertEqual(
            enroll.evaluate_enrollment_request("nope")["reason"],
            "invalid_request",
        )
        self.assertEqual(
            enroll.evaluate_enrollment_request({"target": 1, "version": "v1", "contract_sha256": "a" * 64})[
                "reason"
            ],
            "identity_required",
        )
        self.assertEqual(
            enroll.evaluate_enrollment_request(
                {"target": "systemd-enrolled-start", "version": "v1", "contract_sha256": "not-hex"}
            )["reason"],
            "contract_sha_required",
        )
        self.assertEqual(
            enroll.evaluate_enrollment_request(
                {"target": "unknown-thing", "version": "v1", "contract_sha256": "b" * 64}
            )["reason"],
            "unknown_software_contract",
        )

    def test_reject_bad_acceptance_artifacts(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            missing = enroll.evaluate_enrollment_request(
                {
                    "target": "systemd-enrolled-start",
                    "version": "v1",
                    "contract_sha256": "c" * 64,
                },
                acceptance_path=str((base / "missing.json").resolve()),
            )
            self.assertEqual(missing["reason"], "acceptance_missing")

            bad = base / "bad.json"
            bad.write_text("{not-json", encoding="utf-8")
            unreadable = enroll.evaluate_enrollment_request(
                {
                    "target": "systemd-enrolled-start",
                    "version": "v1",
                    "contract_sha256": "c" * 64,
                },
                acceptance_path=str(bad.resolve()),
            )
            self.assertEqual(unreadable["reason"], "acceptance_unreadable")

            mismatch = base / "mismatch.json"
            mismatch.write_text(
                json.dumps({"contract_sha256": "d" * 64, "accepted": True}),
                encoding="utf-8",
            )
            bad_hash = enroll.evaluate_enrollment_request(
                {
                    "target": "systemd-enrolled-start",
                    "version": "v1",
                    "contract_sha256": "c" * 64,
                },
                acceptance_path=str(mismatch.resolve()),
            )
            self.assertEqual(bad_hash["reason"], "acceptance_mismatch")

            not_accepted = base / "not_accepted.json"
            not_accepted.write_text(
                json.dumps({"contract_sha256": "c" * 64, "accepted": False}),
                encoding="utf-8",
            )
            denied = enroll.evaluate_enrollment_request(
                {
                    "target": "systemd-enrolled-start",
                    "version": "v1",
                    "contract_sha256": "c" * 64,
                },
                acceptance_path=str(not_accepted.resolve()),
            )
            self.assertEqual(denied["reason"], "not_accepted")
            self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})

    def test_reject_when_registry_not_empty(self):
        # Patch only the module-local import; never mutate production registries.
        with mock.patch.object(enroll, "PRODUCTION_ROLLBACK_ADAPTERS", {"sentinel": object()}):
            result = enroll.evaluate_enrollment_request(
                {
                    "target": "systemd-enrolled-start",
                    "version": "v1",
                    "contract_sha256": "e" * 64,
                }
            )
        self.assertEqual(result["reason"], "registry_not_empty")
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})


if __name__ == "__main__":
    unittest.main()
