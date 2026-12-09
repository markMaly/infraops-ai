"""Enrollment lifecycle: trusted acceptance + isolated enrollments; registries empty."""
from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from resolver import enrollment_lifecycle as enroll
from resolver import software_rollback_contracts as contracts
from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS


class EnrollmentLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        os.chmod(self.base, 0o700)
        self.db = str((self.base / "enroll.db").resolve())

    def test_default_fail_closed(self):
        status = enroll.list_unenrolled_software()
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})
        self.assertFalse(status["can_auto_enroll"])
        self.assertEqual(status["enrollment_default"], "fail_closed")

    def test_list_supported_contracts(self):
        rows = enroll.list_supported_contracts()
        self.assertTrue(any(r["target"] == "systemd-enrolled-start" for r in rows))

    def _acceptance(self, **overrides):
        spec = contracts.SOFTWARE_ROLLBACK_SPECS[("systemd-enrolled-start", "v1")]
        digest = contracts.contract_sha256(enroll.spec_payload("systemd-enrolled-start", "v1", spec))
        now = time.time()
        payload = {
            "accepted": True,
            "target": "systemd-enrolled-start",
            "contract_version": "v1",
            "release_sha": "a" * 64,
            "device_id": "device-1",
            "resource_id": "systemd:infraops-agent.service",
            "operation": "start",
            "operator": "ops@example.com",
            "accepted_at": now - 5,
            "expires_at": now + 3600,
            "test_evidence": {"verified": True},
            "contract_sha256": digest,
        }
        payload.update(overrides)
        path = self.base / "accept.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
        os.chmod(path, 0o600)
        return path, digest

    def test_enroll_and_revoke(self):
        path, digest = self._acceptance()
        result = enroll.enroll(
            enrollment_database=self.db,
            acceptance_path=str(path.resolve()),
            expected_release_sha="a" * 64,
            expected_device_id="device-1",
            expected_resource_id="systemd:infraops-agent.service",
            expected_operation="start",
            expected_contract_version="v1",
        )
        self.assertEqual(result["status"], "enrolled")
        self.assertEqual(result["contract_sha256"], digest)
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        rows = enroll.list_enrollments(self.db)
        self.assertEqual(len(rows), 1)
        enroll.revoke_enrollment(self.db, rows[0]["id"])
        self.assertFalse(
            enroll.is_operation_enrolled(
                self.db,
                target="systemd-enrolled-start",
                version="v1",
                resource_id="systemd:infraops-agent.service",
                operation="start",
                device_id="device-1",
            )
        )

    def test_expired_acceptance(self):
        path, _ = self._acceptance(accepted_at=1.0, expires_at=2.0)
        result = enroll.validate_acceptance_evidence(
            str(path.resolve()),
            expected_release_sha="a" * 64,
            expected_device_id="device-1",
            expected_resource_id="systemd:infraops-agent.service",
            expected_operation="start",
            expected_contract_version="v1",
            now=time.time(),
        )
        self.assertEqual(result["reason"], "acceptance_expired_or_future")

    def test_evaluate_requires_authoritative_fields(self):
        result = enroll.evaluate_enrollment_request(
            {"target": "systemd-enrolled-start", "version": "v1"},
            acceptance_path="/tmp/x",
        )
        self.assertEqual(result["reason"], "authoritative_fields_required")

    def test_reject_when_registry_not_empty(self):
        path, _ = self._acceptance()
        with mock.patch.object(enroll, "PRODUCTION_ROLLBACK_ADAPTERS", {"sentinel": object()}):
            result = enroll.validate_acceptance_evidence(
                str(path.resolve()),
                expected_release_sha="a" * 64,
                expected_device_id="device-1",
                expected_resource_id="systemd:infraops-agent.service",
                expected_operation="start",
                expected_contract_version="v1",
            )
        self.assertEqual(result["reason"], "registry_not_empty")
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})


if __name__ == "__main__":
    unittest.main()
