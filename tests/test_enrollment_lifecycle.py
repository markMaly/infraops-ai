"""Enrollment lifecycle: trusted acceptance + isolated enrollments; registries empty."""
from __future__ import annotations

import json
import os
import stat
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
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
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
        self.assertTrue(any(r["target"] == "dns-then-app-start-v1" for r in rows))

    def test_acceptance_requirements_paths(self):
        ok = enroll.acceptance_requirements("systemd-enrolled-start", "v1")
        self.assertIn("computed_contract_sha256", ok)
        multi = enroll.acceptance_requirements("dns-then-app-start-v1", "v1")
        self.assertIn("computed_contract_sha256", multi)
        unknown = enroll.acceptance_requirements("nope", "v1")
        self.assertEqual(unknown["reason"], "unknown_software_contract")

    def _acceptance(self, **overrides):
        spec = contracts.SOFTWARE_ROLLBACK_SPECS[("systemd-enrolled-start", "v1")]
        digest = enroll.computed_contract_digest("systemd-enrolled-start", "v1")
        now = time.time()
        payload = {
            "accepted": True,
            "target": "systemd-enrolled-start",
            "contract_version": "v1",
            "release_commit_sha": "a" * 40,
            "artifact_sha256": "b" * 64,
            "device_id": "device-1",
            "resource_id": "systemd:infraops-agent.service",
            "operation": "start",
            "operator": "ops@example.com",
            "accepted_at": now - 5,
            "expires_at": now + 3600,
            "test_evidence": {"verified": True, "suite": "enroll", "observed_at": time.time()-1, "operator": "ops@example.com"},
            "contract_sha256": digest,
        }
        payload.update(overrides)
        path = self.base / ("accept-%s.json" % abs(hash(json.dumps(overrides, sort_keys=True))) )
        path.write_text(json.dumps(payload), encoding="utf-8")
        os.chmod(path, 0o600)
        return path, digest

    def test_enroll_suspend_revalidate_revoke(self):
        path, digest = self._acceptance()
        result = enroll.enroll(
            enrollment_database=self.db,
            acceptance_path=str(path.resolve()),
            expected_release_commit_sha="a" * 40,
            expected_artifact_sha256="b" * 64,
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
        eid = rows[0]["id"]
        inspected = enroll.inspect_enrollment(self.db, eid)
        self.assertEqual(inspected["status"], "ok")
        self.assertEqual(inspected["operator"], "ops@example.com")
        self.assertEqual(enroll.inspect_enrollment(self.db, 99999)["status"], "not_found")

        active = enroll.revalidate_enrollment(self.db, eid)
        self.assertEqual(active["status"], "active")

        suspended = enroll.suspend_enrollment(self.db, eid)
        self.assertEqual(suspended["state"], "suspended")
        self.assertEqual(enroll.revalidate_enrollment(self.db, eid)["reason"], "suspended")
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

        # Re-enroll to active then revoke.
        enroll.enroll(
            enrollment_database=self.db,
            acceptance_path=str(path.resolve()),
            expected_release_commit_sha="a" * 40,
            expected_artifact_sha256="b" * 64,
            expected_device_id="device-1",
            expected_resource_id="systemd:infraops-agent.service",
            expected_operation="start",
            expected_contract_version="v1",
        )
        enroll.revoke_enrollment(self.db, eid)
        self.assertEqual(enroll.revalidate_enrollment(self.db, eid)["reason"], "revoked")
        self.assertEqual(enroll.suspend_enrollment(self.db, 99999)["status"], "not_found")

    def test_revalidate_expired(self):
        path, _ = self._acceptance()
        enroll.enroll(
            enrollment_database=self.db,
            acceptance_path=str(path.resolve()),
            expected_release_commit_sha="a" * 40,
            expected_artifact_sha256="b" * 64,
            expected_device_id="device-1",
            expected_resource_id="systemd:infraops-agent.service",
            expected_operation="start",
            expected_contract_version="v1",
        )
        eid = enroll.list_enrollments(self.db)[0]["id"]
        expired = enroll.revalidate_enrollment(self.db, eid, now=time.time() + 10_000)
        self.assertEqual(expired["reason"], "expired")
        self.assertEqual(enroll.revalidate_enrollment(self.db, 99999)["status"], "not_found")

    def test_validate_rejection_matrix(self):
        self.assertEqual(
            enroll.validate_acceptance_evidence(
                "/x",
                expected_release_sha="not-hex",
                expected_device_id="device-1",
                expected_resource_id="r",
                expected_operation="start",
                expected_contract_version="v1",
            )["reason"],
            "release_commit_sha_required",
        )
        self.assertEqual(
            enroll.validate_acceptance_evidence(
                "/x",
                expected_release_commit_sha="a" * 40,
            expected_artifact_sha256="b" * 64,
                expected_device_id="",
                expected_resource_id="r",
                expected_operation="start",
                expected_contract_version="v1",
            )["reason"],
            "device_id_required",
        )
        # Relative path
        self.assertEqual(
            enroll.validate_acceptance_evidence(
                "relative.json",
                expected_release_commit_sha="a" * 40,
            expected_artifact_sha256="b" * 64,
                expected_device_id="device-1",
                expected_resource_id="r",
                expected_operation="start",
                expected_contract_version="v1",
            )["reason"],
            "acceptance_not_absolute",
        )
        # Missing file
        missing = enroll.validate_acceptance_evidence(
            str((self.base / "missing.json").resolve()),
            expected_release_commit_sha="a" * 40,
            expected_artifact_sha256="b" * 64,
            expected_device_id="device-1",
            expected_resource_id="r",
            expected_operation="start",
            expected_contract_version="v1",
        )
        self.assertEqual(missing["reason"], "acceptance_missing")

        # Symlink forbidden
        real = self.base / "real.json"
        real.write_text("{}", encoding="utf-8")
        os.chmod(real, 0o600)
        link = self.base / "link.json"
        try:
            link.symlink_to(real)
        except OSError:
            self.skipTest("symlink privilege unavailable")
        self.assertEqual(
            enroll.validate_acceptance_evidence(
                str(link.absolute()),
                expected_release_commit_sha="a" * 40,
            expected_artifact_sha256="b" * 64,
                expected_device_id="device-1",
                expected_resource_id="r",
                expected_operation="start",
                expected_contract_version="v1",
            )["reason"],
            "acceptance_symlink_forbidden",
        )

        # Directory not regular
        folder = self.base / "dir"
        folder.mkdir()
        self.assertEqual(
            enroll.validate_acceptance_evidence(
                str(folder.resolve()),
                expected_release_commit_sha="a" * 40,
            expected_artifact_sha256="b" * 64,
                expected_device_id="device-1",
                expected_resource_id="r",
                expected_operation="start",
                expected_contract_version="v1",
            )["reason"],
            "acceptance_not_regular",
        )

        # Hardlink forbidden when possible
        hard = self.base / "hard.json"
        try:
            os.link(real, hard)
            os.chmod(hard, 0o600)
            reason = enroll.validate_acceptance_evidence(
                str(hard.resolve()),
                expected_release_commit_sha="a" * 40,
            expected_artifact_sha256="b" * 64,
                expected_device_id="device-1",
                expected_resource_id="r",
                expected_operation="start",
                expected_contract_version="v1",
            )["reason"]
            self.assertEqual(reason, "acceptance_hardlink_forbidden")
        except OSError:
            pass

        # Empty file size
        empty = self.base / "empty.json"
        empty.write_text("", encoding="utf-8")
        os.chmod(empty, 0o600)
        self.assertEqual(
            enroll.validate_acceptance_evidence(
                str(empty.resolve()),
                expected_release_commit_sha="a" * 40,
            expected_artifact_sha256="b" * 64,
                expected_device_id="device-1",
                expected_resource_id="r",
                expected_operation="start",
                expected_contract_version="v1",
            )["reason"],
            "acceptance_size",
        )

        # Unreadable JSON
        bad = self.base / "bad.json"
        bad.write_text("{not-json", encoding="utf-8")
        os.chmod(bad, 0o600)
        self.assertEqual(
            enroll.validate_acceptance_evidence(
                str(bad.resolve()),
                expected_release_commit_sha="a" * 40,
            expected_artifact_sha256="b" * 64,
                expected_device_id="device-1",
                expected_resource_id="r",
                expected_operation="start",
                expected_contract_version="v1",
            )["reason"],
            "acceptance_unreadable",
        )

        # Payload field mismatches
        cases = [
            ({"accepted": False}, "not_accepted"),
            ({"target": 1}, "identity_required"),
            ({"contract_version": "v2"}, "contract_version_mismatch"),
            ({"release_commit_sha": "b" * 40}, "release_commit_mismatch"),
            ({"artifact_sha256": "c" * 64}, "artifact_sha256_mismatch"),
            ({"device_id": "other"}, "device_mismatch"),
            ({"resource_id": "other"}, "resource_mismatch"),
            ({"operation": "stop"}, "operation_mismatch"),
            ({"operator": "bad operator!"}, "operator_required"),
            ({"accepted_at": "x"}, "acceptance_timestamps_required"),
            ({"test_evidence": {}}, "test_evidence_required"),
            ({"target": "unknown-contract"}, "unknown_software_contract"),
        ]
        for overrides, expected_reason in cases:
            path, _ = self._acceptance(**overrides)
            result = enroll.validate_acceptance_evidence(
                str(path.resolve()),
                expected_release_commit_sha="a" * 40,
            expected_artifact_sha256="b" * 64,
                expected_device_id="device-1",
                expected_resource_id="systemd:infraops-agent.service",
                expected_operation="start",
                expected_contract_version="v1",
            )
            self.assertEqual(result["reason"], expected_reason, overrides)

        # Multi-step target acceptance valid path
        plan_digest = enroll.computed_contract_digest("dns-then-app-start-v1", "v1")
        path, _ = self._acceptance(
            target="dns-then-app-start-v1",
            contract_version="v1",
            resource_id="plan:dns-then-app-start-v1",
            operation="execute_plan",
            contract_sha256=plan_digest,
        )
        multi = enroll.validate_acceptance_evidence(
            str(path.resolve()),
            expected_release_commit_sha="a" * 40,
            expected_artifact_sha256="b" * 64,
            expected_device_id="device-1",
            expected_resource_id="plan:dns-then-app-start-v1",
            expected_operation="execute_plan",
            expected_contract_version="v1",
        )
        self.assertEqual(multi["status"], "acceptance_valid")

        # enroll rejected propagates
        rejected = enroll.enroll(
            enrollment_database=self.db,
            acceptance_path=str(path.resolve()),
            expected_release_commit_sha="a" * 40,
            expected_artifact_sha256="b" * 64,
            expected_device_id="wrong",
            expected_resource_id="plan:dns-then-app-start-v1",
            expected_operation="execute_plan",
            expected_contract_version="v1",
        )
        self.assertFalse(rejected["enrolled"])

    def test_enrollment_db_guards(self):
        with self.assertRaisesRegex(ValueError, "enrollment_db_not_absolute"):
            enroll._enrollment_db(Path("relative.db"))
        unsafe = self.base / "unsafe.db"
        unsafe.write_text("", encoding="utf-8")
        os.chmod(unsafe, 0o666)
        if enroll._unix_perm_enforcement():
            with self.assertRaisesRegex(ValueError, "enrollment_db_untrusted"):
                enroll._enrollment_db(unsafe.resolve())
        not_file = self.base / "dir-db"
        not_file.mkdir()
        with self.assertRaisesRegex(ValueError, "enrollment_db_unsafe"):
            enroll._enrollment_db(not_file.resolve())
        link_db = self.base / "link.db"
        target_db = self.base / "target.db"
        target_db.write_text("", encoding="utf-8")
        try:
            link_db.symlink_to(target_db)
        except OSError:
            self.skipTest("symlink privilege unavailable")
        with self.assertRaisesRegex(ValueError, "enrollment_db_unsafe"):
            enroll._enrollment_db(link_db)

    def test_acceptance_parent_fail_closed(self):
        path, _ = self._acceptance()
        body = path.read_text(encoding="utf-8")

        real_parent = self.base / "real-parent"
        real_parent.mkdir()
        parent_link_dir = self.base / "plink"
        try:
            parent_link_dir.symlink_to(real_parent)
        except OSError:
            self.skipTest("symlink privilege unavailable")
        linked = parent_link_dir / "acc.json"
        linked.write_text(body, encoding="utf-8")
        os.chmod(linked, 0o600)
        with self.assertRaisesRegex(ValueError, "acceptance_parent_symlink"):
            enroll._trusted_acceptance_path(linked)

        if enroll._unix_perm_enforcement():
            writable_parent = self.base / "wparent"
            writable_parent.mkdir()
            mode = writable_parent.stat().st_mode
            os.chmod(writable_parent, (mode & ~stat.S_ISVTX) | 0o022)
            wpath = writable_parent / "acc.json"
            wpath.write_text(body, encoding="utf-8")
            os.chmod(wpath, 0o600)
            with self.assertRaisesRegex(ValueError, "acceptance_parent_writable"):
                enroll._trusted_acceptance_path(wpath.resolve())

    def test_expired_acceptance(self):
        path, _ = self._acceptance(accepted_at=1.0, expires_at=2.0)
        result = enroll.validate_acceptance_evidence(
            str(path.resolve()),
            expected_release_commit_sha="a" * 40,
            expected_artifact_sha256="b" * 64,
            expected_device_id="device-1",
            expected_resource_id="systemd:infraops-agent.service",
            expected_operation="start",
            expected_contract_version="v1",
            now=time.time(),
        )
        self.assertEqual(result["reason"], "acceptance_expired_or_future")

    def test_evaluate_enrollment_request_paths(self):
        self.assertEqual(enroll.evaluate_enrollment_request("nope")["reason"], "invalid_request")
        self.assertEqual(
            enroll.evaluate_enrollment_request({"target": 1, "version": "v1"})["reason"],
            "identity_required",
        )
        pending = enroll.evaluate_enrollment_request(
            {"target": "systemd-enrolled-start", "version": "v1"}
        )
        self.assertEqual(pending["status"], "pending_acceptance")
        self.assertEqual(
            enroll.evaluate_enrollment_request(
                {"target": "systemd-enrolled-start", "version": "v1"},
                acceptance_path="/tmp/x",
            )["reason"],
            "authoritative_fields_required",
        )
        path, digest = self._acceptance()
        ok = enroll.evaluate_enrollment_request(
            {
                "target": "systemd-enrolled-start",
                "version": "v1",
                "expected_release_commit_sha": "a" * 40,
                "expected_artifact_sha256": "b" * 64,
                "expected_device_id": "device-1",
                "expected_resource_id": "systemd:infraops-agent.service",
                "expected_operation": "start",
            },
            acceptance_path=str(path.resolve()),
        )
        self.assertEqual(ok["status"], "acceptance_valid")
        self.assertEqual(ok["contract_sha256"], digest)

    def test_reject_when_registry_not_empty(self):
        path, _ = self._acceptance()
        with mock.patch.object(enroll, "PRODUCTION_ROLLBACK_ADAPTERS", {"sentinel": object()}):
            result = enroll.validate_acceptance_evidence(
                str(path.resolve()),
                expected_release_commit_sha="a" * 40,
            expected_artifact_sha256="b" * 64,
                expected_device_id="device-1",
                expected_resource_id="systemd:infraops-agent.service",
                expected_operation="start",
                expected_contract_version="v1",
            )
        self.assertEqual(result["reason"], "registry_not_empty")
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})


if __name__ == "__main__":
    unittest.main()
