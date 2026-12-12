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

    def test_spec_payload(self):
        spec = contracts.SOFTWARE_ROLLBACK_SPECS[("systemd-enrolled-start", "v1")]
        payload = enroll.spec_payload("systemd-enrolled-start", "v1", spec)
        self.assertEqual(payload["contract_id"], "systemd-enrolled-start")
        self.assertEqual(payload["contract_version"], "v1")
        self.assertIn("start", payload["operations"])

    def test_parent_path_and_evidence_fail_closed(self):
        path, _ = self._acceptance()
        body = path.read_text(encoding="utf-8")
        real_parent = self.base / "real-parent"
        real_parent.mkdir()
        parent_link = self.base / "plink"
        parent_link.symlink_to(real_parent)
        linked = parent_link / "acc.json"
        linked.write_text(body, encoding="utf-8")
        os.chmod(linked, 0o600)
        with self.assertRaisesRegex(ValueError, "acceptance_parent_symlink"):
            enroll._trusted_acceptance_path(linked)

        writable = self.base / "wparent"
        writable.mkdir()
        mode = writable.stat().st_mode
        os.chmod(writable, (mode & ~stat.S_ISVTX) | 0o022)
        wpath = writable / "acc.json"
        wpath.write_text(body, encoding="utf-8")
        os.chmod(wpath, 0o600)
        with self.assertRaisesRegex(ValueError, "acceptance_parent_writable"):
            enroll._trusted_acceptance_path(wpath.resolve())

        self.assertEqual(enroll._validate_test_evidence("x"), "test_evidence_required")
        self.assertEqual(enroll._validate_test_evidence({"verified": False}), "test_evidence_required")
        self.assertEqual(
            enroll._validate_test_evidence({"verified": True}),
            "test_evidence_missing_suite",
        )
        self.assertEqual(
            enroll._validate_test_evidence(
                {"verified": True, "suite": "s", "observed_at": "x", "operator": "ops@example.com"}
            ),
            "test_evidence_invalid_timestamp",
        )
        self.assertEqual(
            enroll._validate_test_evidence(
                {"verified": True, "suite": "", "observed_at": 1.0, "operator": "ops@example.com"}
            ),
            "test_evidence_suite_required",
        )
        self.assertEqual(
            enroll._validate_test_evidence(
                {"verified": True, "suite": "s", "observed_at": 1.0, "operator": "bad operator"}
            ),
            "test_evidence_operator_required",
        )

    def test_release_identity_and_artifact_guards(self):
        path, _ = self._acceptance()
        confused = enroll.validate_acceptance_evidence(
            str(path.resolve()),
            expected_release_sha="f" * 64,
            expected_device_id="device-1",
            expected_resource_id="systemd:infraops-agent.service",
            expected_operation="start",
            expected_contract_version="v1",
        )
        self.assertEqual(confused["reason"], "release_commit_sha_required_not_artifact_digest")
        bad_git = enroll.validate_acceptance_evidence(
            str(path.resolve()),
            expected_release_sha="not-a-sha",
            expected_device_id="device-1",
            expected_resource_id="systemd:infraops-agent.service",
            expected_operation="start",
            expected_contract_version="v1",
        )
        self.assertEqual(bad_git["reason"], "release_commit_sha_required")
        bad_art = enroll.validate_acceptance_evidence(
            str(path.resolve()),
            expected_release_commit_sha="a" * 40,
            expected_artifact_sha256="zz",
            expected_device_id="device-1",
            expected_resource_id="systemd:infraops-agent.service",
            expected_operation="start",
            expected_contract_version="v1",
        )
        self.assertEqual(bad_art["reason"], "artifact_sha256_invalid")

        # Payload with legacy release_sha digest alone.
        legacy, _ = self._acceptance(**{"release_commit_sha": None, "release_sha": "c" * 64})
        legacy_payload = json.loads(legacy.read_text(encoding="utf-8"))
        legacy_payload.pop("release_commit_sha", None)
        legacy_payload["release_sha"] = "c" * 64
        legacy.write_text(json.dumps(legacy_payload), encoding="utf-8")
        os.chmod(legacy, 0o600)
        legacy_rej = enroll.validate_acceptance_evidence(
            str(legacy.resolve()),
            expected_release_commit_sha="a" * 40,
            expected_artifact_sha256="b" * 64,
            expected_device_id="device-1",
            expected_resource_id="systemd:infraops-agent.service",
            expected_operation="start",
            expected_contract_version="v1",
        )
        self.assertEqual(legacy_rej["reason"], "release_commit_sha_required_not_artifact_digest")

        # Missing artifact in payload when caller does not pin one.
        no_art, _ = self._acceptance()
        payload = json.loads(no_art.read_text(encoding="utf-8"))
        payload.pop("artifact_sha256", None)
        no_art.write_text(json.dumps(payload), encoding="utf-8")
        os.chmod(no_art, 0o600)
        missing = enroll.validate_acceptance_evidence(
            str(no_art.resolve()),
            expected_release_commit_sha="a" * 40,
            expected_device_id="device-1",
            expected_resource_id="systemd:infraops-agent.service",
            expected_operation="start",
            expected_contract_version="v1",
        )
        self.assertEqual(missing["reason"], "artifact_sha256_required")

        # Invalid artifact in payload when caller does not pin.
        bad_payload, _ = self._acceptance(artifact_sha256="nothex")
        invalid = enroll.validate_acceptance_evidence(
            str(bad_payload.resolve()),
            expected_release_commit_sha="a" * 40,
            expected_device_id="device-1",
            expected_resource_id="systemd:infraops-agent.service",
            expected_operation="start",
            expected_contract_version="v1",
        )
        self.assertEqual(invalid["reason"], "artifact_sha256_invalid")

        clock_path, _ = self._acceptance(
            test_evidence={
                "verified": True,
                "suite": "clock",
                "observed_at": time.time() - 1,
                "operator": "ops@example.com",
            }
        )
        clock = enroll.validate_acceptance_evidence(
            str(clock_path.resolve()),
            expected_release_commit_sha="a" * 40,
            expected_artifact_sha256="b" * 64,
            expected_device_id="device-1",
            expected_resource_id="systemd:infraops-agent.service",
            expected_operation="start",
            expected_contract_version="v1",
            now=float("nan"),
        )
        self.assertEqual(clock["reason"], "invalid_clock")

    def test_revoke_reenroll_history_and_runtime_gate(self):
        path, digest = self._acceptance()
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
        self.assertEqual(
            enroll._set_state(self.db, eid, "not-a-state")["reason"],
            "invalid_state",
        )
        enroll.revoke_enrollment(self.db, eid, operator="ops@example.com")
        # Illegal transition from revoked via suspend.
        self.assertIn(
            "illegal_enrollment_transition",
            enroll.suspend_enrollment(self.db, eid)["reason"],
        )
        # Fresh acceptance identity can re-enroll after revoke.
        fresh, _ = self._acceptance(
            test_evidence={
                "verified": True,
                "suite": "reenroll",
                "observed_at": time.time() - 1,
                "operator": "ops@example.com",
            }
        )
        reenrolled = enroll.enroll(
            enrollment_database=self.db,
            acceptance_path=str(fresh.resolve()),
            expected_release_commit_sha="a" * 40,
            expected_artifact_sha256="b" * 64,
            expected_device_id="device-1",
            expected_resource_id="systemd:infraops-agent.service",
            expected_operation="start",
            expected_contract_version="v1",
        )
        self.assertEqual(reenrolled["status"], "enrolled")
        history = enroll.enrollment_history(self.db, eid)
        self.assertTrue(any(row["action"] == "re_enroll" for row in history))
        self.assertTrue(any(row["action"] == "revoked" for row in history))

        gate_ok = enroll.require_execution_enrollment(
            self.db,
            target="systemd-enrolled-start",
            version="v1",
            resource_id="systemd:infraops-agent.service",
            operation="start",
            device_id="device-1",
            release_commit_sha="a" * 40,
            contract_sha256=digest,
        )
        self.assertTrue(gate_ok["allowed"])
        self.assertEqual(
            enroll.require_execution_enrollment(
                self.db,
                target="systemd-enrolled-start",
                version="v1",
                resource_id="systemd:missing",
                operation="start",
                device_id="device-1",
            )["reason"],
            "not_enrolled",
        )
        enroll.suspend_enrollment(self.db, eid)
        self.assertEqual(
            enroll.require_execution_enrollment(
                self.db,
                target="systemd-enrolled-start",
                version="v1",
                resource_id="systemd:infraops-agent.service",
                operation="start",
                device_id="device-1",
            )["reason"],
            "suspended",
        )
        enroll.revoke_enrollment(self.db, eid)
        self.assertEqual(
            enroll.require_execution_enrollment(
                self.db,
                target="systemd-enrolled-start",
                version="v1",
                resource_id="systemd:infraops-agent.service",
                operation="start",
                device_id="device-1",
            )["reason"],
            "revoked",
        )

        # Re-enroll then expire / mismatch paths.
        path2, digest2 = self._acceptance(
            test_evidence={
                "verified": True,
                "suite": "gate2",
                "observed_at": time.time() - 1,
                "operator": "ops@example.com",
            }
        )
        enroll.enroll(
            enrollment_database=self.db,
            acceptance_path=str(path2.resolve()),
            expected_release_commit_sha="a" * 40,
            expected_artifact_sha256="b" * 64,
            expected_device_id="device-1",
            expected_resource_id="systemd:infraops-agent.service",
            expected_operation="start",
            expected_contract_version="v1",
        )
        self.assertEqual(
            enroll.require_execution_enrollment(
                self.db,
                target="systemd-enrolled-start",
                version="v1",
                resource_id="systemd:infraops-agent.service",
                operation="start",
                device_id="device-1",
                contract_sha256="0" * 64,
            )["reason"],
            "contract_digest_mismatch",
        )
        self.assertEqual(
            enroll.require_execution_enrollment(
                self.db,
                target="systemd-enrolled-start",
                version="v1",
                resource_id="systemd:infraops-agent.service",
                operation="start",
                device_id="device-1",
                release_commit_sha="9" * 40,
            )["reason"],
            "release_commit_mismatch",
        )
        self.assertEqual(
            enroll.require_execution_enrollment(
                self.db,
                target="systemd-enrolled-start",
                version="v1",
                resource_id="systemd:infraops-agent.service",
                operation="start",
                device_id="device-1",
                now=time.time() + 10_000,
            )["reason"],
            "expired",
        )
        missing_db = enroll.require_execution_enrollment(
            self.base / "missing-enroll.db",
            target="systemd-enrolled-start",
            version="v1",
            resource_id="systemd:infraops-agent.service",
            operation="start",
            device_id="device-1",
        )
        self.assertFalse(missing_db["allowed"])

        self.assertFalse(
            enroll.is_operation_enrolled(
                self.db,
                target="systemd-enrolled-start",
                version="v1",
                resource_id="systemd:never",
                operation="start",
                device_id="device-1",
            )
        )

    def test_additional_fail_closed_edges(self):
        # Git SHA via expected_release_sha alias.
        path, _ = self._acceptance(release_commit_sha="c" * 40)
        ok = enroll.validate_acceptance_evidence(
            str(path.resolve()),
            expected_release_sha="c" * 40,
            expected_artifact_sha256="b" * 64,
            expected_device_id="device-1",
            expected_resource_id="systemd:infraops-agent.service",
            expected_operation="start",
            expected_contract_version="v1",
        )
        self.assertEqual(ok["status"], "acceptance_valid")

        # World-writable acceptance file.
        wfile, _ = self._acceptance(
            test_evidence={
                "verified": True,
                "suite": "perms",
                "observed_at": time.time() - 1,
                "operator": "ops@example.com",
            }
        )
        os.chmod(wfile, 0o666)
        with self.assertRaisesRegex(ValueError, "acceptance_writable_by_others"):
            enroll._trusted_acceptance_path(wfile.resolve())

        # Oversized body after path trust (len(raw) gate).
        path2, _ = self._acceptance(
            test_evidence={
                "verified": True,
                "suite": "identity",
                "observed_at": time.time() - 1,
                "operator": "ops@example.com",
            }
        )
        with mock.patch.object(Path, "read_bytes", return_value=b"x" * (enroll.MAX_ACCEPTANCE_BYTES + 8)):
            oversized = enroll.validate_acceptance_evidence(
                str(path2.resolve()),
                expected_release_commit_sha="a" * 40,
                expected_artifact_sha256="b" * 64,
                expected_device_id="device-1",
                expected_resource_id="systemd:infraops-agent.service",
                expected_operation="start",
                expected_contract_version="v1",
            )
        self.assertEqual(oversized["reason"], "acceptance_size")

        # Mid-read identity change.
        path_id, _ = self._acceptance(
            test_evidence={
                "verified": True,
                "suite": "midread",
                "observed_at": time.time() - 1,
                "operator": "ops@example.com",
            }
        )
        real_lstat = Path.lstat
        seen = {"file_lstats": 0}

        def selective_lstat(self, *args, **kwargs):
            info = real_lstat(self)
            if self.resolve() == path_id.resolve():
                seen["file_lstats"] += 1
                # validate_acceptance: first post-trust lstat = before, next = after
                if seen["file_lstats"] >= 3:
                    altered = mock.Mock()
                    altered.st_size = info.st_size
                    altered.st_mtime_ns = info.st_mtime_ns + 99
                    altered.st_ino = info.st_ino
                    altered.st_mode = info.st_mode
                    altered.st_uid = info.st_uid
                    altered.st_nlink = info.st_nlink
                    return altered
            return info

        with mock.patch.object(Path, "lstat", selective_lstat):
            changed = enroll.validate_acceptance_evidence(
                str(path_id.resolve()),
                expected_release_commit_sha="a" * 40,
                expected_artifact_sha256="b" * 64,
                expected_device_id="device-1",
                expected_resource_id="systemd:infraops-agent.service",
                expected_operation="start",
                expected_contract_version="v1",
            )
        self.assertEqual(changed["reason"], "acceptance_identity_changed")

        # Caller hash mismatch.
        bad_hash, _ = self._acceptance(contract_sha256="0" * 64)
        mismatch = enroll.validate_acceptance_evidence(
            str(bad_hash.resolve()),
            expected_release_commit_sha="a" * 40,
            expected_artifact_sha256="b" * 64,
            expected_device_id="device-1",
            expected_resource_id="systemd:infraops-agent.service",
            expected_operation="start",
            expected_contract_version="v1",
        )
        self.assertEqual(mismatch["reason"], "caller_hash_mismatch")

        # Pending state gate (force DB state).
        path3, digest = self._acceptance(
            test_evidence={
                "verified": True,
                "suite": "pending",
                "observed_at": time.time() - 1,
                "operator": "ops@example.com",
            }
        )
        enroll.enroll(
            enrollment_database=self.db,
            acceptance_path=str(path3.resolve()),
            expected_release_commit_sha="a" * 40,
            expected_artifact_sha256="b" * 64,
            expected_device_id="device-1",
            expected_resource_id="systemd:infraops-agent.service",
            expected_operation="start",
            expected_contract_version="v1",
        )
        import sqlite3
        from contextlib import closing

        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("UPDATE software_enrollments SET state='pending'")
        self.assertEqual(
            enroll.require_execution_enrollment(
                self.db,
                target="systemd-enrolled-start",
                version="v1",
                resource_id="systemd:infraops-agent.service",
                operation="start",
                device_id="device-1",
                contract_sha256=digest,
            )["reason"],
            "state:pending",
        )

        # Empty file size rejection.
        empty = self.base / "empty.json"
        empty.write_text("", encoding="utf-8")
        os.chmod(empty, 0o600)
        with self.assertRaisesRegex(ValueError, "acceptance_size"):
            enroll._trusted_acceptance_path(empty.resolve())


if __name__ == "__main__":
    unittest.main()
