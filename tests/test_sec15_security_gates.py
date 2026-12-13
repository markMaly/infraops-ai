"""SEC-15 gate evaluator unit tests (no secrets).

AUD-R4-01: missing/malformed Crit/High evidence must fail closed (never → 0).
AUD-R4-09: mandatory SEC-13/14 suites fail when scenarios skip.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import sec15_security_gates as gates


def _clear_digest(
    *,
    critical=0,
    high=0,
    image_id="sha256:test",
    scanners=None,
    include_critical=True,
    include_high=True,
    extra_counts=None,
):
    counts = {}
    if include_critical:
        counts["CRITICAL"] = critical
    if include_high:
        counts["HIGH"] = high
    counts.setdefault("MEDIUM", 0)
    counts.setdefault("LOW", 0)
    if extra_counts:
        counts.update(extra_counts)
    trivy = {"severity_counts": counts}
    if scanners is not None:
        trivy["scanners"] = scanners
    else:
        trivy["scanners"] = ["vuln"]
    payload = {
        "trivy": trivy,
        "generated_at_utc": "2026-12-13T00:00:00Z",
    }
    if image_id is not None:
        payload["image"] = {"id": image_id}
    return payload


class Sec15GateEvaluatorTests(unittest.TestCase):
    def test_crit_high_cannot_be_accepted(self):
        findings = {
            "findings": [
                {
                    "id": "SEC15-H-1",
                    "severity": "high",
                    "title": "bad",
                    "status": "open",
                }
            ]
        }
        acceptances = {
            "accepted": [
                {
                    "id": "SEC15-H-1",
                    "severity": "high",
                    "rationale": "nope",
                    "accepted_by": "x",
                }
            ]
        }
        unresolved = gates._unresolved_crit_high(findings, acceptances)
        self.assertEqual(len(unresolved), 1)
        errors = gates._acceptance_records_valid(acceptances)
        self.assertTrue(any("crit_high" in e for e in errors))

    def test_medium_requires_explicit_acceptance(self):
        findings = {
            "findings": [
                {
                    "id": "SEC15-M-9",
                    "severity": "medium",
                    "title": "needs accept",
                    "status": "open",
                }
            ]
        }
        missing = gates._unaccepted_medium_low(findings, {"accepted": []})
        self.assertEqual(missing[0]["id"], "SEC15-M-9")
        accepted = gates._unaccepted_medium_low(
            findings,
            {
                "accepted": [
                    {
                        "id": "SEC15-M-9",
                        "severity": "medium",
                        "rationale": "ok",
                        "accepted_by": "sec",
                    }
                ]
            },
        )
        self.assertEqual(accepted, [])

    def test_evaluate_pass_shape_with_mocks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "deploy").mkdir()
            (root / "docs").mkdir()
            (root / "deploy" / "sec15-findings-register.json").write_text(
                json.dumps({"findings": []}), encoding="utf-8"
            )
            (root / "deploy" / "sec15-medium-low-acceptances.json").write_text(
                json.dumps({"accepted": [], "operator_approved": []}), encoding="utf-8"
            )
            (root / "docs" / "aud-r2-02-production-image-digest.json").write_text(
                json.dumps(_clear_digest()),
                encoding="utf-8",
            )
            digest_path = root / "docs" / "aud-r2-02-production-image-digest.json"
            suite_ok = {
                "ok": True,
                "mandatory": True,
                "executed": 1,
                "passed": 1,
                "failed": 0,
                "skipped": 0,
                "tests": 1,
                "failures": 0,
                "errors": 0,
            }
            with mock.patch.object(gates, "ROOT", root), mock.patch.object(
                gates, "FINDINGS_PATH", root / "deploy" / "sec15-findings-register.json"
            ), mock.patch.object(
                gates, "ACCEPTANCE_PATH", root / "deploy" / "sec15-medium-low-acceptances.json"
            ), mock.patch.object(
                gates, "TRIVY_DIGEST_PATH", digest_path
            ), mock.patch.object(
                gates,
                "_source_security",
                return_value={"status": "PASS", "findings": [], "incomplete": []},
            ), mock.patch.object(
                gates,
                "_run_unittest",
                side_effect=[suite_ok, suite_ok],
            ):
                result = gates.evaluate(tip_sha="deadbeef")
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["tip_sha"], "deadbeef")
        self.assertTrue(result["zero_authn_authz_bypass"])
        self.assertTrue(result["crit_high_clear"])
        self.assertFalse(result["release_authorized"])
        self.assertEqual(result["authoritative_release_decision"], "NO-GO")
        self.assertEqual(result["sec13"]["executed"], 1)
        self.assertEqual(result["sec13"]["passed"], 1)
        self.assertEqual(result["sec13"]["failed"], 0)
        self.assertEqual(result["sec13"]["skipped"], 0)

    def test_trivy_open_blocks_even_if_register_empty(self):
        """AUD-R3-05: register-alone Crit/High clear is insufficient."""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "digest.json"
            path.write_text(
                json.dumps(_clear_digest(critical=1, high=61)),
                encoding="utf-8",
            )
            with mock.patch.object(gates, "ROOT", Path(tmp)):
                trivy = gates._trivy_crit_high_evidence(
                    json.loads(path.read_text(encoding="utf-8")), digest_path=path
                )
        self.assertFalse(trivy["ok"])
        self.assertEqual(trivy["reason"], "trivy_unresolved_crit_high")
        errors = gates._register_vs_trivy_consistency([], trivy)
        self.assertIn("register_claims_crit_high_clear_but_trivy_open", errors)

    def test_missing_trivy_digest_fails_closed(self):
        missing = Path("/tmp/aud-r3-05-missing-digest-does-not-exist.json")
        with mock.patch.object(gates, "ROOT", Path("/tmp")):
            trivy = gates._trivy_crit_high_evidence({}, digest_path=missing)
        self.assertFalse(trivy["ok"])
        self.assertEqual(trivy["reason"], "missing_trivy_digest_evidence")
        self.assertIsNone(trivy["critical"])
        self.assertIsNone(trivy["high"])

    def test_operator_crit_high_waiver_forbidden(self):
        errors = gates._acceptance_records_valid(
            {
                "accepted": [],
                "operator_approved": [
                    {
                        "id": "AUD-R2-02-OS-CRIT-001",
                        "severity": "critical",
                        "rationale": "nope",
                        "owner": "x",
                        "expires_at": "2026-03-13",
                        "operator_identity": "y",
                        "approved_at": "2026-12-13",
                    }
                ],
            }
        )
        self.assertTrue(any("crit_high_operator_waiver_forbidden" in e for e in errors))


class AudR401VulnEvidenceFailClosedTests(unittest.TestCase):
    """AUD-R4-01: missing evidence must NEVER default to zero vulns."""

    def _check(self, payload: dict) -> dict:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "digest.json"
            path.write_text(json.dumps(payload), encoding="utf-8")
            with mock.patch.object(gates, "ROOT", Path(tmp)):
                return gates._trivy_crit_high_evidence(
                    json.loads(path.read_text(encoding="utf-8")), digest_path=path
                )

    def test_missing_critical_field_does_not_default_to_zero(self):
        trivy = self._check(_clear_digest(include_critical=False, high=0))
        self.assertFalse(trivy["ok"])
        self.assertEqual(trivy["reason"], "missing_critical_severity_count")
        self.assertIsNone(trivy["critical"])
        self.assertIsNone(trivy["high"])

    def test_missing_high_field_does_not_default_to_zero(self):
        trivy = self._check(_clear_digest(critical=0, include_high=False))
        self.assertFalse(trivy["ok"])
        self.assertEqual(trivy["reason"], "missing_high_severity_count")
        self.assertIsNone(trivy["critical"])
        self.assertIsNone(trivy["high"])

    def test_null_critical_does_not_default_to_zero(self):
        payload = _clear_digest()
        payload["trivy"]["severity_counts"]["CRITICAL"] = None
        trivy = self._check(payload)
        self.assertFalse(trivy["ok"])
        self.assertEqual(trivy["reason"], "missing_critical_severity_count")

    def test_empty_string_critical_does_not_default_to_zero(self):
        payload = _clear_digest()
        payload["trivy"]["severity_counts"]["CRITICAL"] = ""
        trivy = self._check(payload)
        self.assertFalse(trivy["ok"])
        self.assertEqual(trivy["reason"], "missing_critical_severity_count")

    def test_boolean_critical_rejected(self):
        for value in (True, False):
            with self.subTest(value=value):
                payload = _clear_digest()
                payload["trivy"]["severity_counts"]["CRITICAL"] = value
                trivy = self._check(payload)
                self.assertFalse(trivy["ok"])
                self.assertEqual(trivy["reason"], "boolean_critical_severity_count")
                self.assertIsNone(trivy["critical"])

    def test_boolean_high_rejected(self):
        payload = _clear_digest()
        payload["trivy"]["severity_counts"]["HIGH"] = False
        trivy = self._check(payload)
        self.assertFalse(trivy["ok"])
        self.assertEqual(trivy["reason"], "boolean_high_severity_count")

    def test_negative_counts_rejected(self):
        for field, value, reason in (
            ("CRITICAL", -1, "negative_critical_severity_count"),
            ("HIGH", -3, "negative_high_severity_count"),
            ("CRITICAL", "-2", "negative_critical_severity_count"),
        ):
            with self.subTest(field=field, value=value):
                payload = _clear_digest()
                payload["trivy"]["severity_counts"][field] = value
                trivy = self._check(payload)
                self.assertFalse(trivy["ok"])
                self.assertEqual(trivy["reason"], reason)

    def test_malformed_numbers_rejected(self):
        for value in ("1.5", "abc", "0x10", "+", "1e2", [], {}, 1.5):
            with self.subTest(value=repr(value)):
                payload = _clear_digest()
                payload["trivy"]["severity_counts"]["CRITICAL"] = value
                trivy = self._check(payload)
                self.assertFalse(trivy["ok"])
                self.assertEqual(trivy["reason"], "malformed_critical_severity_count")
        # Non-JSON types still rejected by the parser helper.
        count, err = gates._parse_severity_count(object(), field="CRITICAL")
        self.assertIsNone(count)
        self.assertEqual(err, "malformed_critical_severity_count")

    def test_incomplete_scanner_output_rejected(self):
        trivy = self._check(_clear_digest(scanners=[]))
        self.assertFalse(trivy["ok"])
        self.assertEqual(trivy["reason"], "incomplete_scanner_output")
        payload = _clear_digest()
        del payload["trivy"]["scanners"]
        trivy = self._check(payload)
        self.assertFalse(trivy["ok"])
        self.assertEqual(trivy["reason"], "incomplete_scanner_output")

    def test_missing_scan_target_rejected(self):
        trivy = self._check(_clear_digest(image_id=None))
        self.assertFalse(trivy["ok"])
        self.assertEqual(trivy["reason"], "missing_scan_target")
        payload = _clear_digest()
        payload["image"] = {"id": "   "}
        trivy = self._check(payload)
        self.assertFalse(trivy["ok"])
        self.assertEqual(trivy["reason"], "missing_scan_target")

    def test_missing_severity_counts_object_rejected(self):
        payload = _clear_digest()
        payload["trivy"]["severity_counts"] = {}
        trivy = self._check(payload)
        self.assertFalse(trivy["ok"])
        self.assertEqual(trivy["reason"], "missing_trivy_severity_counts")

    def test_explicit_zero_still_clears(self):
        trivy = self._check(_clear_digest(critical=0, high=0))
        self.assertTrue(trivy["ok"])
        self.assertEqual(trivy["critical"], 0)
        self.assertEqual(trivy["high"], 0)
        # String form of explicit zero is accepted (still explicit evidence).
        trivy = self._check(_clear_digest(critical="0", high="0"))
        self.assertTrue(trivy["ok"])
        self.assertEqual(trivy["critical"], 0)
        self.assertEqual(trivy["high"], 0)

    def test_parse_severity_count_helpers(self):
        self.assertEqual(
            gates._parse_severity_count(0, field="CRITICAL"),
            (0, None),
        )
        self.assertEqual(
            gates._parse_severity_count(None, field="HIGH")[1],
            "missing_high_severity_count",
        )
        self.assertEqual(
            gates._parse_severity_count(True, field="CRITICAL")[1],
            "boolean_critical_severity_count",
        )


class AudR409MandatorySuiteSkipTests(unittest.TestCase):
    """AUD-R4-09: mandatory suites fail CI when scenarios skip."""

    def test_suite_counts_shape(self):
        class FakeResult:
            testsRun = 5
            failures = [("a", "x")]
            errors = [("b", "y")]
            skipped = [("c", "z"), ("d", "w")]
            unexpectedSuccesses = []

            def wasSuccessful(self):
                return False

        counts = gates._suite_counts(FakeResult())
        self.assertEqual(counts["executed"], 5)
        self.assertEqual(counts["failed"], 2)
        self.assertEqual(counts["skipped"], 2)
        self.assertEqual(counts["passed"], 1)

    def test_mandatory_skip_marks_suite_not_ok(self):
        class FakeResult:
            testsRun = 2
            failures = []
            errors = []
            skipped = [("t", "platform")]
            unexpectedSuccesses = []

            def wasSuccessful(self):
                # unittest treats skip-only as successful — gate must not.
                return True

        with mock.patch.object(
            gates.unittest.TestLoader,
            "discover",
            return_value=unittest.TestSuite(),
        ), mock.patch.object(
            gates.unittest.TextTestRunner,
            "run",
            return_value=FakeResult(),
        ):
            payload = gates._run_unittest(["test_sec14_mandatory_e2e.py"], mandatory=True)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["reason"], "mandatory_scenarios_skipped")
        self.assertEqual(payload["executed"], 2)
        self.assertEqual(payload["passed"], 1)
        self.assertEqual(payload["failed"], 0)
        self.assertEqual(payload["skipped"], 1)
        self.assertTrue(payload["mandatory"])

    def test_optional_suite_may_skip(self):
        class FakeResult:
            testsRun = 1
            failures = []
            errors = []
            skipped = [("t", "platform")]
            unexpectedSuccesses = []

            def wasSuccessful(self):
                return True

        with mock.patch.object(
            gates.unittest.TestLoader,
            "discover",
            return_value=unittest.TestSuite(),
        ), mock.patch.object(
            gates.unittest.TextTestRunner,
            "run",
            return_value=FakeResult(),
        ):
            payload = gates._run_unittest(
                ["test_optional_platform.py"], mandatory=False
            )
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["skipped"], 1)
        self.assertFalse(payload["mandatory"])

    def test_mandatory_empty_suite_fails(self):
        class FakeResult:
            testsRun = 0
            failures = []
            errors = []
            skipped = []
            unexpectedSuccesses = []

            def wasSuccessful(self):
                return True

        with mock.patch.object(
            gates.unittest.TestLoader,
            "discover",
            return_value=unittest.TestSuite(),
        ), mock.patch.object(
            gates.unittest.TextTestRunner,
            "run",
            return_value=FakeResult(),
        ):
            payload = gates._run_unittest(["test_sec13_security_monitoring.py"], mandatory=True)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["reason"], "mandatory_suite_empty")

    def test_evaluate_fails_when_mandatory_suite_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "deploy").mkdir()
            (root / "docs").mkdir()
            (root / "deploy" / "sec15-findings-register.json").write_text(
                json.dumps({"findings": []}), encoding="utf-8"
            )
            (root / "deploy" / "sec15-medium-low-acceptances.json").write_text(
                json.dumps({"accepted": [], "operator_approved": []}), encoding="utf-8"
            )
            (root / "docs" / "aud-r2-02-production-image-digest.json").write_text(
                json.dumps(_clear_digest()),
                encoding="utf-8",
            )
            digest_path = root / "docs" / "aud-r2-02-production-image-digest.json"
            sec13_ok = {
                "ok": True,
                "mandatory": True,
                "executed": 6,
                "passed": 6,
                "failed": 0,
                "skipped": 0,
                "tests": 6,
                "failures": 0,
                "errors": 0,
            }
            sec14_skip = {
                "ok": False,
                "mandatory": True,
                "reason": "mandatory_scenarios_skipped",
                "executed": 15,
                "passed": 14,
                "failed": 0,
                "skipped": 1,
                "tests": 15,
                "failures": 0,
                "errors": 0,
            }
            with mock.patch.object(gates, "ROOT", root), mock.patch.object(
                gates, "FINDINGS_PATH", root / "deploy" / "sec15-findings-register.json"
            ), mock.patch.object(
                gates, "ACCEPTANCE_PATH", root / "deploy" / "sec15-medium-low-acceptances.json"
            ), mock.patch.object(
                gates, "TRIVY_DIGEST_PATH", digest_path
            ), mock.patch.object(
                gates,
                "_source_security",
                return_value={"status": "PASS", "findings": [], "incomplete": []},
            ), mock.patch.object(
                gates,
                "_run_unittest",
                side_effect=[sec13_ok, sec14_skip],
            ):
                result = gates.evaluate(tip_sha="skipbeef")
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("mandatory_security_suite_skipped", result["blockers"])
        self.assertEqual(result["sec14"]["skipped"], 1)
        self.assertEqual(result["sec14"]["executed"], 15)
        self.assertEqual(result["sec14"]["passed"], 14)
        self.assertEqual(result["sec14"]["failed"], 0)


if __name__ == "__main__":
    unittest.main()
