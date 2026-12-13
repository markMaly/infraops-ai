"""SEC-15 gate evaluator unit tests (no secrets)."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import sec15_security_gates as gates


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
                json.dumps(
                    {
                        "trivy": {"severity_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}},
                        "image": {"id": "sha256:test"},
                        "generated_at_utc": "2026-12-13T00:00:00Z",
                    }
                ),
                encoding="utf-8",
            )
            digest_path = root / "docs" / "aud-r2-02-production-image-digest.json"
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
                side_effect=[
                    {"ok": True, "tests": 1, "failures": 0, "errors": 0, "skipped": 0},
                    {"ok": True, "tests": 1, "failures": 0, "errors": 0, "skipped": 0},
                ],
            ):
                result = gates.evaluate(tip_sha="deadbeef")
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["tip_sha"], "deadbeef")
        self.assertTrue(result["zero_authn_authz_bypass"])
        self.assertTrue(result["crit_high_clear"])
        self.assertFalse(result["release_authorized"])
        self.assertEqual(result["authoritative_release_decision"], "NO-GO")

    def test_trivy_open_blocks_even_if_register_empty(self):
        """AUD-R3-05: register-alone Crit/High clear is insufficient."""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "digest.json"
            path.write_text(
                json.dumps({"trivy": {"severity_counts": {"CRITICAL": 1, "HIGH": 61}}}),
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


if __name__ == "__main__":
    unittest.main()
