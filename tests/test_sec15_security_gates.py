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
            (root / "deploy" / "sec15-findings-register.json").write_text(
                json.dumps({"findings": []}), encoding="utf-8"
            )
            (root / "deploy" / "sec15-medium-low-acceptances.json").write_text(
                json.dumps({"accepted": []}), encoding="utf-8"
            )
            with mock.patch.object(gates, "ROOT", root), mock.patch.object(
                gates, "FINDINGS_PATH", root / "deploy" / "sec15-findings-register.json"
            ), mock.patch.object(
                gates, "ACCEPTANCE_PATH", root / "deploy" / "sec15-medium-low-acceptances.json"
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
        self.assertFalse(result["release_authorized"])


if __name__ == "__main__":
    unittest.main()
