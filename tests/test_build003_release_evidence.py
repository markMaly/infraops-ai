"""BUILD-003 R13 — external signed release evidence (no tip_sha chore)."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class Build003ReleaseEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        import sys

        sys.path.insert(0, str(ROOT / "scripts"))
        from build003_release_evidence import (  # type: ignore
            attach_ci_matrix,
            sign_document,
            verify_document,
        )

        self.sign_document = sign_document
        self.verify_document = verify_document
        self.attach_ci_matrix = attach_ci_matrix

    def _base_doc(self, **overrides):
        doc = {
            "kind": "build003_release_evidence_v1",
            "build_003": "EXTERNAL_CI_ARTIFACT",
            "forbid_tip_sha_chore_commits": True,
            "source_sha": "a" * 40,
            "image_id": "sha256:" + ("b" * 64),
            "image_tag": "infraops-ai:2.38.1-remount",
            "agent_sha256": "c" * 64,
            "executor_sha256": "d" * 64,
            "exact_image_frozen": "sha256:f98a2ed9830e4773d686304f645348f6e1801535b83e8a496fbbfef5c193ebca",
            "overwrites_f98a2ed9": False,
            "production_go": False,
            "workflow": {"run_id": "12345"},
            "gates": {
                "remount_image": "PASS",
                "container_e2e": "PASS",
                "trivy_crit_high": "PASS",
                "sbom_trivy_artifact": "PASS",
                "prod_equivalent_accept": "PENDING",
                "extended_3600s": "PENDING",
                "security_suite": "PENDING",
                "unique_required_ci": "PENDING",
            },
            "trivy": {"critical": 0, "high": 0, "critical_high_count": 0},
        }
        doc.update(overrides)
        return self.sign_document(doc)

    def test_signed_evidence_verifies(self):
        doc = self._base_doc()
        ok, reason = self.verify_document(doc)
        self.assertTrue(ok, reason)

    def test_rejects_unsigned(self):
        doc = self._base_doc()
        doc.pop("signature_sha256", None)
        ok, reason = self.verify_document(doc)
        self.assertFalse(ok)
        self.assertEqual(reason, "unsigned_or_bad_signature")

    def test_rejects_stale_image(self):
        doc = self._base_doc(
            image_id="sha256:8797ed4ffa51f222562e8bfa054fdc7bdb54d6137af00b9497cee6c5528b4d12"
        )
        ok, reason = self.verify_document(doc)
        self.assertFalse(ok)
        self.assertEqual(reason, "stale_rejected_image_id")

    def test_rejects_source_mismatch(self):
        doc = self._base_doc()
        ok, reason = self.verify_document(doc, expect_source_sha="e" * 40)
        self.assertFalse(ok)
        self.assertEqual(reason, "source_sha_mismatch")

    def test_rejects_incomplete_final_gates(self):
        doc = self._base_doc()
        ok, reason = self.verify_document(doc, require_complete_gates=True)
        self.assertFalse(ok)
        self.assertTrue(reason.startswith("gate_incomplete:"), reason)

    def test_attach_ci_matrix_completes_gates(self):
        doc = self._base_doc()
        out = self.attach_ci_matrix(
            doc,
            {
                "prod_equivalent_accept": True,
                "extended": True,
                "security_suite": True,
                "unique_required_ci": True,
            },
        )
        ok, reason = self.verify_document(out, require_complete_gates=True)
        self.assertTrue(ok, reason)

    def test_in_repo_bind_is_not_implemented_pointer(self):
        bind = json.loads(
            (ROOT / "docs/v2381/aud-r4-08-v2381-candidate-bind.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(bind.get("build_003"), "NOT IMPLEMENTED")
        self.assertEqual(bind.get("tip_sha"), None)
        ext = bind.get("external_evidence") or {}
        self.assertTrue(ext.get("forbid_tip_sha_chore_commits"))
        self.assertTrue(ext.get("unkeyed_sha256_insufficient"))
        self.assertEqual(ext.get("trusted_schema"), "trusted_release_provenance_v1")
        self.assertIn("trusted-release-provenance", ext.get("artifact_names") or [])


if __name__ == "__main__":
    unittest.main()
