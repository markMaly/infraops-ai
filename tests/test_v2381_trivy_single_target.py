"""Ensure V2.38.1 remount/hotfix Trivy lanes never use bare `--ignore-unfixed false`.

Main continuous `production-digest-scan` (run ~49220060809) failed with Trivy
FATAL ``multiple targets cannot be specified`` from that CLI form. Remount and
AUD-R4-08 hotfix accept must stay single-target and independently bound.
"""
from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class V2381TrivySingleTargetTests(unittest.TestCase):
    def test_remount_evidence_trivy_is_single_image_target(self):
        text = (ROOT / "scripts" / "v2381_remount_image_evidence.py").read_text(encoding="utf-8")
        self.assertIn('"trivy"', text)
        self.assertIn('"image"', text)
        self.assertNotIn("--ignore-unfixed false", text)
        self.assertNotIn("--ignore-unfixed", text)

    def test_hotfix_accept_trivy_is_single_image_target(self):
        text = (ROOT / "scripts" / "aud_r4_08_prod_staging_accept.py").read_text(encoding="utf-8")
        self.assertIn("trivy_bin", text)
        self.assertNotIn("--ignore-unfixed false", text)
        self.assertNotIn("--ignore-unfixed", text)
        # SBOM + vuln scans take a single image_id positional after flags.
        self.assertIn("image_id", text)
        self.assertIn('"cyclonedx"', text)

    def test_candidate_bind_not_exact(self):
        import json

        bind = json.loads(
            (ROOT / "docs" / "v2381" / "aud-r4-08-v2381-candidate-bind.json").read_text(
                encoding="utf-8"
            )
        )
        exact = "sha256:f98a2ed9830e4773d686304f645348f6e1801535b83e8a496fbbfef5c193ebca"
        self.assertEqual(bind["exact_image_frozen"], exact)
        self.assertFalse(bind["overwrites_f98a2ed9"])
        self.assertNotEqual(bind["image"]["id"], exact)
        self.assertTrue((bind.get("build_inputs") or {}).get("provenance", {}).get("not_exact_f98a2ed9"))


if __name__ == "__main__":
    unittest.main()
