"""AUD-R3-04: exact generated release-agent image contracts (no Crit/High waive)."""
from __future__ import annotations

import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class AudR304ExactArtifactTests(unittest.TestCase):
    def test_release_agent_differs_from_source_baseline(self):
        from scripts.release_agent_artifact import generate_release_agent_v238

        release = generate_release_agent_v238()
        self.assertEqual(len(release["agent_sha256"]), 64)
        self.assertEqual(len(release["executor_sha256"]), 64)
        self.assertEqual(len(release["release_content_sha256"]), 64)
        self.assertNotEqual(release["agent_sha256"], release["baseline_app_py_sha256"])
        self.assertIn(b'"version":"2.38"', release["agent"])
        self.assertTrue(release["provenance"]["not_source_app_py"])
        self.assertEqual(release["provenance"]["kind"], "generated_upgrade_chain")

    def test_nuc_2_37_route_to_2_38(self):
        from scripts.release_agent_artifact import nuc_upgrade_compatibility

        compat = nuc_upgrade_compatibility("2.37")
        self.assertTrue(compat["compatible"], compat)
        self.assertEqual(compat["latest"], "2.38.1")
        self.assertEqual(len(compat["route"]), 2)
        self.assertEqual(compat["route"][0]["script"], "upgrades/upgrade-infraops-v238.py")
        self.assertEqual(compat["route"][1]["script"], "upgrades/upgrade-infraops-v2381.py")
        self.assertIn("how_to_verify_on_nuc", compat)

    def test_promotion_guarantees_no_unverified_rebuild(self):
        from scripts.release_agent_artifact import promotion_guarantees

        promo = promotion_guarantees()
        self.assertTrue(promo["all_checks_pass"], promo["checks"])
        self.assertIn("no-build", promo["summary"])
        self.assertIn("MANAGED_DOCKERFILE", promo["owners"]["dockerfile_recipe"])

    def test_digest_bind_is_exact_generated_agent(self):
        path = ROOT / "docs" / "aud-r2-02-production-image-digest.json"
        self.assertTrue(path.is_file())
        bind = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(bind.get("audit"), "AUD-R3-04")
        self.assertEqual(bind["build_inputs"]["app_py"], "generated_upgrade_chain_v238")
        self.assertEqual(
            bind["build_inputs"]["provenance"]["kind"], "generated_upgrade_chain"
        )
        self.assertTrue(str(bind["image"]["id"]).startswith("sha256:"))
        self.assertEqual(bind["image"]["id"], bind["image"]["digest"])
        self.assertEqual(bind["image"].get("config_id"), bind["image"]["id"])
        self.assertIn("registry_manifest_digest", bind["image"])
        self.assertEqual(len(bind["build_inputs"]["app_py_sha256"]), 64)
        self.assertEqual(len(bind["build_inputs"]["executor_sha256"]), 64)
        self.assertEqual(len(bind["build_inputs"].get("release_content_sha256") or ""), 64)
        self.assertEqual(len(bind["sbom"]["sha256"]), 64)
        self.assertEqual(bind.get("evidence_integrity_audit"), "AUD-R4-02")
        self.assertEqual(bind["tip_sha"], bind["source_sha"])
        self.assertTrue(bind["promotion"]["all_checks_pass"])
        self.assertTrue(bind["nuc_compatibility"]["compatible"])
        self.assertEqual(bind["ci"]["job"], "trivy-production-image")
        # Must not still claim tip baseline source/app.py as the scanned payload.
        self.assertNotEqual(bind["build_inputs"]["app_py"], "source/app.py")
        # AUD-R3-02 privilege isolation must be reflected in the rebound exact image.
        self.assertEqual(bind["image"].get("config_user"), "10001:10001")
        self.assertEqual(bind["least_privilege"].get("default_euid_observed"), 10001)
        self.assertEqual(bind["least_privilege"].get("required_default_euid"), 10001)
        self.assertEqual(bind["trivy"].get("critical_high_library_count"), 0)
        # AUD-R3-01 B+C + SEC-15 Chainguard: Crit/High must be 0 (never waived).
        sev = bind["trivy"].get("severity_counts") or {}
        self.assertEqual(sev.get("CRITICAL", 0), 0)
        self.assertEqual(sev.get("HIGH", 0), 0)
        openssh = [
            row
            for row in bind["trivy"].get("critical_high") or []
            if "openssh" in (row.get("pkg") or "").lower()
        ]
        self.assertEqual(openssh, [])
        self.assertEqual(bind.get("base_image", {}).get("ref"), "cgr.dev/chainguard/python")
        self.assertEqual(
            bind["build_inputs"].get("app_py"), "generated_upgrade_chain_v238"
        )

    def test_scan_script_and_ci_wire_exact_artifact(self):
        scan = (ROOT / "scripts" / "aud_r2_02_production_image_scan.py").read_text(
            encoding="utf-8"
        )
        wf = (ROOT / ".github" / "workflows" / "m610-security.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("generate_release_agent_v238", scan)
        self.assertIn("AUD-R3-04", scan)
        self.assertNotIn(
            '(ROOT / "source" / "app.py").read_bytes()\n    for name',
            scan,
        )
        self.assertIn("generated_upgrade_chain_v238", wf)
        self.assertIn("AUD-R3-04", wf)


if __name__ == "__main__":
    unittest.main()
