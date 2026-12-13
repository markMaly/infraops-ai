"""Phase XXXIX — release artifacts, shadow acceptance, preflight actionability."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class Phase39ReleaseArtifactsTests(unittest.TestCase):
    def test_build_and_verify_checksums(self):
        from scripts.release_artifacts import build_release_checksums, verify_against_disk

        payload = build_release_checksums(repo=ROOT, commit="a" * 40)
        self.assertEqual(payload["schema"], 1)
        self.assertEqual(payload["release_version"], "2.38.1")
        self.assertIn("upgrades/upgrade-infraops-v237.py", payload["upgrades"])
        self.assertIn("upgrades/upgrade-infraops-v238.py", payload["upgrades"])
        self.assertIn("upgrades/upgrade-infraops-v2381.py", payload["upgrades"])
        self.assertEqual(len(payload["package_sha256"]), 64)
        self.assertEqual(verify_against_disk(payload, repo=ROOT), [])

    def test_deployed_checksums_and_manifest_share_content_tip(self):
        """Shared runtime integrity: incomplete binds (checksums without manifest) fail CI.

        Tip chore commits may point at a prior content SHA (not HEAD). Both files
        must still name the *same* content tip after every --write --update-manifest.
        """
        checksums = json.loads((ROOT / "deploy" / "release-checksums.json").read_text(encoding="utf-8"))
        manifest = json.loads((ROOT / "deploy" / "manifest.json").read_text(encoding="utf-8"))
        pin = checksums.get("commit")
        artifact = (manifest.get("artifact_checksums") or {}).get("commit")
        self.assertIsInstance(pin, str)
        self.assertEqual(len(pin), 40)
        self.assertEqual(
            pin,
            artifact,
            msg=f"release-checksums.commit ({pin}) != manifest.artifact_checksums.commit ({artifact})",
        )
        self.assertTrue((checksums.get("freeze") or {}).get("merge") is True)

    def test_lockfile_pins_exact_versions(self):
        lines = [
            line.strip()
            for line in (ROOT / "requirements-integrations.lock.txt").read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        self.assertTrue(any(line.startswith("cryptography==") for line in lines))
        self.assertTrue(any(line.startswith("paramiko==") for line in lines))
        self.assertTrue(any(line.startswith("dnspython==") for line in lines))
        self.assertFalse(any(">=" in line or "~=" in line for line in lines))

    def test_staging_dockerfile_copies_lockfile(self):
        """Staging image must COPY the lockfile and install pinned deps from it."""
        dockerfile = (ROOT / "staging" / "Dockerfile.agent").read_text(encoding="utf-8")
        self.assertIn("requirements-integrations.lock.txt", dockerfile)
        self.assertIn("pip install --no-cache-dir -r /app/requirements-integrations.lock.txt", dockerfile)


class Phase39ShadowAcceptanceTests(unittest.TestCase):
    def test_shadow_forces_no_mutations(self):
        from scripts.shadow_acceptance import run_shadow_acceptance

        report = run_shadow_acceptance(
            config_path=ROOT / "deploy" / "production.config.example.json",
            allow_network=False,
        )
        self.assertFalse(report["operating_mode"]["mutations"])
        self.assertFalse(report["mutations_enforced"])
        self.assertTrue(report["decision"].startswith("SHADOW_"))
        self.assertTrue(any(d["device_id"] == "technitium_dns1" for d in report["integrations"]))
        dns1 = next(d for d in report["integrations"] if d["device_id"] == "technitium_dns1")
        self.assertTrue(dns1["configured"])
        self.assertFalse(dns1["shadow_mutations_allowed"])


class Phase39PreflightTests(unittest.TestCase):
    def test_invalid_candidate_is_actionable(self):
        from scripts.production_preflight import run_preflight

        report = run_preflight(repo=ROOT, candidate="short")
        self.assertEqual(report["decision"], "NO_GO")
        self.assertEqual(report["errors"][0]["code"], "candidate_sha_invalid")

    def test_admit_preflight_rejects_errors(self):
        from scripts.production_preflight import admit_preflight_for_install

        with self.assertRaises(PermissionError):
            admit_preflight_for_install(
                {"decision": "NO_GO", "errors": [{"code": "candidate_sha_invalid"}]}
            )

    def test_production_config_wan_dns_policy(self):
        from scripts.production_preflight import check_production_config

        ok = check_production_config(ROOT / "deploy" / "production.config.example.json")
        self.assertEqual(ok["status"], "PASS")
        self.assertIn("missing_placeholders", ok)
        self.assertTrue(ok.get("ai_configured"))
        cfg = json.loads(
            (ROOT / "deploy" / "production.config.example.json").read_text(encoding="utf-8")
        )
        self.assertEqual(cfg["ai"]["advisory_deadline_seconds"], 1800)
        self.assertFalse(cfg["ai"]["recommendations_authorize_mutation"])

    def test_adapter_activation_matrix_present(self):
        matrix = json.loads(
            (ROOT / "deploy" / "adapter_activation_matrix.json").read_text(encoding="utf-8")
        )
        self.assertTrue(matrix["policy"]["no_global_remediation_enable"])
        self.assertTrue(matrix["policy"]["technitium_never_dual_disrupt"])
        ids = {row["id"] for row in matrix["adapters"]}
        self.assertIn("technitium_dns1", ids)
        self.assertIn("starlink_wan", ids)


class Phase39InstallScriptsTests(unittest.TestCase):
    def test_install_is_single_deploy_entrypoint(self):
        install = (ROOT / "deploy" / "install.sh").read_text(encoding="utf-8")
        rollback = (ROOT / "deploy" / "rollback.sh").read_text(encoding="utf-8")
        # No standalone manual preflight step — deploy.py owns unified gates.
        self.assertNotIn("production_preflight.py", install)
        self.assertNotIn("release_artifacts.py", install)
        self.assertIn("scripts/deploy.py", install)
        self.assertIn("--apply", install)
        self.assertIn("--production-config", install)
        self.assertIn("--discover", install)
        self.assertIn("--rollback", rollback)
        deploy_src = (ROOT / "scripts" / "deploy.py").read_text(encoding="utf-8")
        self.assertIn("run_unified_preflight", deploy_src)
        self.assertIn("admit_preflight_for_install", deploy_src)


if __name__ == "__main__":
    unittest.main()
