"""AUD-R4-02: exact image evidence integrity (no Docker required)."""
from __future__ import annotations

import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class AudR402IdentityTests(unittest.TestCase):
    def test_repo_digest_equal_config_id_is_not_registry_manifest(self):
        from scripts.aud_r4_02_image_evidence_integrity import (
            registry_manifest_from_repo_digests,
        )

        config = "sha256:" + ("a" * 64)
        result = registry_manifest_from_repo_digests(
            [f"infraops-ai-agent@{config}"], config_id=config
        )
        self.assertIsNone(result["registry_manifest_digest"])
        self.assertEqual(
            result["registry_manifest_source"],
            "repo_digest_equals_config_id_not_registry_manifest",
        )

    def test_distinct_repo_digest_is_registry_manifest(self):
        from scripts.aud_r4_02_image_evidence_integrity import (
            registry_manifest_from_repo_digests,
        )

        config = "sha256:" + ("a" * 64)
        manifest = "sha256:" + ("b" * 64)
        result = registry_manifest_from_repo_digests(
            [f"ghcr.io/example/agent@{manifest}"], config_id=config
        )
        self.assertEqual(result["registry_manifest_digest"], manifest)


class AudR402AuthorizationTests(unittest.TestCase):
    def _minimal_bind(self, config_id: str) -> dict:
        from scripts.aud_r4_02_image_evidence_integrity import build_evidence_integrity

        agent = "sha256_agent_placeholder_must_be_64_hex_chars_abcdef0123456789ab"
        # Use real 64-hex digests.
        agent_sha = "6a600942f58a55ba3e7d2f07b7118a0e56b0411ceb6a91fa43d584c598de46d1"
        exec_sha = "03f57c85907928b79617274e445586624af0ccc90a7a1f6e67d54c2a43f73086"
        content = "97f0e92307c6df9cd43da0dc86713211b1484532521efe03476f0fd1588b43f1"
        df = "068202fceb6fe565326366d2f965cf0e3a2aabad733c64e837f39ca11565680a"
        lock = "a0fa6acf20ca41c55eb9d29226013505036f2a9bfc9f36a70af3c36eb5a80c72"
        sbom = "5921a8675a11270532727a6deb1774ff9882ca4d819dbcb0677ead5a8f4d5cbb"
        release = {
            "agent": b"agent",
            "executor": b"executor",
            "agent_sha256": agent_sha,
            "executor_sha256": exec_sha,
            "release_content_sha256": content,
        }
        promotion = {
            "all_checks_pass": True,
            "checks": {
                "prepare_agent_builds_iidfile": True,
                "start_prepared_agent_tags_tested_id": True,
                "compose_up_forces_no_build": True,
                "compose_up_forces_pull_never": True,
                "verify_started_image_matches_prepared_id": True,
                "install_binds_prepared_agent_image": True,
                "install_rejects_source_digest_mismatch": True,
            },
        }
        integrity = build_evidence_integrity(
            config_id=config_id,
            release=release,
            dockerfile_sha256=df,
            requirements_sha256=lock,
            sbom_sha256=sbom,
            scanner_version="Version: 0.77.0",
            vulnerability_db={
                "captured": True,
                "updated_at": "2026-12-13T13:00:50Z",
                "version": 2,
            },
            scan_started_at_utc="2026-12-13T16:00:00Z",
            scan_finished_at_utc="2026-12-13T16:00:57Z",
            promotion=promotion,
        )
        _ = agent
        return {
            "audit": "AUD-R3-04",
            "generated_at_utc": "2026-12-13T16:00:57Z",
            "image": {
                "id": config_id,
                "config_id": config_id,
                "digest": config_id,
                "registry_manifest_digest": None,
            },
            "build_inputs": {
                "dockerfile_sha256": df,
                "requirements_sha256": lock,
                "app_py_sha256": agent_sha,
                "executor_sha256": exec_sha,
                "release_content_sha256": content,
            },
            "sbom": {"sha256": sbom},
            "trivy": {"version": "Version: 0.77.0"},
            "promotion": promotion,
            "evidence_integrity": integrity,
        }

    def test_historical_scan_rejects_rebuilt_image_even_with_payload_match(self):
        from scripts.aud_r4_02_image_evidence_integrity import (
            authorize_candidate_promotion,
        )

        bound = "sha256:" + ("0" * 64)
        rebuilt = "sha256:" + ("1" * 64)
        bind = self._minimal_bind(bound)
        agent = bind["build_inputs"]["app_py_sha256"]
        executor = bind["build_inputs"]["executor_sha256"]
        result = authorize_candidate_promotion(
            bind,
            rebuilt,
            candidate_agent_sha256=agent,
            candidate_executor_sha256=executor,
        )
        self.assertEqual(result["status"], "FAIL")
        self.assertFalse(result["authorized"])
        self.assertTrue(result["payload_sha_match"])
        self.assertIn("historical_scan_does_not_authorize_rebuild", result["errors"])
        self.assertIn("payload_sha_match_alone_insufficient", result["errors"])
        self.assertEqual(
            result["action_if_rebuild_differs"],
            "scan_newly_prepared_candidate_before_promotion",
        )

    def test_matching_config_id_authorizes(self):
        from scripts.aud_r4_02_image_evidence_integrity import (
            authorize_candidate_promotion,
            validate_bind,
        )

        config = "sha256:" + ("c" * 64)
        bind = self._minimal_bind(config)
        self.assertEqual(validate_bind(bind)["status"], "PASS")
        result = authorize_candidate_promotion(bind, config)
        self.assertEqual(result["status"], "PASS")
        self.assertTrue(result["authorized"])

    def test_missing_freshness_fails_validate_bind(self):
        from scripts.aud_r4_02_image_evidence_integrity import validate_bind

        config = "sha256:" + ("d" * 64)
        bind = self._minimal_bind(config)
        bind["evidence_integrity"]["vulnerability_db"] = {
            "captured": False,
            "updated_at": None,
        }
        bind["trivy"]["vulnerability_db"] = bind["evidence_integrity"]["vulnerability_db"]
        result = validate_bind(bind)
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("missing_vulnerability_db_freshness", result["errors"])


class AudR402CommittedBindTests(unittest.TestCase):
    def test_committed_digest_bind_passes_r4_02(self):
        from scripts.aud_r4_02_image_evidence_integrity import validate_bind

        path = ROOT / "docs" / "aud-r2-02-production-image-digest.json"
        bind = json.loads(path.read_text(encoding="utf-8"))
        result = validate_bind(bind)
        self.assertEqual(result["status"], "PASS", result["errors"])
        self.assertEqual(
            bind["image"]["config_id"],
            "sha256:5347626e5ea80887653871612521983348423db5dff04b6e9b226015520e4154",
        )
        self.assertIn("registry_manifest_digest", bind["image"])
        self.assertNotEqual(
            bind["image"].get("registry_manifest_digest"),
            bind["image"]["config_id"],
        )
        integrity = bind["evidence_integrity"]
        self.assertEqual(integrity["audit"], "AUD-R4-02")
        self.assertTrue(
            integrity["rules"]["historical_scan_does_not_authorize_rebuild"]
        )
        self.assertEqual(len(integrity["release_content_sha256"]), 64)

    def test_scan_script_wires_integrity_helper(self):
        scan = (ROOT / "scripts" / "aud_r2_02_production_image_scan.py").read_text(
            encoding="utf-8"
        )
        wf = (ROOT / ".github" / "workflows" / "m610-security.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("aud_r4_02_image_evidence_integrity", scan)
        self.assertIn("registry_manifest_digest", scan)
        self.assertIn("AUD-R4-02", wf)
        self.assertIn("aud_r4_02_image_evidence_integrity.py", wf)
        # Freshness must be captured after `trivy image` (cold CI has no DB yet).
        self.assertIn(
            "Capture freshness AFTER vuln scan downloads the DB",
            scan,
        )
        self.assertIn("missing_vulnerability_db_freshness", scan)
        self.assertIn("trivy-vulnerability-db.json", scan)
        self.assertIn("vuln_db_updated_at", wf)
        self.assertIn("aud_r4_02_pass_freshness_ok", wf)


if __name__ == "__main__":
    unittest.main()
