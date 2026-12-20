"""Trusted release provenance — Ed25519 + workflow/tree/SBOM/deploy fail-closed."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class TrustedReleaseProvenanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        sys.path.insert(0, str(ROOT / "scripts"))
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from unittest.mock import patch

        import deploy_authorization as deploy_authorization  # type: ignore
        import trusted_release_provenance as trp  # type: ignore

        cls.trp = trp
        cls.deploy_authorization = deploy_authorization
        cls.Ed25519PrivateKey = Ed25519PrivateKey
        cls._api_patch = patch(
            "github_oidc_identity.verify_actions_run",
            return_value=(True, "ok", {"id": "42", "name": "Resolver tests", "head_sha": "a" * 40}),
        )
        cls._api_patch.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._api_patch.stop()

    def _minimal_sbom(self, path: Path, image_id: str = "sha256:" + ("11" * 32)) -> None:
        path.write_text(
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.5",
                    "version": 1,
                    "metadata": {
                        "component": {
                            "type": "container",
                            "name": image_id,
                            "bom-ref": image_id,
                        }
                    },
                    "components": [
                        {"type": "library", "name": "cryptography", "version": "51.0.1"}
                    ],
                }
            )
            + "\n",
            encoding="utf-8",
        )

    def _evidence_dir(self, tmp: Path) -> Path:
        image = "sha256:" + ("11" * 32)
        agent = "aa" * 32
        executor = "bb" * 32
        (tmp / "v2381-tested-image-bind.json").write_text(
            json.dumps(
                {
                    "image_id": image,
                    "image_tag": "infraops-ai:2.38.1-remount",
                    "source_commit": "a" * 40,
                    "agent_sha256": agent,
                    "executor_sha256": executor,
                }
            ),
            encoding="utf-8",
        )
        (tmp / "v2381-remount-image-evidence.json").write_text(
            json.dumps({"docker": {"built": True, "image_id": image}}),
            encoding="utf-8",
        )
        (tmp / "v2381-prod-container-e2e-evidence.json").write_text(
            json.dumps({"image_id": image, "skipped": False, "error": None}),
            encoding="utf-8",
        )
        (tmp / "build-003-release-evidence.json").write_text(
            json.dumps(
                {
                    "kind": "build003_release_evidence_v1",
                    "algorithm": "sha256-content-addressed",
                    "signature_sha256": "c" * 64,
                    "source_sha": "a" * 40,
                    "image_id": image,
                    "agent_sha256": agent,
                    "executor_sha256": executor,
                }
            ),
            encoding="utf-8",
        )
        self._minimal_sbom(tmp / "sbom-cyclonedx.json")
        return tmp

    def test_ed25519_roundtrip_and_rejects_tamper(self):
        key = self.Ed25519PrivateKey.generate()
        doc = self.trp.sign_document(
            {
                "kind": self.trp.KIND,
                "build_003_trust": "CRYPTOGRAPHIC_ED25519",
                "unkeyed_sha256_insufficient": True,
                "forbid_tip_sha_chore_commits": True,
                "source_sha": "a" * 40,
                "git_tree_sha": "b" * 40,
                "image_id": "sha256:" + ("11" * 32),
                "exact_image_frozen": self.trp.EXACT_FROZEN,
                "overwrites_f98a2ed9": False,
                "production_go": False,
                "workflow_identity": {
                    "repository": "markMaly/infraops-ai",
                    "workflow": "Resolver tests",
                    "run_id": "1",
                },
                "sbom": {
                    "validated": True,
                    "sha256": "d" * 64,
                    "image_id": "sha256:" + ("11" * 32),
                },
                "cross_artifact": {"consistent": True},
                "gates": {
                    "remount_image": "PASS",
                    "container_digest": "PASS",
                    "sbom_cyclonedx": "PASS",
                    "cross_artifact": "PASS",
                },
            },
            key,
            key_source="test",
        )
        ok, reason = self.trp.verify_document(doc)
        self.assertTrue(ok, reason)
        doc["image_id"] = "sha256:" + ("22" * 32)
        ok, reason = self.trp.verify_document(doc)
        self.assertFalse(ok)
        self.assertEqual(reason, "ed25519_signature_invalid")

    def test_rejects_unkeyed_sha256_algorithm(self):
        doc = {
            "kind": self.trp.KIND,
            "algorithm": "sha256-content-addressed",
            "signature_sha256": "e" * 64,
            "build_003_trust": "CRYPTOGRAPHIC_ED25519",
            "unkeyed_sha256_insufficient": True,
            "forbid_tip_sha_chore_commits": True,
        }
        ok, reason = self.trp.verify_ed25519_signature(doc)
        self.assertFalse(ok)
        self.assertIn(reason, {"algorithm_not_ed25519", "missing_ed25519_material"})

    def test_sbom_rejects_trivy_vuln_report(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "trivy.json"
            path.write_text(
                json.dumps({"Results": [{"Vulnerabilities": []}]}),
                encoding="utf-8",
            )
            ok, reason, _ = self.trp.validate_cyclonedx_sbom(path)
            self.assertFalse(ok)
            self.assertEqual(reason, "sbom_is_trivy_vuln_report_not_cyclonedx")

    def test_exact_frozen_sbom_is_not_used_as_remount_fallback(self):
        with tempfile.TemporaryDirectory() as td:
            evidence = Path(td)
            # No remount SBOM in evidence dir — must not fall back to Exact docs SBOM.
            found = self.trp._find_sbom(evidence, expect_image_id="sha256:" + ("11" * 32))
            self.assertIsNone(found)

    def test_sbom_accepts_cyclonedx(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "sbom.json"
            self._minimal_sbom(path)
            ok, reason, meta = self.trp.validate_cyclonedx_sbom(path)
            self.assertTrue(ok, reason)
            self.assertEqual(meta["component_count"], 1)

    def test_assemble_signs_and_independent_acceptance(self):
        with tempfile.TemporaryDirectory() as td:
            evidence = self._evidence_dir(Path(td))
            # Pin tree via explicit arg to avoid depending on repo HEAD tree.
            key = self.Ed25519PrivateKey.generate()
            provenance = self.trp.assemble_from_evidence_dir(
                evidence,
                source_sha="a" * 40,
                git_tree_sha="b" * 40,
                private_key=key,
                key_source="test",
                require_ci_identity=False,
            )
            ok, reason = self.trp.verify_document(provenance)
            self.assertTrue(ok, reason)
            self.assertEqual(provenance["algorithm"], "ed25519")
            self.assertTrue(provenance["unkeyed_sha256_insufficient"])
            self.assertEqual(provenance["build_003_trust"], "CRYPTOGRAPHIC_ED25519")
            self.assertTrue(provenance["sbom"]["validated"])
            self.assertTrue(provenance["cross_artifact"]["consistent"])

            accept_key = self.Ed25519PrivateKey.generate()
            acceptance = self.trp.assemble_independent_acceptance(
                provenance=provenance,
                private_key=accept_key,
                key_source="test_independent",
                verdict="HOLD",
            )
            ok_a, reason_a = self.trp.verify_acceptance_document(
                acceptance,
                expect_source_sha="a" * 40,
                expect_provenance_content_sha256=provenance["content_sha256"],
            )
            self.assertTrue(ok_a, reason_a)
            self.assertNotEqual(
                acceptance["public_key_ed25519"], provenance["public_key_ed25519"]
            )

    def test_cross_artifact_detects_image_drift(self):
        with tempfile.TemporaryDirectory() as td:
            evidence = self._evidence_dir(Path(td))
            bad = json.loads((evidence / "v2381-prod-container-e2e-evidence.json").read_text())
            bad["image_id"] = "sha256:" + ("99" * 32)
            (evidence / "v2381-prod-container-e2e-evidence.json").write_text(
                json.dumps(bad), encoding="utf-8"
            )
            ok, reason, _ = self.trp.cross_artifact_digest_consistency(
                evidence,
                image_id="sha256:" + ("11" * 32),
                agent_sha256="aa" * 32,
                executor_sha256="bb" * 32,
            )
            self.assertFalse(ok)
            self.assertTrue(reason.startswith("image_id_inconsistent"), reason)

    def test_workflow_identity_untrusted_repo(self):
        ok, reason = self.trp.verify_workflow_identity(
            {"repository": "evil/other", "workflow": "Resolver tests", "run_id": "1"},
            require_ci=True,
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "workflow_repository_untrusted")

    def test_resolve_git_tree_sha_explicit_and_head(self):
        # Explicit tree wins without requiring the commit object.
        tree = self.trp.resolve_git_tree_sha(explicit="b" * 40, source_sha="a" * 40)
        self.assertEqual(tree, "b" * 40)
        # HEAD tree must resolve in this checkout (no invent).
        head_tree = self.trp.resolve_git_tree_sha()
        self.assertRegex(head_tree, r"^[0-9a-f]{40}$")

    def test_deploy_authorization_fail_closed_without_operator_go(self):
        key = self.Ed25519PrivateKey.generate()
        accept_key = self.Ed25519PrivateKey.generate()
        provenance = self.trp.sign_document(
            {
                "kind": self.trp.KIND,
                "build_003_trust": "CRYPTOGRAPHIC_ED25519",
                "unkeyed_sha256_insufficient": True,
                "forbid_tip_sha_chore_commits": True,
                "source_sha": "a" * 40,
                "git_tree_sha": "b" * 40,
                "image_id": "sha256:" + ("11" * 32),
                "exact_image_frozen": self.trp.EXACT_FROZEN,
                "overwrites_f98a2ed9": False,
                "production_go": False,
                "workflow_identity": {
                    "repository": "markMaly/infraops-ai",
                    "workflow": "Resolver tests",
                    "run_id": "42",
                    "workflow_sha": "c" * 40,
                    "independent_binding": "github_oidc+actions_api",
                    "oidc_issuer": "https://token.actions.githubusercontent.com",
                },
                "sbom": {
                    "validated": True,
                    "sha256": "d" * 64,
                    "image_id": "sha256:" + ("11" * 32),
                },
                "cross_artifact": {"consistent": True},
                "gates": {
                    "remount_image": "PASS",
                    "container_digest": "PASS",
                    "sbom_cyclonedx": "PASS",
                    "cross_artifact": "PASS",
                    "workflow_identity": "PASS",
                    "independent_acceptance": "PASS",
                    "trusted_ci_security": "PASS",
                },
            },
            key,
            key_source="test",
        )
        acceptance = self.trp.assemble_independent_acceptance(
            provenance=provenance,
            private_key=accept_key,
            key_source="test_independent",
            verdict="PASS",
        )
        authorized, reason, _ = self.deploy_authorization.authorize(
            provenance=provenance,
            acceptance=acceptance,
            expect_source_sha="a" * 40,
            expect_git_tree_sha="b" * 40,
            operator_go=False,
            allow_production=False,
        )
        self.assertFalse(authorized)
        self.assertEqual(reason, "operator_go_missing")

        # Operator GO without allow_production still denies production.
        authorized, reason, _ = self.deploy_authorization.authorize(
            provenance=provenance,
            acceptance=acceptance,
            expect_source_sha="a" * 40,
            expect_git_tree_sha="b" * 40,
            operator_go=True,
            allow_production=False,
        )
        self.assertFalse(authorized)
        self.assertEqual(reason, "production_not_allowed_by_policy")


if __name__ == "__main__":
    unittest.main()
