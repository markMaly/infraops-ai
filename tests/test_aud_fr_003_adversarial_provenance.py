"""AUD-FR-003 — adversarial provenance / deploy-authorization tests.

Covers forged evidence, substituted artifacts, incorrect workflow identity,
unauthorized keys, and replayed authorization. No temporary trust bypasses.
"""
from __future__ import annotations

import copy
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class AudFr003AdversarialProvenanceTests(unittest.TestCase):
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

    def _provenance_body(self, **overrides):
        doc = {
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
            "cross_artifact": {"consistent": True, "image_id": "sha256:" + ("11" * 32)},
            "gates": {
                "remount_image": "PASS",
                "container_digest": "PASS",
                "sbom_cyclonedx": "PASS",
                "cross_artifact": "PASS",
                "workflow_identity": "PASS",
                "independent_acceptance": "PASS",
                "trusted_ci_security": "PASS",
            },
        }
        doc.update(overrides)
        return doc

    def _sign_pair(self, *, key_source: str = "secret_pem", verdict: str = "PASS"):
        key = self.Ed25519PrivateKey.generate()
        accept_key = self.Ed25519PrivateKey.generate()
        provenance = self.trp.sign_document(
            self._provenance_body(), key, key_source=key_source
        )
        acceptance = self.trp.assemble_independent_acceptance(
            provenance=provenance,
            private_key=accept_key,
            key_source=key_source if key_source != "ephemeral_ci" else "ephemeral_ci_independent",
            verdict=verdict,
        )
        return provenance, acceptance, key, accept_key

    def _pinned(self, provenance, acceptance, operator_pub: str | None = None):
        return {
            "provenance": {provenance["public_key_ed25519"]},
            "acceptance": {acceptance["public_key_ed25519"]},
            "operator": {operator_pub} if operator_pub else set(),
        }

    # --- forged evidence ---

    def test_forged_unkeyed_sha256_rehash_rejected(self):
        """Attacker rewrites payload and recomputes content-addressed hash — not Ed25519."""
        doc = self._provenance_body()
        doc["algorithm"] = "sha256-content-addressed"
        body = {k: v for k, v in doc.items() if k not in self.trp._SIG_DROP}
        payload = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        doc["signature_sha256"] = hashlib.sha256(payload).hexdigest()
        doc["content_sha256"] = doc["signature_sha256"]
        ok, reason = self.trp.verify_document(doc)
        self.assertFalse(ok)
        self.assertIn(reason, {"algorithm_not_ed25519", "missing_ed25519_material"})

    def test_forged_evidence_tamper_after_sign_rejected(self):
        key = self.Ed25519PrivateKey.generate()
        doc = self.trp.sign_document(self._provenance_body(), key, key_source="attacker")
        ok, _ = self.trp.verify_document(doc)
        self.assertTrue(ok)
        forged = copy.deepcopy(doc)
        forged["source_sha"] = "f" * 40
        ok, reason = self.trp.verify_document(forged)
        self.assertFalse(ok)
        self.assertEqual(reason, "ed25519_signature_invalid")

    def test_signed_digest_cannot_be_omitted_or_replaced(self):
        provenance, acceptance, _, _ = self._sign_pair()
        for original in (provenance, acceptance):
            for replacement in (None, "", "0" * 64):
                with self.subTest(kind=original["kind"], replacement=replacement):
                    forged = dict(original)
                    if replacement is None:
                        forged.pop("content_sha256")
                    else:
                        forged["content_sha256"] = replacement
                    self.assertEqual(
                        self.trp.verify_ed25519_signature(forged),
                        (False, "content_sha256_mismatch"),
                    )

    def test_forged_signature_bytes_rejected(self):
        key = self.Ed25519PrivateKey.generate()
        other = self.Ed25519PrivateKey.generate()
        doc = self.trp.sign_document(self._provenance_body(), key, key_source="test")
        # Swap signature from a different document / key.
        other_doc = self.trp.sign_document(
            self._provenance_body(image_id="sha256:" + ("22" * 32)),
            other,
            key_source="other",
        )
        doc["signature_ed25519"] = other_doc["signature_ed25519"]
        ok, reason = self.trp.verify_document(doc)
        self.assertFalse(ok)
        self.assertEqual(reason, "ed25519_signature_invalid")

    # --- substituted artifacts ---

    def test_substituted_image_digest_breaks_signature(self):
        key = self.Ed25519PrivateKey.generate()
        doc = self.trp.sign_document(self._provenance_body(), key, key_source="test")
        doc["image_id"] = "sha256:" + ("99" * 32)
        ok, reason = self.trp.verify_document(doc)
        self.assertFalse(ok)
        self.assertEqual(reason, "ed25519_signature_invalid")

    def test_substituted_artifacts_cross_digest_fail(self):
        with tempfile.TemporaryDirectory() as td:
            evidence = Path(td)
            image = "sha256:" + ("11" * 32)
            (evidence / "v2381-tested-image-bind.json").write_text(
                json.dumps(
                    {
                        "image_id": image,
                        "agent_sha256": "aa" * 32,
                        "executor_sha256": "bb" * 32,
                    }
                ),
                encoding="utf-8",
            )
            (evidence / "v2381-remount-image-evidence.json").write_text(
                json.dumps({"docker": {"built": True, "image_id": image}}),
                encoding="utf-8",
            )
            # Substituted E2E artifact points at a different digest.
            (evidence / "v2381-prod-container-e2e-evidence.json").write_text(
                json.dumps({"image_id": "sha256:" + ("ee" * 32)}),
                encoding="utf-8",
            )
            ok, reason, _ = self.trp.cross_artifact_digest_consistency(
                evidence,
                image_id=image,
                agent_sha256="aa" * 32,
                executor_sha256="bb" * 32,
            )
            self.assertFalse(ok)
            self.assertTrue(reason.startswith("image_id_inconsistent"), reason)

    def test_substituted_expect_image_id_rejected_by_deploy(self):
        provenance, acceptance, key, _ = self._sign_pair(key_source="secret_pem")
        allow = {provenance["public_key_ed25519"], acceptance["public_key_ed25519"]}
        authorized, reason, _ = self.deploy_authorization.authorize(
            provenance=provenance,
            acceptance=acceptance,
            expect_source_sha="a" * 40,
            expect_git_tree_sha="b" * 40,
            expect_image_id="sha256:" + ("99" * 32),
            operator_go=True,
            allow_production=True,
            trusted_pubkeys={provenance["public_key_ed25519"]},
            trusted_acceptance_pubkeys={acceptance["public_key_ed25519"]},
            pinned_trust_roots=self._pinned(provenance, acceptance),
        )
        self.assertFalse(authorized)
        self.assertIn("image_id_mismatch", reason)

    # --- incorrect workflow identity ---

    def test_stamped_binding_without_actions_reproof_rejected(self):
        from unittest.mock import patch

        provenance, _, _, _ = self._sign_pair()
        with patch(
            "github_oidc_identity.verify_actions_run",
            return_value=(False, "github_actions_run_unavailable", {}),
        ):
            ok, reason = self.trp.verify_document(provenance, require_ci_identity=True)
        self.assertFalse(ok)
        self.assertTrue(reason.startswith("workflow_identity_reproof_failed:"), reason)

    def test_self_asserted_workflow_identity_without_independent_binding_rejected(self):
        key = self.Ed25519PrivateKey.generate()
        body = self._provenance_body()
        body["workflow_identity"] = {
            "repository": "markMaly/infraops-ai",
            "workflow": "Resolver tests",
            "run_id": "42",
            "workflow_sha": "c" * 40,
        }
        doc = self.trp.sign_document(body, key, key_source="attacker")
        ok, reason = self.trp.verify_document(doc, require_ci_identity=True)
        self.assertFalse(ok)
        self.assertEqual(reason, "workflow_identity_not_independently_bound")

    def test_env_only_trust_roots_cannot_authorize_production(self):
        provenance, acceptance, _, _ = self._sign_pair(key_source="secret_pem")
        authorized, reason, _ = self.deploy_authorization.authorize(
            provenance=provenance,
            acceptance=acceptance,
            expect_source_sha="a" * 40,
            expect_git_tree_sha="b" * 40,
            expect_image_id=provenance["image_id"],
            operator_go=True,
            allow_production=True,
            trusted_pubkeys={provenance["public_key_ed25519"]},
            trusted_acceptance_pubkeys={acceptance["public_key_ed25519"]},
            pinned_trust_roots={
                "provenance": set(),
                "acceptance": set(),
                "operator": set(),
            },
        )
        self.assertFalse(authorized)
        self.assertEqual(reason, "pinned_trust_roots_unprovisioned")

    def test_incorrect_workflow_repository_rejected(self):
        key = self.Ed25519PrivateKey.generate()
        doc = self.trp.sign_document(
            self._provenance_body(
                workflow_identity={
                    "repository": "evil/forge",
                    "workflow": "Resolver tests",
                    "run_id": "42",
                    "workflow_sha": "c" * 40,
                }
            ),
            key,
            key_source="attacker",
        )
        ok, reason = self.trp.verify_document(doc, require_ci_identity=True)
        self.assertFalse(ok)
        self.assertEqual(reason, "workflow_repository_untrusted")

    def test_incorrect_workflow_name_rejected(self):
        key = self.Ed25519PrivateKey.generate()
        doc = self.trp.sign_document(
            self._provenance_body(
                workflow_identity={
                    "repository": "markMaly/infraops-ai",
                    "workflow": "Totally Legit Release",
                    "run_id": "42",
                    "workflow_sha": "c" * 40,
                }
            ),
            key,
            key_source="attacker",
        )
        ok, reason = self.trp.verify_document(doc, require_ci_identity=True)
        self.assertFalse(ok)
        self.assertEqual(reason, "workflow_name_untrusted")

    def test_copied_run_id_resigned_by_arbitrary_key_rejected(self):
        """A-41-03a: live-looking run_id + source_sha is not enough; signer must be pinned."""
        key = self.Ed25519PrivateKey.generate()
        body = self._provenance_body()
        doc = self.trp.sign_document(body, key, key_source="attacker")
        ok, reason = self.trp.verify_document(doc, require_ci_identity=True)
        self.assertFalse(ok)
        self.assertEqual(reason, "pinned_trust_roots_unprovisioned")
        # CI integrity may still check signature + stubbed Actions identity.
        ok_ci, reason_ci = self.trp.verify_document(
            doc, require_ci_identity=True, require_trusted_signer=False
        )
        self.assertTrue(ok_ci, reason_ci)
        pins = {
            "provenance": {doc["public_key_ed25519"]},
            "acceptance": set(),
            "operator": set(),
        }
        ok_pinned, reason_pinned = self.trp.verify_document(
            doc, require_ci_identity=True, pinned_trust_roots=pins
        )
        self.assertTrue(ok_pinned, reason_pinned)
        other = self.trp.sign_document(body, self.Ed25519PrivateKey.generate(), key_source="attacker")
        ok_other, reason_other = self.trp.verify_document(
            other, require_ci_identity=True, pinned_trust_roots=pins
        )
        self.assertFalse(ok_other)
        self.assertEqual(reason_other, "unauthorized_signing_key")

    def test_empty_pin_file_stays_fail_closed(self):
        roots = self.trp.load_pinned_trust_roots()
        self.assertEqual(roots.get("provenance"), set())
        self.assertEqual(roots.get("acceptance"), set())
        self.assertEqual(roots.get("operator"), set())

    def _complete_matrix(self):
        return {
            "security_suite": True,
            "unique_required_ci": True,
            "prod_equivalent_accept": True,
            "extended": True,
            "collected_after_suite": True,
            "incomplete_is_not_pass": True,
        }

    def test_attach_ci_matrix_verifies_original_remount_signature(self):
        """A-41-11: finalize must not re-sign a remount whose signature does not verify."""
        key = self.Ed25519PrivateKey.generate()
        body = self._provenance_body()
        body["gates"] = dict(body["gates"])
        body["gates"]["trusted_ci_security"] = "PENDING"
        remount = self.trp.sign_document(body, key, key_source="ephemeral_ci")
        tampered = dict(remount)
        tampered["image_id"] = "sha256:" + ("99" * 32)
        with self.assertRaises(ValueError) as ctx:
            self.trp.attach_ci_matrix(
                tampered,
                self._complete_matrix(),
                self.Ed25519PrivateKey.generate(),
                key_source="ephemeral_ci",
            )
        self.assertTrue(str(ctx.exception).startswith("original_remount_signature_invalid:"), ctx.exception)

        out = self.trp.attach_ci_matrix(
            remount,
            self._complete_matrix(),
            self.Ed25519PrivateKey.generate(),
            key_source="ephemeral_ci",
        )
        self.assertEqual(out["remount_provenance"]["signature_ed25519"], remount["signature_ed25519"])
        self.assertEqual(out["remount_provenance"]["public_key_ed25519"], remount["public_key_ed25519"])
        ok, reason = self.trp.verify_document(
            out,
            require_ci_identity=True,
            require_complete_gates=True,
            require_trusted_signer=False,
        )
        self.assertTrue(ok, reason)
        stripped = {k: v for k, v in out.items() if k != "remount_provenance"}
        stripped = self.trp.sign_document(
            {k: v for k, v in stripped.items() if k not in self.trp._SIG_DROP},
            self.Ed25519PrivateKey.generate(),
            key_source="attacker",
        )
        ok_strip, reason_strip = self.trp.verify_document(stripped, require_ci_identity=False)
        self.assertFalse(ok_strip)
        self.assertEqual(reason_strip, "remount_signature_required")

    def test_missing_workflow_run_id_blocks_deploy(self):
        key = self.Ed25519PrivateKey.generate()
        accept_key = self.Ed25519PrivateKey.generate()
        body = self._provenance_body(
            workflow_identity={
                "repository": "markMaly/infraops-ai",
                "workflow": "Resolver tests",
                # run_id intentionally omitted for require_ci path after re-sign
            }
        )
        # Strip run_id but keep gates complete so we hit deploy-specific check.
        provenance = self.trp.sign_document(body, key, key_source="secret_pem")
        # Force identity without run_id while keeping a valid signature.
        body2 = {k: v for k, v in provenance.items() if k not in self.trp._SIG_DROP}
        body2["workflow_identity"] = {
            "repository": "markMaly/infraops-ai",
            "workflow": "Resolver tests",
            "workflow_sha": "c" * 40,
        }
        provenance = self.trp.sign_document(body2, key, key_source="secret_pem")
        acceptance = self.trp.assemble_independent_acceptance(
            provenance=provenance,
            private_key=accept_key,
            key_source="secret_pem",
            verdict="PASS",
        )
        # require_ci_identity=True fails first on missing run_id.
        authorized, reason, _ = self.deploy_authorization.authorize(
            provenance=provenance,
            acceptance=acceptance,
            expect_source_sha="a" * 40,
            operator_go=True,
            allow_production=False,
        )
        self.assertFalse(authorized)
        self.assertTrue(
            "workflow_run_id_missing" in reason or "provenance_denied" in reason,
            reason,
        )

    # --- unauthorized keys ---

    def test_unauthorized_ephemeral_key_blocked_for_production(self):
        provenance, acceptance, _, _ = self._sign_pair(key_source="ephemeral_ci")
        authorized, reason, _ = self.deploy_authorization.authorize(
            provenance=provenance,
            acceptance=acceptance,
            expect_source_sha="a" * 40,
            expect_git_tree_sha="b" * 40,
            operator_go=True,
            allow_production=True,
            trusted_pubkeys={provenance["public_key_ed25519"]},
            trusted_acceptance_pubkeys={acceptance["public_key_ed25519"]},
            pinned_trust_roots=self._pinned(provenance, acceptance),
        )
        # Ephemeral still denied even if somehow listed — allow_ephemeral=False.
        self.assertFalse(authorized)
        self.assertIn("ephemeral_signer_untrusted_for_deploy", reason)

    def test_unauthorized_key_not_on_allowlist_rejected(self):
        provenance, acceptance, _, _ = self._sign_pair(key_source="secret_pem")
        attacker_pub = self.trp.public_key_raw_b64(self.Ed25519PrivateKey.generate())
        authorized, reason, _ = self.deploy_authorization.authorize(
            provenance=provenance,
            acceptance=acceptance,
            expect_source_sha="a" * 40,
            expect_git_tree_sha="b" * 40,
            operator_go=True,
            allow_production=True,
            trusted_pubkeys={attacker_pub},  # wrong allowlist
            pinned_trust_roots={
                "provenance": {attacker_pub},
                "acceptance": {acceptance["public_key_ed25519"]},
                "operator": set(),
            },
        )
        self.assertFalse(authorized)
        self.assertIn("unauthorized_signing_key", reason)

    def test_production_requires_trusted_pubkey_allowlist(self):
        provenance, acceptance, _, _ = self._sign_pair(key_source="secret_pem")
        authorized, reason, _ = self.deploy_authorization.authorize(
            provenance=provenance,
            acceptance=acceptance,
            expect_source_sha="a" * 40,
            expect_git_tree_sha="b" * 40,
            operator_go=True,
            allow_production=True,
            trusted_pubkeys=set(),  # empty allowlist
        )
        self.assertFalse(authorized)
        self.assertEqual(reason, "pinned_trust_roots_unprovisioned")

    def test_acceptance_signed_by_same_key_as_provenance_rejected(self):
        key = self.Ed25519PrivateKey.generate()
        provenance = self.trp.sign_document(
            self._provenance_body(), key, key_source="secret_pem"
        )
        # Same key signs "independent" acceptance — must fail.
        acceptance = self.trp.assemble_independent_acceptance(
            provenance=provenance,
            private_key=key,
            key_source="secret_pem",
            verdict="PASS",
        )
        ok, reason = self.trp.verify_acceptance_document(
            acceptance,
            expect_source_sha="a" * 40,
            expect_provenance_content_sha256=provenance["content_sha256"],
            expect_provenance_public_key=provenance["public_key_ed25519"],
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "acceptance_signer_not_independent")

    # --- replayed authorization ---

    def test_replayed_prior_authorization_artifact_rejected(self):
        provenance, acceptance, _, _ = self._sign_pair(key_source="secret_pem")
        allow = {provenance["public_key_ed25519"], acceptance["public_key_ed25519"]}
        prior = {
            "authorized": True,
            "reason": "authorized_software_gate_only_no_auto_deploy",
            "evidence": {"deploy_authorized": True, "production_go": True},
        }
        authorized, reason, _ = self.deploy_authorization.authorize(
            provenance=provenance,
            acceptance=acceptance,
            expect_source_sha="a" * 40,
            expect_git_tree_sha="b" * 40,
            operator_go=True,
            allow_production=True,
            trusted_pubkeys=allow,
            prior_authorization=prior,
            pinned_trust_roots=self._pinned(provenance, acceptance),
        )
        self.assertFalse(authorized)
        self.assertEqual(reason, "replayed_authorization_rejected")

    def test_replay_acceptance_against_different_source_sha_rejected(self):
        provenance, acceptance, _, _ = self._sign_pair(key_source="secret_pem")
        authorized, reason, _ = self.deploy_authorization.authorize(
            provenance=provenance,
            acceptance=acceptance,
            expect_source_sha="e" * 40,  # different freeze tip
            expect_git_tree_sha="b" * 40,
            operator_go=True,
            allow_production=False,
        )
        self.assertFalse(authorized)
        self.assertIn("source_sha_mismatch", reason)

    def test_replay_acceptance_bound_to_old_provenance_content_rejected(self):
        provenance, acceptance, key, accept_key = self._sign_pair(key_source="secret_pem")
        # New provenance (different content hash) with old acceptance.
        body = {k: v for k, v in provenance.items() if k not in self.trp._SIG_DROP}
        body["image_tag"] = "infraops-ai:2.38.1-remount-replay"
        new_prov = self.trp.sign_document(body, key, key_source="secret_pem")
        self.assertNotEqual(new_prov["content_sha256"], provenance["content_sha256"])
        authorized, reason, _ = self.deploy_authorization.authorize(
            provenance=new_prov,
            acceptance=acceptance,  # still points at old content hash
            expect_source_sha="a" * 40,
            expect_git_tree_sha="b" * 40,
            operator_go=True,
            allow_production=False,
        )
        self.assertFalse(authorized)
        self.assertIn("acceptance_provenance_ref_mismatch", reason)

    def test_self_authorized_acceptance_flag_rejected(self):
        provenance, acceptance, key, accept_key = self._sign_pair(key_source="secret_pem")
        body = {k: v for k, v in acceptance.items() if k not in self.trp._SIG_DROP}
        body["deploy_authorized"] = True
        forged = self.trp.sign_document(body, accept_key, key_source="secret_pem")
        allow = {provenance["public_key_ed25519"], forged["public_key_ed25519"]}
        authorized, reason, _ = self.deploy_authorization.authorize(
            provenance=provenance,
            acceptance=forged,
            expect_source_sha="a" * 40,
            expect_git_tree_sha="b" * 40,
            operator_go=True,
            allow_production=True,
            trusted_pubkeys={provenance["public_key_ed25519"]},
            trusted_acceptance_pubkeys={forged["public_key_ed25519"]},
            pinned_trust_roots=self._pinned(provenance, forged),
        )
        self.assertFalse(authorized)
        self.assertEqual(reason, "self_authorized_deploy_forbidden")

    def test_valid_signatures_cannot_authorize_without_external_verifiers(self):
        provenance, acceptance, _, _ = self._sign_pair(key_source="secret_pem")
        authorized, reason, evidence = self.deploy_authorization.authorize(
            provenance=provenance,
            acceptance=acceptance,
            expect_source_sha="a" * 40,
            expect_git_tree_sha="b" * 40,
            expect_image_id=provenance["image_id"],
            operator_go=True,
            allow_production=True,
            trusted_pubkeys={provenance["public_key_ed25519"]},
            trusted_acceptance_pubkeys={acceptance["public_key_ed25519"]},
            pinned_trust_roots=self._pinned(provenance, acceptance),
        )
        self.assertFalse(authorized, reason)
        self.assertEqual(reason, "independent_workflow_and_replay_verification_required")
        self.assertFalse(evidence["deploy_authorized"])
        self.assertFalse(evidence["production_go"])
        self.assertFalse(evidence["physical_writes"])
        self.assertFalse(evidence["exact_overwrite"])

    def test_production_requires_expected_identity_and_separate_roots(self):
        provenance, acceptance, _, _ = self._sign_pair()
        args = dict(
            provenance=provenance, acceptance=acceptance,
            expect_source_sha="a" * 40, expect_git_tree_sha="b" * 40,
            expect_image_id=provenance["image_id"],
            operator_go=True, allow_production=True,
            trusted_pubkeys={provenance["public_key_ed25519"]},
            trusted_acceptance_pubkeys={acceptance["public_key_ed25519"]},
            pinned_trust_roots=self._pinned(provenance, acceptance),
        )
        for field in ("expect_source_sha", "expect_git_tree_sha", "expect_image_id"):
            with self.subTest(field=field):
                ok, reason, _ = self.deploy_authorization.authorize(**(args | {field: None}))
                self.assertFalse(ok)
                self.assertEqual(reason, "expected_release_identity_required")
        ok, reason, _ = self.deploy_authorization.authorize(
            **(args | {"pinned_trust_roots": self._pinned(provenance, acceptance) | {"acceptance": set()}})
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "pinned_trust_roots_unprovisioned")
        overlap = {
            provenance["public_key_ed25519"],
            acceptance["public_key_ed25519"],
        }
        ok, reason, _ = self.deploy_authorization.authorize(
            **(
                args
                | {
                    "trusted_pubkeys": overlap,
                    "trusted_acceptance_pubkeys": overlap,
                    "pinned_trust_roots": {
                        "provenance": overlap,
                        "acceptance": overlap,
                        "operator": set(),
                    },
                }
            )
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "disjoint_acceptance_trust_root_required")

    def test_composed_gate_denies_failed_attestation_and_does_not_consume(self):
        import sqlite3
        import time
        from contextlib import closing, nullcontext
        from unittest.mock import patch
        from authorization_ledger import AuthorizationLedger

        build = self.Ed25519PrivateKey.generate()
        auditor = self.Ed25519PrivateKey.generate()
        operator = self.Ed25519PrivateKey.generate()
        provenance = self.trp.sign_document(
            self._provenance_body(artifact_sha256={
                "infraops-ai-2.38.1-remount.docker.tar.gz": "d" * 64
            }), build, key_source="secret_pem",
        )
        acceptance = self.trp.assemble_independent_acceptance(
            provenance=provenance, private_key=auditor,
            key_source="secret_pem", verdict="PASS",
        )
        now = int(time.time())
        body = {
            "kind": "operator_release_approval_v1",
            "scope": "software_install_only", "target": "nuc",
            "source_sha": provenance["source_sha"],
            "git_tree_sha": provenance["git_tree_sha"],
            "image_id": provenance["image_id"],
            "provenance_sha256": provenance["content_sha256"],
            "acceptance_sha256": acceptance["content_sha256"],
            "nonce": "e" * 64, "issued_at": now - 1, "expires_at": now + 300,
        }
        approval = self.trp.sign_document(body, operator, key_source="operator")
        with tempfile.TemporaryDirectory() as td:
            ledger = Path(td) / "ledger.db"
            AuthorizationLedger.initialize(ledger)

            def ledger_count():
                with closing(sqlite3.connect(ledger.as_uri() + "?mode=ro", uri=True)) as db:
                    return db.execute("SELECT COUNT(*) FROM authorization_consumption").fetchone()[0]

            args = dict(
                provenance=provenance, acceptance=acceptance,
                expect_source_sha=provenance["source_sha"],
                expect_git_tree_sha=provenance["git_tree_sha"],
                expect_image_id=provenance["image_id"],
                operator_go=True, allow_production=True,
                trusted_pubkeys={provenance["public_key_ed25519"]},
                trusted_acceptance_pubkeys={acceptance["public_key_ed25519"]},
                trusted_operator_pubkeys={approval["public_key_ed25519"]},
                pinned_trust_roots=self._pinned(
                    provenance, acceptance, approval["public_key_ed25519"]
                ),
                operator_approval=approval, target="nuc",
                archive_path=Path(td) / "release.tar.gz",
                trusted_workflow_sha="f" * 40,
                gh_binary=Path(td) / "gh", ledger_path=ledger,
                staging_root=Path(td),
            )
            # The protected staging primitive has its own filesystem tests.
            with patch("protected_archive_staging.stage_archive",
                       side_effect=lambda *a, **kw: nullcontext(Path(td) / "snapshot.tar.gz")):
                with patch("github_attestation_verifier.verify_archive_attestation",
                           return_value=(False, "github_attestation_denied")):
                    ok, reason, evidence = self.deploy_authorization.authorize(**args)
                    self.assertFalse(ok)
                    self.assertEqual(reason, "github_attestation_denied")
                    self.assertFalse(evidence["deploy_authorized"])
                    # Even the in-process consuming path must deny failed attestation.
                    ok, reason, evidence = self.deploy_authorization.verify_and_consume(**args)
                    self.assertFalse(ok)
                    self.assertEqual(reason, "github_attestation_denied")
                    self.assertFalse(evidence["deploy_authorized"])
                    self.assertEqual(ledger_count(), 0)
                expired = self.trp.sign_document(
                    body | {"issued_at": now - 300, "expires_at": now - 1},
                    operator, key_source="operator",
                )
                with patch("github_attestation_verifier.verify_archive_attestation") as verify:
                    ok, reason, _ = self.deploy_authorization.authorize(
                        **(args | {"operator_approval": expired})
                    )
                    self.assertFalse(ok)
                    self.assertEqual(reason, "operator_approval_denied:approval_expired_or_invalid")
                    verify.assert_not_called()
                with patch("github_attestation_verifier.verify_archive_attestation",
                           return_value=(True, "github_attestation_verified")):
                    with patch("attested_archive_contract.validate_archive",
                               return_value=(False, "archive_runtime_command_mismatch")):
                        ok, reason, evidence = self.deploy_authorization.authorize(**args)
                        self.assertFalse(ok)
                        self.assertEqual(reason, "archive_runtime_command_mismatch")
                        self.assertFalse(evidence["archive_contract_verified"])
                    with patch("attested_archive_contract.validate_archive",
                               return_value=(True, "archive_contract_verified")):
                        ok, reason, evidence = self.deploy_authorization.authorize(**args)
                        self.assertFalse(ok)
                        self.assertEqual(reason, "verified_inputs_installer_boundary_not_integrated")
                        self.assertTrue(evidence["archive_contract_verified"])
                        self.assertFalse(evidence["ledger_consumed"])
                        self.assertFalse(evidence["production_go"])
                        # Standalone verification must remain non-consuming and repeatable.
                        ok2, reason2, evidence2 = self.deploy_authorization.authorize(**args)
                        self.assertFalse(ok2)
                        self.assertEqual(reason2, "verified_inputs_installer_boundary_not_integrated")
                        self.assertFalse(evidence2["ledger_consumed"])
                        self.assertEqual(ledger_count(), 0)

                        # Only the in-process installer admission may consume the
                        # verified approval, and then both paths must deny replay.
                        ok, reason, evidence = self.deploy_authorization.verify_and_consume(**args)
                        self.assertTrue(ok)
                        self.assertEqual(reason, "verified_single_use_inputs")
                        self.assertTrue(evidence["ledger_consumed"])
                        self.assertFalse(evidence["production_go"])
                        self.assertEqual(ledger_count(), 1)
                        for gate in (self.deploy_authorization.authorize,
                                     self.deploy_authorization.verify_and_consume):
                            ok, reason, evidence = gate(**args)
                            self.assertFalse(ok)
                            self.assertEqual(reason, "authorization_already_consumed")
                            self.assertFalse(evidence["deploy_authorized"])
                            self.assertEqual(ledger_count(), 1)


if __name__ == "__main__":
    unittest.main()
