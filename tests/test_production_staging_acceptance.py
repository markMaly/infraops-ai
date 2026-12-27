"""Production-equivalent staging acceptance and failure diagnostics."""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
BIND_PATH = ROOT / "docs" / "aud-r2-02-production-image-digest.json"


def _exact_from_bind() -> tuple[str, str, str]:
    """Authoritative Exact promote digests from the validated release bind."""
    bind = json.loads(BIND_PATH.read_text(encoding="utf-8"))
    image_id = str((bind.get("image") or {}).get("id") or "")
    inputs = bind.get("build_inputs") or {}
    agent = str(inputs.get("app_py_sha256") or "")
    executor = str(inputs.get("executor_sha256") or "")
    if not image_id.startswith("sha256:") or len(agent) != 64 or len(executor) != 64:
        raise AssertionError(f"invalid_exact_bind:{image_id!r}:{agent!r}:{executor!r}")
    return image_id, agent, executor


# Isolated historical / synthetic fixtures — must NOT drive live Exact acceptance.
HISTORICAL_SUPERSEDED_IMAGE = (
    "sha256:3da85b89535162ad486444a98093c995ece3b86e16d68a5a0e335369ab88d7fc"
)
FIXTURE_AGENT = "a" * 64
FIXTURE_EXECUTOR = "b" * 64


class ProductionStagingAcceptanceTests(unittest.TestCase):
    def test_debian_staging_dockerfile_preserved(self):
        text = (ROOT / "staging" / "Dockerfile.agent").read_text(encoding="utf-8")
        self.assertIn("python:3.12-slim@", text)
        self.assertIn("AUD-R4-08", text)
        self.assertIn("USER 10001:10001", text)
        self.assertNotIn("cgr.dev/chainguard", text)

    def test_managed_recipe_is_chainguard(self):
        text = (ROOT / "scripts" / "runtime_dependencies.py").read_text(encoding="utf-8")
        self.assertIn("CHAINGUARD_PYTHON_IMAGE", text)
        self.assertIn("cgr.dev/chainguard/python@", text)
        self.assertIn("MANAGED_DOCKERFILE", text)

    def test_accept_script_and_authoritative_digest(self):
        from scripts import aud_r4_08_prod_staging_accept as accept

        exact_id, _, _ = _exact_from_bind()
        script = ROOT / "scripts" / "aud_r4_08_prod_staging_accept.py"
        self.assertTrue(script.is_file())
        text = script.read_text(encoding="utf-8")
        self.assertEqual(accept.EXPECTED_IMAGE_ID, exact_id)
        self.assertIn(exact_id.removeprefix("sha256:"), text)
        self.assertNotIn(HISTORICAL_SUPERSEDED_IMAGE.removeprefix("sha256:"), text)
        self.assertIn("tip_rebind", text)
        self.assertIn("INFRAOPS_REQUIRE_AUD_R4_08_CI", text)
        self.assertIn("AUD-R5-03", text)
        self.assertIn("_failure_report", text)
        self.assertIn("accept_marked_successful", text)
        self.assertIn("exact-freeze", text)
        self.assertIn("v2381-hotfix", text)
        self.assertIn("verify_generation_deterministic", text)
        self.assertIn("sbom_security_scan", text)
        self.assertIn("sign_release_evidence", text)
        self.assertTrue((ROOT / "docs" / "v2381" / "aud-r4-08-v2381-candidate-bind.json").is_file())

    def test_phase3_ci_candidate_gate_uses_the_shared_binding_policy(self):
        workflow = (ROOT / ".github" / "workflows" / "resolver-tests.yml").read_text(encoding="utf-8")
        start = workflow.index("name: AUD-R4-08 candidate bind matches regenerate digests")
        end = workflow.index("      - name: Collect sanitized phase3 diagnostics", start)
        gate = workflow[start:end]
        self.assertIn("acceptance._load_v2381_bind()", gate)
        self.assertIn('binding["candidate_acceptance_only"] is True', gate)
        self.assertIn('binding["trusted_release_authority"] is False', gate)
        self.assertNotIn("tip_locals[0]", gate)

    def test_checkout_sha_requires_a_successful_full_git_commit_id(self):
        from scripts import aud_r4_08_prod_staging_accept as accept

        cases = (
            (0, "a" * 40 + "\n", "a" * 40),
            (0, "b" * 64 + "\n", "b" * 64),
            (128, "a" * 40, "unavailable:git_exit_128"),
            (0, "", "unavailable:invalid_git_object_id"),
            (0, "a" * 39, "unavailable:invalid_git_object_id"),
            (0, "g" * 40, "unavailable:invalid_git_object_id"),
        )
        for code, output, expected in cases:
            with self.subTest(code=code, output=output):
                result = subprocess.CompletedProcess(args=[], returncode=code, stdout=output, stderr="")
                with mock.patch.object(accept, "_run", return_value=result) as run:
                    self.assertEqual(accept._git_checkout_sha(), expected)
                self.assertEqual(run.call_args.args[0][-2:], ["--verify", "HEAD^{commit}"])
        with mock.patch.object(accept, "_run", side_effect=FileNotFoundError):
            self.assertEqual(accept._git_checkout_sha(), "unavailable:FileNotFoundError")
        with mock.patch.object(accept, "_run", side_effect=subprocess.TimeoutExpired("git", 1)):
            self.assertEqual(accept._git_checkout_sha(), "unavailable:TimeoutExpired")

    def test_acceptance_lanes_fail_when_git_cannot_resolve_checkout(self):
        from scripts import aud_r4_08_prod_staging_accept as accept

        result = subprocess.CompletedProcess(args=[], returncode=128, stdout="", stderr="fatal")
        with tempfile.TemporaryDirectory(prefix="checkout-failure-") as tmp:
            for lane in (accept.LANE_EXACT_FREEZE, accept.LANE_V2381_HOTFIX):
                with self.subTest(lane=lane), \
                     mock.patch.object(accept, "_run", return_value=result), \
                     mock.patch.object(accept, "_assert_debian_staging_preserved", return_value={}), \
                     mock.patch.object(accept, "_load_bind") as load_bind, \
                     mock.patch.object(accept, "_load_v2381_bind") as load_candidate, \
                     mock.patch("builtins.print"):
                    report = accept.run_acceptance(evidence_dir=pathlib.Path(tmp) / lane, lane=lane)
                self.assertEqual(report["status"], "FAIL")
                self.assertEqual(report["failed_stage"], "checkout_sha")
                self.assertIn("unavailable:git_exit_128", report["root_cause"])
                self.assertFalse(report["accept_marked_successful"])
                load_bind.assert_not_called()
                load_candidate.assert_not_called()

    def test_exact_freeze_lane_passes_without_tip_regenerate(self):
        from scripts import aud_r4_08_prod_staging_accept as accept

        with tempfile.TemporaryDirectory(prefix="aud-r408-exact-") as tmp, \
             mock.patch.object(accept, "_generate_candidate_for_bind", side_effect=AssertionError("unexpected_tip_generation")):
            report = accept.run_exact_freeze_validation(evidence_dir=pathlib.Path(tmp))
        self.assertEqual(report.get("status"), "PASS")
        self.assertEqual(report.get("lane"), "exact-freeze")
        self.assertEqual(report.get("skipped_count"), 0)
        self.assertTrue(report.get("accept_marked_successful"))
        self.assertFalse(report.get("overwrites_f98a2ed9"))
        self.assertTrue(str(report.get("agent_sha256") or "").startswith("b838674e"))

    def test_exact_evidence_survives_windows_style_checkout(self):
        evidence = pathlib.Path("docs") / "evidence" / "exact-f98a2ed9"
        identity = json.loads((ROOT / evidence / "identity.json").read_text(encoding="utf-8"))
        blobs = identity["oci"]["in_tree_blobs"]
        expected = {
            evidence / "oci-manifest.json": blobs["oci_manifest_json_sha256"].removeprefix("sha256:"),
            evidence / "oci-config.json": blobs["oci_config_json_sha256"].removeprefix("sha256:"),
            pathlib.Path("docs") / "aud-r2-02-production-image-sbom.json": identity["identities"]["sbom_sha256"],
        }
        with tempfile.TemporaryDirectory(prefix="exact-checkout-") as tmp:
            subprocess.run(
                ["git", "-c", "core.autocrlf=true", "checkout-index", "--force",
                 "--prefix=" + tmp + os.sep, "--", *(str(path) for path in expected)],
                cwd=ROOT, check=True, capture_output=True,
            )
            for path, digest in expected.items():
                with self.subTest(blob=path):
                    self.assertEqual(hashlib.sha256((pathlib.Path(tmp) / path).read_bytes()).hexdigest(), digest)

    def test_exact_freeze_rejects_missing_or_corrupted_evidence(self):
        from scripts import aud_r4_08_prod_staging_accept as accept

        evidence = pathlib.Path("docs") / "evidence" / "exact-f98a2ed9"
        names = ("identity.json", "oci-manifest.json", "oci-config.json")
        cases = {
            "missing_manifest": "oci_manifest_missing",
            "changed_manifest": "oci_manifest_sha_mismatch",
            "missing_config": "oci_config_missing",
            "changed_config": "oci_config_digest_mismatch",
            "wrong_config_identity": "oci_config_descriptor_mismatch",
            "missing_sbom_pin": "exact_sbom_pin_missing_or_mismatched",
            "wrong_sbom_pin": "exact_sbom_pin_missing_or_mismatched",
            "missing_bind_pin": "exact_sbom_pin_missing_or_mismatched",
            "invalid_bind_pin": "exact_sbom_pin_missing_or_mismatched",
            "changed_sbom": "exact_sbom_sha_drift",
        }
        with tempfile.TemporaryDirectory(prefix="exact-integrity-") as tmp:
            root = pathlib.Path(tmp)
            subprocess.run(
                ["git", "-c", "core.autocrlf=true", "checkout-index", "--force",
                 "--prefix=" + tmp + os.sep, "--", *(str(evidence / name) for name in names)],
                cwd=ROOT, check=True, capture_output=True,
            )
            original = root / evidence
            for case, reason in cases.items():
                with self.subTest(case=case):
                    fixture = root / case
                    shutil.copytree(original, fixture)
                    manifest = fixture / "oci-manifest.json"
                    config = fixture / "oci-config.json"
                    identity_path = fixture / "identity.json"
                    identity = json.loads(identity_path.read_text(encoding="utf-8"))
                    if case == "missing_manifest":
                        manifest.unlink()
                    elif case == "changed_manifest":
                        manifest.write_bytes(manifest.read_bytes() + b" ")
                    elif case == "missing_config":
                        config.unlink()
                    elif case == "changed_config":
                        config.write_bytes(config.read_bytes() + b" ")
                    elif case == "wrong_config_identity":
                        identity["identities"]["oci_config_descriptor"] = "sha256:" + "a" * 64
                    elif case == "missing_sbom_pin":
                        del identity["identities"]["sbom_sha256"]
                    elif case == "wrong_sbom_pin":
                        identity["identities"]["sbom_sha256"] = "a" * 64
                    identity_path.write_text(json.dumps(identity), encoding="utf-8")
                    bind = accept._load_bind()
                    if case == "missing_bind_pin":
                        del bind["sbom"]["sha256"]
                    elif case == "invalid_bind_pin":
                        bind["sbom"]["sha256"] = "not-a-sha256"
                    read_bytes = pathlib.Path.read_bytes

                    def fixture_read_bytes(path):
                        data = read_bytes(path)
                        if case == "changed_sbom" and path == ROOT / "docs" / "aud-r2-02-production-image-sbom.json":
                            return data + b" "
                        return data

                    with (mock.patch.object(accept, "EXACT_EVIDENCE_DIR", fixture),
                          mock.patch.object(accept, "_load_bind", return_value=bind),
                          mock.patch.object(pathlib.Path, "read_bytes", fixture_read_bytes),
                          mock.patch("builtins.print")):
                        report = accept.run_exact_freeze_validation(evidence_dir=root / (case + "-report"))
                    self.assertEqual(report["status"], "FAIL")
                    self.assertFalse(report["accept_marked_successful"])
                    self.assertTrue(report["root_cause"].startswith(reason), report["root_cause"])

    def test_v2381_candidate_bind_not_exact(self):
        bind = json.loads(
            (ROOT / "docs" / "v2381" / "aud-r4-08-v2381-candidate-bind.json").read_text(
                encoding="utf-8"
            )
        )
        exact_id, exact_agent, _ = _exact_from_bind()
        self.assertFalse(bind.get("overwrites_f98a2ed9"))
        self.assertEqual(bind.get("exact_image_frozen"), exact_id)
        inputs = bind.get("build_inputs") or {}
        self.assertNotEqual(inputs.get("app_py_sha256"), exact_agent)
        self.assertNotEqual((bind.get("image") or {}).get("id"), exact_id)
        # Authoritative BUILD-003 PARTIAL bind on main tip remains 24a1031c….
        self.assertTrue(str(inputs.get("app_py_sha256") or "").startswith("24a1031c"))

    def test_tip_local_discovery_selects_match_and_fails_on_invalid_inputs(self):
        from scripts import aud_r4_08_prod_staging_accept as accept

        with tempfile.TemporaryDirectory(prefix="tip-local-discovery-") as tmp:
            root = pathlib.Path(tmp)
            paths = []
            for name, digest in (("a", "a" * 64), ("z", "b" * 64)):
                path = root / "docs" / "v2381" / (name + "-tip-local") / "aud-r4-08-v2381-candidate-bind.json"
                path.parent.mkdir(parents=True)
                path.write_text(json.dumps({"tip_local_only": True, "build_inputs": {"app_py_sha256": digest}}), encoding="utf-8")
                paths.append(path)
            with mock.patch.object(accept, "ROOT", root):
                with mock.patch.object(accept, "_generate_candidate_for_bind", return_value={"agent_sha256": "b" * 64}):
                    self.assertEqual(accept._discover_tip_local_v2381_bind(), paths[1])
                with mock.patch.object(accept, "_generate_candidate_for_bind", return_value={"agent_sha256": "c" * 64}):
                    with self.assertRaisesRegex(SystemExit, "no_tip_local_bind_matches_generated_agent_sha256:" + "c" * 64):
                        accept._discover_tip_local_v2381_bind()
                with mock.patch.object(accept, "_generate_candidate_for_bind", return_value={}):
                    with self.assertRaisesRegex(SystemExit, "generated_tip_local_agent_sha256_unavailable"):
                        accept._discover_tip_local_v2381_bind()
                with mock.patch.object(accept, "_generate_candidate_for_bind", side_effect=RuntimeError("generation_failed")):
                    self.assertEqual(accept._discover_tip_local_v2381_bind(match_generated=False), paths[0])
                    with self.assertRaisesRegex(RuntimeError, "generation_failed"):
                        accept._discover_tip_local_v2381_bind()
                paths[0].write_text("{", encoding="utf-8")
                with self.assertRaisesRegex(SystemExit, "invalid_tip_local_bind:.*JSONDecodeError"):
                    accept._discover_tip_local_v2381_bind()
                paths[0].write_text("[]", encoding="utf-8")
                with self.assertRaisesRegex(SystemExit, "invalid_tip_local_bind:.*expected_object"):
                    accept._discover_tip_local_v2381_bind()

    def test_candidate_build_inputs_imports_from_direct_script_execution_context(self):
        code = (
            "import json,sys; "
            "sys.path=["
            + repr(str(ROOT / "scripts"))
            + "]+[entry for entry in sys.path if entry not in ('', "
            + repr(str(ROOT))
            + ")]; "
            "import aud_r4_08_prod_staging_accept as accept; "
            "release={'agent':b'agent','executor':b'executor',"
            "'provenance':{'upgrade_script':'upgrades/upgrade-infraops-v2381.py'}}; "
            "print(json.dumps(accept._candidate_build_inputs(release)))"
        )
        result = subprocess.run(
            [sys.executable, "-c", code],
            cwd=ROOT / "scripts",
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('"source_tree_sha256"', result.stdout)

    def test_tip_local_bind_override_does_not_rewrite_authoritative(self):
        from scripts import aud_r4_08_prod_staging_accept as accept

        auth_path = ROOT / "docs" / "v2381" / "aud-r4-08-v2381-candidate-bind.json"
        auth = json.loads(auth_path.read_text(encoding="utf-8"))
        tip_path = (
            ROOT / "docs" / "v2381" / "phase3-tip-local" / "aud-r4-08-v2381-candidate-bind.json"
        )
        self.assertTrue(tip_path.is_file())
        tip = json.loads(tip_path.read_text(encoding="utf-8"))
        self.assertTrue(tip.get("tip_local_only"))
        self.assertEqual(
            tip.get("authoritative_release_bind"),
            "docs/v2381/aud-r4-08-v2381-candidate-bind.json",
        )
        auth_agent = (auth.get("build_inputs") or {}).get("app_py_sha256")
        tip_agent = (tip.get("build_inputs") or {}).get("app_py_sha256")
        self.assertTrue(str(auth_agent or "").startswith("24a1031c"))
        self.assertNotEqual(auth_agent, tip_agent)
        self.assertFalse(tip.get("overwrites_f98a2ed9"))
        self.assertEqual(tip.get("exact_image_frozen"), auth.get("exact_image_frozen"))

        # A stale non-authoritative template is regenerated from verified bytes.
        current_path = ROOT / "docs" / "v2381" / "current-candidate-tip-local" / "aud-r4-08-v2381-candidate-bind.json"
        current = json.loads(current_path.read_text(encoding="utf-8"))
        current_agent = (current.get("build_inputs") or {}).get("app_py_sha256")
        generated_agent_bytes = b"generated-agent"
        generated_executor_bytes = b"generated-executor"
        generated_artifact = {
            "agent": generated_agent_bytes,
            "executor": generated_executor_bytes,
            "agent_sha256": hashlib.sha256(generated_agent_bytes).hexdigest(),
            "executor_sha256": hashlib.sha256(generated_executor_bytes).hexdigest(),
            "release_content_sha256": hashlib.sha256(
                generated_agent_bytes + b"\0" + generated_executor_bytes
            ).hexdigest(),
            "provenance": {"upgrade_script": "upgrades/upgrade-infraops-v2381.py"},
        }
        with mock.patch.object(accept, "_generate_candidate_for_bind", return_value=generated_artifact):
            default_bind = accept._load_v2381_bind()
        default_agent = (default_bind.get("build_inputs") or {}).get("app_py_sha256")
        self.assertEqual(default_agent, generated_artifact["agent_sha256"])
        self.assertNotEqual(default_agent, current_agent)
        self.assertNotEqual(default_agent, auth_agent)
        self.assertTrue(default_bind.get("tip_local_only") is True)
        binding = default_bind.get("_binding") or {}
        self.assertEqual(binding.get("mode"), "dynamic_isolated_candidate")
        self.assertTrue(binding.get("candidate_acceptance_only"))
        self.assertFalse(binding.get("trusted_release_authority"))
        self.assertTrue(binding.get("dynamically_generated"))
        self.assertNotEqual(
            binding.get("template_build_inputs"), binding.get("effective_build_inputs")
        )
        self.assertIn("-tip-local", default_bind.get("_bind_path", ""))
        fingerprint_fields = (
            "source_sha",
            "source_tree_sha256",
            "app_py_sha256",
            "executor_sha256",
            "release_content_sha256",
            "dockerfile_sha256",
            "requirements_sha256",
            "upgrade_script_sha256",
            "v238_upgrade_script_sha256",
            "release_generator_sha256",
            "image_builder_sha256",
            "docker_build_context_sha256",
        )
        current_inputs = {field: "a" * 64 for field in fingerprint_fields}
        for field in fingerprint_fields:
            with self.subTest(fingerprint=field):
                stale_inputs = dict(current_inputs, **{field: "b" * 64})
                self.assertEqual(
                    accept._candidate_build_input_error(stale_inputs, current_inputs),
                    f"candidate_build_input_drift:{field}",
                )
        auth_on_disk = json.loads(auth_path.read_text(encoding="utf-8"))
        self.assertTrue(
            str((auth_on_disk.get("build_inputs") or {}).get("app_py_sha256") or "").startswith(
                "24a1031c"
            ),
            msg="authoritative release bind must stay BUILD-003 agent 24a1031c…",
        )

        with mock.patch.dict(
            "os.environ",
            {accept.V2381_BIND_ENV: str(tip_path.relative_to(ROOT))},
        ), mock.patch.object(accept, "_generate_candidate_for_bind", return_value={"agent_sha256": tip_agent}):
            overridden = accept._load_v2381_bind()
        self.assertEqual(
            (overridden.get("build_inputs") or {}).get("app_py_sha256"), tip_agent
        )
        self.assertEqual(
            (overridden.get("_binding") or {}).get("mode"),
            "explicit_immutable_candidate",
        )
        self.assertFalse((overridden.get("_binding") or {}).get("dynamically_generated"))
        self.assertIn("phase3-tip-local", overridden.get("_bind_path", ""))
        with mock.patch.dict(
            "os.environ",
            {accept.V2381_BIND_ENV: str(tip_path.relative_to(ROOT))},
        ), mock.patch.object(accept, "_generate_candidate_for_bind", return_value={"agent_sha256": "c" * 64}):
            with self.assertRaisesRegex(SystemExit, "tip_local_bind_agent_sha256_mismatch"):
                accept._load_v2381_bind()

    def test_digest_bind_matches_expected_payload(self):
        exact_id, exact_agent, exact_executor = _exact_from_bind()
        bind = json.loads(BIND_PATH.read_text(encoding="utf-8"))
        self.assertEqual(bind.get("image", {}).get("id"), exact_id)
        self.assertEqual(
            exact_id,
            "sha256:f98a2ed9830e4773d686304f645348f6e1801535b83e8a496fbbfef5c193ebca",
        )
        inputs = bind.get("build_inputs") or {}
        self.assertEqual(inputs.get("app_py_sha256"), exact_agent)
        self.assertEqual(
            exact_agent,
            "b838674e5111924ab5410c0714eee25f1b9e6231a1be415108ff5cdc6150ba0a",
        )
        self.assertEqual(inputs.get("executor_sha256"), exact_executor)
        self.assertEqual(
            exact_executor,
            "8017fc967584363888fef3deb82e5b8a883e4d79ff847c0820a8c5fb97ef7405",
        )

    def test_ci_job_wired(self):
        text = (ROOT / ".github" / "workflows" / "staging-acceptance.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("prod-equivalent-accept:", text)
        self.assertIn("aud_r4_08_prod_staging_accept.py", text)
        self.assertIn("INFRAOPS_REQUIRE_AUD_R4_08_CI", text)
        self.assertIn("if-no-files-found: error", text)
        self.assertIn("AUD-R5-03", text)
        self.assertIn("AUD-R6-05", text)
        self.assertIn("--synthesize-ci-fallback", text)
        self.assertIn("--record-ci-stage checkout", text)
        self.assertIn("--record-ci-stage python_setup", text)
        self.assertIn("--record-ci-stage dependency_install", text)
        self.assertIn("Ensure accept diagnostics present", text)
        self.assertIn("--lane exact-freeze", text)
        self.assertIn("--lane v2381-hotfix", text)
        self.assertIn("Never force-select an available tip-local bind", text)
        self.assertNotIn("export INFRAOPS_V2381_CANDIDATE_BIND_PATH", text)
        self.assertIn("install_trivy_pinned.py", text)
        self.assertNotIn("evidence_json_missing_after_accept_ci_fallback", text)
        # Debian staging compose job remains (separate from prod-equivalent).
        self.assertIn("\n  staging:\n", text)
        self.assertIn("staging/docker-compose.yml", text)
        self.assertIn("docker compose -f staging/docker-compose.yml build", text)

    def test_sec_1012_includes_aud_r4_08(self):
        from scripts import sec_1012_contracts as contracts

        result = contracts.review()
        self.assertEqual(result["status"], "PASS", msg=result.get("findings"))
        codes = contracts.check_aud_r4_08_prod_staging()
        self.assertEqual(codes, [])

    def test_failure_report_always_writes_json_and_never_pass(self):
        from scripts import aud_r4_08_prod_staging_accept as accept

        with tempfile.TemporaryDirectory() as tmp:
            evidence_dir = pathlib.Path(tmp)
            stages = accept.StageTracker()
            stages.begin("verify_agent_executor_shas")
            report = accept._failure_report(
                evidence_dir=evidence_dir,
                stages=stages,
                root_cause="agent_sha_drift:generated=aaa bind=bbb",
                failed_stage="verify_agent_executor_shas",
                tip_sha="deadbeef" * 5,
                expected_image_id=HISTORICAL_SUPERSEDED_IMAGE,
                actual_image_id="",
                expected_agent_sha256=FIXTURE_AGENT,
                actual_agent_sha256="c" * 64,
                expected_executor_sha256=FIXTURE_EXECUTOR,
                actual_executor_sha256=FIXTURE_EXECUTOR,
                build_fingerprints={"dockerfile_sha256": "d" * 64},
                redacted_logs="Authorization: Bearer super-secret-token-value-here",
            )
            path = evidence_dir / accept.EVIDENCE_NAME
            self.assertTrue(path.is_file())
            loaded = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(loaded["status"], "FAIL")
            self.assertEqual(report["status"], "FAIL")
            self.assertFalse(loaded["accept_marked_successful"])
            self.assertEqual(loaded["failed_stage"], "verify_agent_executor_shas")
            self.assertIn("agent_sha_drift", loaded["root_cause"])
            self.assertEqual(loaded["expected_image_id"], HISTORICAL_SUPERSEDED_IMAGE)
            self.assertEqual(loaded["expected_agent_sha256"], FIXTURE_AGENT)
            self.assertEqual(loaded["actual_agent_sha256"], "c" * 64)
            self.assertIn("dockerfile_sha256", loaded["build_fingerprints"])
            self.assertEqual(loaded["checkout_sha"], "deadbeef" * 5)
            self.assertGreaterEqual(loaded["failed_count"], 1)
            self.assertGreaterEqual(loaded["skipped_count"], 1)
            self.assertNotIn("super-secret-token-value-here", loaded["redacted_logs"])
            log_path = evidence_dir / accept.LOG_NAME
            self.assertTrue(log_path.is_file())

    def test_write_evidence_demotes_pass_when_stages_failed(self):
        from scripts import aud_r4_08_prod_staging_accept as accept

        with tempfile.TemporaryDirectory() as tmp:
            evidence_dir = pathlib.Path(tmp)
            stages = accept.StageTracker()
            stages.begin("probe_image_runtime")
            stages.fail(note="euid_not_10001")
            stages.skip_remaining()
            bad = {
                "audit": "AUD-R4-08",
                "status": "PASS",
                "stages": stages.as_dict(),
                "accept_marked_successful": True,
            }
            accept._write_evidence(evidence_dir, bad)
            loaded = json.loads((evidence_dir / accept.EVIDENCE_NAME).read_text(encoding="utf-8"))
            self.assertEqual(loaded["status"], "FAIL")

    def test_release_generation_is_reproducible_across_process_hash_seeds(self):
        code = (
            "import hashlib,json; "
            "from scripts.release_agent_artifact import generate_release_agent_v2381; "
            "r=generate_release_agent_v2381(); a=r['agent']; e=r['executor']; "
            "compile(a,'app.py','exec'); compile(e,'executor.py','exec'); "
            "print(json.dumps({'agent':hashlib.sha256(a).hexdigest(), "
            "'executor':hashlib.sha256(e).hexdigest(), "
            "'combined':hashlib.sha256(a+b'\\0'+e).hexdigest(), "
            "'reported_agent':r['agent_sha256'], 'reported_executor':r['executor_sha256'], "
            "'reported_combined':r['release_content_sha256']},sort_keys=True))"
        )
        results = []
        for seed in ('1', '123456'):
            env = dict(os.environ, PYTHONHASHSEED=seed)
            result = subprocess.run([sys.executable, '-B', '-c', code], cwd=ROOT, env=env,
                                    capture_output=True, text=True, timeout=180, check=True)
            identity = json.loads(result.stdout)
            for field in ('agent', 'executor', 'combined'):
                self.assertEqual(identity[field], identity['reported_' + field])
            results.append(identity)
        self.assertEqual(results[0], results[1])

    def test_artifact_identity_checks_actual_bytes_and_combined_bind(self):
        from scripts import aud_r4_08_prod_staging_accept as accept

        agent, executor = b'agent', b'executor'
        release = {
            'agent': agent,
            'executor': executor,
            'agent_sha256': hashlib.sha256(agent).hexdigest(),
            'executor_sha256': hashlib.sha256(executor).hexdigest(),
            'release_content_sha256': hashlib.sha256(agent + b'\0' + executor).hexdigest(),
        }
        inputs = {
            'app_py_sha256': release['agent_sha256'],
            'executor_sha256': release['executor_sha256'],
            'release_content_sha256': release['release_content_sha256'],
        }
        self.assertIsNone(accept._release_identity_error(inputs, release))
        for field in inputs:
            with self.subTest(field=field):
                invalid = dict(inputs, **{field: ''})
                self.assertEqual(accept._release_identity_error(invalid, release), f'invalid_bind_digest:{field}')
        for field in ('agent', 'executor'):
            with self.subTest(field=field):
                tampered = dict(release, **{field: b'tampered'})
                self.assertEqual(accept._release_identity_error(inputs, tampered), f'generated_artifact_digest_mismatch:{field}_sha256')
        self.assertEqual(accept._release_identity_error(inputs, dict(release, executor=b'')), 'generated_artifact_bytes_missing')
        self.assertEqual(accept._release_identity_error(dict(inputs, app_py_sha256='0' * 64), release), 'agent_sha_drift')
        self.assertEqual(accept._release_identity_error(dict(inputs, executor_sha256='0' * 64), release), 'executor_sha_drift')
        self.assertEqual(accept._release_identity_error(dict(inputs, release_content_sha256='0' * 64), release), 'release_content_sha_drift')

    def test_combined_digest_mismatch_stops_before_image_build(self):
        import sys
        from scripts import aud_r4_08_prod_staging_accept as accept

        agent, executor = b'agent', b'executor'
        release = {
            'agent': agent, 'executor': executor,
            'agent_sha256': hashlib.sha256(agent).hexdigest(),
            'executor_sha256': hashlib.sha256(executor).hexdigest(),
            'release_content_sha256': hashlib.sha256(agent + b'\0' + executor).hexdigest(),
        }
        bind = {'image': {'id': 'candidate'}, 'build_inputs': {
            'app_py_sha256': release['agent_sha256'],
            'executor_sha256': release['executor_sha256'],
            'release_content_sha256': '0' * 64,
        }}
        generator = mock.MagicMock()
        generator.generate_release_agent_v2381.return_value = release
        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch.dict(sys.modules, {'release_agent_artifact': generator}), \
             mock.patch.object(accept, '_assert_debian_staging_preserved', return_value={}), \
             mock.patch.object(accept, '_git_checkout_sha', return_value='c' * 40), \
             mock.patch.object(accept, '_load_v2381_bind', return_value=bind), \
             mock.patch.object(accept, '_build_managed_image') as build:
            report = accept.run_acceptance(evidence_dir=pathlib.Path(tmp), lane=accept.LANE_V2381_HOTFIX)
            self.assertEqual(report['status'], 'FAIL')
            self.assertEqual(report['failed_stage'], 'verify_agent_executor_shas')
            self.assertEqual(report['root_cause'], 'release_content_sha_drift')
            self.assertFalse(report['accept_marked_successful'])
            build.assert_not_called()

    def test_changed_second_generation_fails_before_image_build(self):
        from scripts import aud_r4_08_prod_staging_accept as accept

        agent, executor = b'agent', b'executor'
        release = {
            'agent': agent, 'executor': executor,
            'agent_sha256': hashlib.sha256(agent).hexdigest(),
            'executor_sha256': hashlib.sha256(executor).hexdigest(),
            'release_content_sha256': hashlib.sha256(agent + b'\0' + executor).hexdigest(),
        }
        bind = {'image': {'id': 'candidate'}, 'build_inputs': {
            'app_py_sha256': release['agent_sha256'],
            'executor_sha256': release['executor_sha256'],
            'release_content_sha256': release['release_content_sha256'],
        }}
        for field in ('agent', 'executor', 'agent_sha256', 'executor_sha256', 'release_content_sha256'):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as tmp:
                value = b'changed' if field in ('agent', 'executor') else '0' * 64
                generator = mock.MagicMock()
                generator.generate_release_agent_v2381.side_effect = [release, dict(release, **{field: value})]
                with mock.patch.dict(sys.modules, {'release_agent_artifact': generator}), \
                     mock.patch.object(accept, '_assert_debian_staging_preserved', return_value={}), \
                     mock.patch.object(accept, '_git_checkout_sha', return_value='c' * 40), \
                     mock.patch.object(accept, '_load_v2381_bind', return_value=bind), \
                     mock.patch.object(accept, '_build_managed_image') as build:
                    report = accept.run_acceptance(evidence_dir=pathlib.Path(tmp), lane=accept.LANE_V2381_HOTFIX)
                self.assertEqual(report['status'], 'FAIL')
                self.assertEqual(report['failed_stage'], 'verify_generation_deterministic')
                self.assertEqual(report['root_cause'], 'release_generation_nondeterministic')
                self.assertFalse(report['accept_marked_successful'])
                build.assert_not_called()

    def test_agent_sha_drift_publishes_fail_evidence(self):
        import sys

        from scripts import aud_r4_08_prod_staging_accept as accept

        bind_agent = "a" * 64
        bind_executor = "b" * 64
        with tempfile.TemporaryDirectory() as tmp:
            evidence_dir = pathlib.Path(tmp)
            fake_release = {
                "agent": b"fake-agent",
                "agent_sha256": "1" * 64,
                "executor_sha256": bind_executor,
            }
            mod = mock.MagicMock()
            mod.generate_release_agent_v2381.return_value = fake_release
            with mock.patch.dict(sys.modules, {"release_agent_artifact": mod}):
                with mock.patch.object(
                    accept,
                    "_assert_debian_staging_preserved",
                    return_value={"debian_staging_preserved": True},
                ):
                    with mock.patch.object(accept, "_git_checkout_sha", return_value="c" * 40):
                        with mock.patch.object(
                            accept,
                            "_load_v2381_bind",
                            return_value={
                                "overwrites_f98a2ed9": False,
                                "exact_image_frozen": accept.EXPECTED_IMAGE_ID,
                                "image": {"id": "sha256:v2381-hotfix-candidate-pending-ci-build"},
                                "build_inputs": {
                                    "app_py_sha256": bind_agent,
                                    "executor_sha256": bind_executor,
                                    "dockerfile_sha256": "d" * 64,
                                    "requirements_sha256": "e" * 64,
                                    "release_content_sha256": "f" * 64,
                                },
                                "tip_sha": "c" * 40,
                            },
                        ):
                            report = accept.run_acceptance(
                                evidence_dir=evidence_dir,
                                allow_tip_rebind=True,
                                lane=accept.LANE_V2381_HOTFIX,
                            )
            self.assertEqual(report["status"], "FAIL")
            self.assertFalse(report["accept_marked_successful"])
            self.assertEqual(report["failed_stage"], "verify_agent_executor_shas")
            self.assertIn("agent_sha_drift", report["root_cause"])
            loaded = json.loads((evidence_dir / accept.EVIDENCE_NAME).read_text(encoding="utf-8"))
            self.assertEqual(loaded["status"], "FAIL")
            self.assertEqual(loaded["expected_agent_sha256"], bind_agent)
            self.assertEqual(loaded["actual_agent_sha256"], "1" * 64)
            self.assertGreaterEqual(loaded["executed_count"], 1)
            self.assertGreaterEqual(loaded["failed_count"], 1)
            self.assertGreaterEqual(loaded["skipped_count"], 1)

    def test_progress_heartbeat_names_running_stage(self):
        from scripts import aud_r4_08_prod_staging_accept as accept

        with tempfile.TemporaryDirectory() as tmp:
            evidence_dir = pathlib.Path(tmp)
            stages = accept.StageTracker(progress_path=evidence_dir / accept.PROGRESS_NAME)
            stages.begin("generate_release_agent")
            progress = json.loads((evidence_dir / accept.PROGRESS_NAME).read_text(encoding="utf-8"))
            self.assertEqual(progress["current"], "generate_release_agent")
            self.assertEqual(progress["status"]["generate_release_agent"], "running")

    def test_synthesize_uses_progress_not_write_evidence(self):
        from scripts import aud_r4_08_prod_staging_accept as accept

        with tempfile.TemporaryDirectory() as tmp:
            evidence_dir = pathlib.Path(tmp)
            stages = accept.StageTracker(progress_path=evidence_dir / accept.PROGRESS_NAME)
            stages.begin("build_managed_image")
            report = accept.synthesize_ci_fallback(evidence_dir)
            self.assertEqual(report["status"], "FAIL")
            self.assertEqual(report["failed_stage"], "build_managed_image")
            self.assertEqual(report["ci_stage_bucket"], "docker_build")
            self.assertIn("harness_aborted_during:build_managed_image", report["root_cause"])
            self.assertNotEqual(report["failed_stage"], "write_evidence")

    def test_synthesize_preserves_existing_agent_sha_drift(self):
        from scripts import aud_r4_08_prod_staging_accept as accept

        with tempfile.TemporaryDirectory() as tmp:
            evidence_dir = pathlib.Path(tmp)
            prior = {
                "status": "FAIL",
                "failed_stage": "verify_agent_executor_shas",
                "root_cause": "agent_sha_drift:generated=aaa bind=bbb",
                "accept_marked_successful": False,
                "checkout_sha": "c" * 40,
            }
            (evidence_dir / accept.EVIDENCE_NAME).write_text(
                json.dumps(prior) + "\n", encoding="utf-8"
            )
            (evidence_dir / accept.PROGRESS_NAME).write_text(
                json.dumps({"current": "write_evidence", "status": {"write_evidence": "running"}}),
                encoding="utf-8",
            )
            report = accept.synthesize_ci_fallback(
                evidence_dir,
                step_outcomes={"checkout": "success", "python_setup": "success"},
            )
            self.assertEqual(report["failed_stage"], "verify_agent_executor_shas")
            self.assertIn("agent_sha_drift", report["root_cause"])
            self.assertTrue(report.get("primary_failure_preserved"))

    def test_pre_harness_checkout_failure_wins(self):
        from scripts import aud_r4_08_prod_staging_accept as accept

        with tempfile.TemporaryDirectory() as tmp:
            evidence_dir = pathlib.Path(tmp)
            report = accept.synthesize_ci_fallback(
                evidence_dir,
                step_outcomes={
                    "checkout": "failure",
                    "python_setup": "skipped",
                    "dependency_install": "skipped",
                },
                checkout_sha="d" * 40,
            )
            self.assertEqual(report["failed_stage"], "checkout")
            self.assertEqual(report["ci_stage_bucket"], "checkout")
            self.assertEqual(report["root_cause"], "ci_step_failed:checkout")
            loaded = json.loads((evidence_dir / accept.EVIDENCE_NAME).read_text(encoding="utf-8"))
            self.assertEqual(loaded["failed_stage"], "checkout")

    def test_record_ci_stage_does_not_overwrite_earlier_failure(self):
        from scripts import aud_r4_08_prod_staging_accept as accept

        with tempfile.TemporaryDirectory() as tmp:
            evidence_dir = pathlib.Path(tmp)
            accept.record_ci_stage(evidence_dir, "checkout", "failure", checkout_sha="e" * 40)
            later = accept.record_ci_stage(evidence_dir, "python_setup", "failure")
            self.assertEqual(later["failed_stage"], "checkout")
            loaded = json.loads((evidence_dir / accept.EVIDENCE_NAME).read_text(encoding="utf-8"))
            self.assertEqual(loaded["failed_stage"], "checkout")

    def test_synthesize_leaves_pass_untouched(self):
        from scripts import aud_r4_08_prod_staging_accept as accept

        with tempfile.TemporaryDirectory() as tmp:
            evidence_dir = pathlib.Path(tmp)
            prior = {"status": "PASS", "accept_marked_successful": True, "failed_stage": None}
            (evidence_dir / accept.EVIDENCE_NAME).write_text(json.dumps(prior) + "\n", encoding="utf-8")
            report = accept.synthesize_ci_fallback(evidence_dir)
            self.assertEqual(report["status"], "PASS")
            loaded = json.loads((evidence_dir / accept.EVIDENCE_NAME).read_text(encoding="utf-8"))
            self.assertEqual(loaded["status"], "PASS")

    def test_infer_artifact_generation_from_progress(self):
        from scripts import aud_r4_08_prod_staging_accept as accept

        stage, cause = accept.infer_primary_failure(
            progress={"current": "generate_release_agent", "status": {"generate_release_agent": "running"}},
        )
        self.assertEqual(stage, "generate_release_agent")
        self.assertEqual(accept.ci_stage_bucket(stage), "artifact_generation")
        self.assertIn("generate_release_agent", cause)


if __name__ == "__main__":
    unittest.main()
