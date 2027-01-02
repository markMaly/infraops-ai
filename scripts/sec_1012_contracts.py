#!/usr/bin/env python3
"""SEC-10/11/12 static contracts for PR #19 (secret-free reports).

Checks tracked staging/deploy/CI artefacts for container hardening and
supply-chain scanner wiring. Never prints secret values — only paths/categories.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def check_staging_dockerfile() -> list[str]:
    text = _read("staging/Dockerfile.agent")
    errors = []
    if "USER 10001:10001" not in text and not re.search(r"(?m)^USER\s+10001\b", text):
        errors.append("dockerfile_missing_non_root_user")
    if "requirements-integrations.lock.txt" not in text:
        errors.append("dockerfile_missing_lockfile_pin")
    if re.search(r"(?m)^USER\s+0\b|^USER\s+root\b", text):
        errors.append("dockerfile_runs_as_root")
    # SEC-16 F-03: image default must not advertise all-interfaces bind.
    if re.search(r"(?m)^ENV[^\n]*INFRAOPS_STAGING_BIND=0\.0\.0\.0", text) or \
       "INFRAOPS_STAGING_BIND=0.0.0.0" in text:
        errors.append("dockerfile_default_bind_all_interfaces")
    if "INFRAOPS_STAGING_BIND=127.0.0.1" not in text:
        errors.append("dockerfile_missing_loopback_default_bind")
    # AUD-R2-06: base image must be digest-pinned (no floating mutable tag alone).
    if not re.search(r"(?m)^FROM\s+\S+@sha256:[0-9a-f]{64}\s*$", text):
        errors.append("dockerfile_base_missing_digest_pin")
    # AUD-R4-08: Debian staging remains; Chainguard is the managed production candidate only.
    if "python:3.12-slim@" not in text:
        errors.append("dockerfile_debian_staging_base_replaced")
    if "AUD-R4-08" not in text:
        errors.append("dockerfile_missing_aud_r4_08_keep_debian_note")
    return errors


def check_aud_r4_08_prod_staging() -> list[str]:
    """AUD-R4-08: mandatory production-equivalent acceptance stays wired."""
    errors: list[str] = []
    script = ROOT / "scripts" / "aud_r4_08_prod_staging_accept.py"
    if not script.is_file():
        errors.append("aud_r4_08_script_missing")
        return errors
    text = script.read_text(encoding="utf-8")
    for needle, code in (
        ("EXPECTED_IMAGE_ID", "aud_r4_08_missing_expected_image_id"),
        ("tip_rebind", "aud_r4_08_missing_tip_rebind_path"),
        ("INFRAOPS_REQUIRE_AUD_R4_08_CI", "aud_r4_08_missing_ci_require_flag"),
        ("_hermetic_access_sso", "aud_r4_08_missing_access_sso_hermetic"),
        ("_hermetic_backup_rollback", "aud_r4_08_missing_backup_rollback"),
        ("_ui_and_webhook_workflows", "aud_r4_08_missing_ui_webhook"),
        ("_probe_image_runtime", "aud_r4_08_missing_image_probes"),
        ("debian_staging_preserved", "aud_r4_08_missing_debian_preserve_check"),
        # AUD-R5-03: failure diagnostics must always be published.
        ("AUD-R5-03", "aud_r4_08_missing_aud_r5_03_diagnostics"),
        ("_failure_report", "aud_r4_08_missing_failure_report_helper"),
        ("failed_stage", "aud_r4_08_missing_failed_stage_field"),
        ("root_cause", "aud_r4_08_missing_root_cause_field"),
        ("build_fingerprints", "aud_r4_08_missing_build_fingerprints"),
        ("redacted_logs", "aud_r4_08_missing_redacted_logs"),
        ("accept_marked_successful", "aud_r4_08_missing_accept_success_guard"),
        # AUD-R6-05: pre-harness + crash progress must preserve the primary cause.
        ("AUD-R6-05", "aud_r4_08_missing_aud_r6_05_diagnostics"),
        ("synthesize_ci_fallback", "aud_r4_08_missing_ci_fallback_synthesizer"),
        ("infer_primary_failure", "aud_r4_08_missing_primary_failure_infer"),
        ("CI_PRE_HARNESS_STAGES", "aud_r4_08_missing_pre_harness_stages"),
        ("PROGRESS_NAME", "aud_r4_08_missing_stage_progress_file"),
    ):
        if needle not in text:
            errors.append(code)
    workflow = _read(".github/workflows/staging-acceptance.yml")
    if "prod-equivalent-accept:" not in workflow and "aud-r4-08-prod-staging:" not in workflow:
        errors.append("aud_r4_08_ci_job_missing")
    if "aud_r4_08_prod_staging_accept.py" not in workflow:
        errors.append("aud_r4_08_ci_script_not_wired")
    if "INFRAOPS_REQUIRE_AUD_R4_08_CI" not in workflow:
        errors.append("aud_r4_08_ci_require_flag_missing")
    if "if-no-files-found: error" not in workflow:
        errors.append("aud_r4_08_ci_missing_upload_fail_closed")
    if "AUD-R5-03" not in workflow and "aud-r5-03" not in workflow:
        errors.append("aud_r4_08_ci_missing_aud_r5_03_wiring")
    if "AUD-R6-05" not in workflow:
        errors.append("aud_r4_08_ci_missing_aud_r6_05_wiring")
    if "--synthesize-ci-fallback" not in workflow:
        errors.append("aud_r4_08_ci_missing_synthesize_fallback")
    if "--record-ci-stage checkout" not in workflow:
        errors.append("aud_r4_08_ci_missing_checkout_stage_record")
    if "--record-ci-stage python_setup" not in workflow:
        errors.append("aud_r4_08_ci_missing_python_setup_stage_record")
    if "--record-ci-stage dependency_install" not in workflow:
        errors.append("aud_r4_08_ci_missing_dependency_install_stage_record")
    # Must not emit write_evidence as the default missing-JSON cause (later-stage noise).
    if "failed_stage\": \"write_evidence\"" in workflow and "evidence_json_missing_after_accept_ci_fallback" in workflow:
        errors.append("aud_r4_08_ci_fallback_overwrites_primary_with_write_evidence")
    bind = ROOT / "docs" / "aud-r2-02-production-image-digest.json"
    if not bind.is_file():
        errors.append("aud_r4_08_digest_bind_missing")
        return errors
    # Authoritative Exact promote Id lives in the digest bind; script fallback must match.
    try:
        bind_data = json.loads(bind.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        errors.append("aud_r4_08_digest_bind_unparseable")
        return errors
    exact_id = str((bind_data.get("image") or {}).get("id") or "")
    exact_hex = exact_id.removeprefix("sha256:")
    if len(exact_hex) != 64:
        errors.append("aud_r4_08_digest_bind_missing_image_id")
    elif exact_hex not in text:
        errors.append("aud_r4_08_missing_authoritative_digest")
    # Superseded Exact pins must not remain as the script's EXPECTED_IMAGE_ID.
    for stale in (
        "3da85b89535162ad486444a98093c995ece3b86e16d68a5a0e335369ab88d7fc",
        "0c319f788d8570f3847c06b8d9df7160b50b78137f902d9ec4f3c847bdf69e7d",
        "5347626e5ea80887653871612521983348423db5dff04b6e9b226015520e4154",
        "b9433d94ebe7dc6569c9c4c5bcdd943fe0d6b8c81b5b815cfecbb8395facb26c",
        "9c57eb69084ca12c84ac46b147428afa612934ca0d4a2a2cb0c8fc646e5b3a76",
    ):
        if stale in text and stale != exact_hex:
            errors.append(f"aud_r4_08_stale_expected_digest:{stale[:12]}")
    return errors


def check_production_privilege_isolation() -> list[str]:
    """AUD-R3-02: managed production image + runtime override must isolate privilege."""
    errors: list[str] = []
    managed = _read("scripts/runtime_dependencies.py")
    if "USER 10001:10001" not in managed:
        errors.append("managed_dockerfile_missing_non_root_user")
    if 'AGENT_RUNTIME_UID = 10001' not in managed:
        errors.append("managed_agent_runtime_uid_missing")
    if 'INFRAOPS_AGENT_DATABASE_UID": "0"' in managed or "INFRAOPS_AGENT_DATABASE_UID\": \"0\"" in managed:
        errors.append("configure_runtime_still_forces_root_db_uid")
    if 'INFRAOPS_AGENT_DATABASE_UID": str(AGENT_RUNTIME_UID)' not in managed and \
       'INFRAOPS_AGENT_DATABASE_UID": str(AGENT_RUNTIME_UID)' not in managed.replace("'", '"'):
        if 'str(AGENT_RUNTIME_UID)' not in managed or "INFRAOPS_AGENT_DATABASE_UID" not in managed:
            errors.append("configure_runtime_missing_non_root_db_uid")
    for needle, code in (
        ('"user": AGENT_RUNTIME_USER', "runtime_override_missing_non_root_user"),
        ('"cap_drop": ["ALL"]', "runtime_override_missing_cap_drop"),
        ('"read_only": True', "runtime_override_missing_read_only"),
        ("no-new-privileges:true", "runtime_override_missing_no_new_privileges"),
        ("runtime_docker_sock_forbidden", "runtime_missing_docker_sock_forbid"),
        ("runtime_agent_euid_mismatch", "runtime_missing_euid_verify"),
        ("INFRAOPS_REQUIRE_NON_ROOT_AGENT", "runtime_missing_non_root_require"),
        ("INFRAOPS_PRIVILEGED_RECOVERY_WORKER", "runtime_missing_recovery_worker_identity"),
    ):
        if needle not in managed:
            errors.append(code)
    scan = _read("scripts/aud_r2_02_production_image_scan.py")
    if "unexpected_default_uid" in scan:
        errors.append("scan_still_requires_root_default_euid")
    if "public_agent_default_euid_not_isolated" not in scan:
        errors.append("scan_missing_non_root_default_euid_gate")
    if "required_default_euid\": 10001" not in scan and "required_default_euid\": 10001" not in scan.replace("'", '"'):
        if "required_default_euid" not in scan:
            errors.append("scan_missing_required_default_euid")
    guard = _read("resolver/executor_guard.py")
    if "def executor_rpc_peer_authorized(" not in guard:
        errors.append("executor_missing_peercred_auth")
    v237 = _read("upgrades/upgrade-infraops-v237.py")
    if "_infraops_executor_peer_ok" not in v237:
        errors.append("v237_missing_peercred_gate")
    if "privilege_isolation_failed:agent_euid_root" not in v237:
        errors.append("v237_missing_startup_euid_guard")
    return errors


def _service_block(text: str, name: str) -> str:
    """Return the YAML body for a top-level compose service (best-effort)."""
    marker = f"\n  {name}:"
    if marker not in text:
        return ""
    rest = text.split(marker, 1)[1]
    # Next top-level service under `services:` is indented with exactly two spaces.
    match = re.search(r"\n  [A-Za-z0-9_-]+:", rest)
    return rest if match is None else rest[: match.start()]


def check_staging_compose() -> list[str]:
    text = _read("staging/docker-compose.yml")
    errors = []
    # Real socket bind paths only — ignore prose that mentions the socket.
    if re.search(r"(?i)(/var)?/run/docker\.sock|docker\.sock:", text):
        errors.append("compose_docker_sock_mount")
    if re.search(r"(?m)^\s*privileged:\s*true\b", text):
        errors.append("compose_privileged_true")
    for needle, code in (
        ("cap_drop:", "compose_missing_cap_drop"),
        ("no-new-privileges", "compose_missing_no_new_privileges"),
        ("pids_limit:", "compose_missing_pids_limit"),
        ("mem_limit:", "compose_missing_mem_limit"),
        ("internal: true", "compose_missing_internal_network"),
        ('user: "10001:10001"', "compose_agent_not_non_root"),
        ("INFRAOPS_AGENT_DATABASE_UID: \"10001\"", "compose_agent_uid_not_aligned"),
    ):
        if needle not in text:
            errors.append(code)
    agent_block = _service_block(text, "agent")
    recovery_block = _service_block(text, "recovery-target")
    if "127.0.0.1:8090:8090" not in agent_block:
        errors.append("compose_agent_missing_loopback_publish")
    if re.search(r"(?m)^\s*ports:\s*$", recovery_block):
        errors.append("compose_recovery_publishes_host_ports")
    if "10.89.0.21" not in text:
        errors.append("compose_recovery_ip_missing")
    # AUD-R2-06: third-party images used in release validation must be digest-pinned.
    for m in re.finditer(r"(?m)^\s*image:\s*(\S+)\s*$", text):
        ref = m.group(1).strip().strip("\"'")
        if ref.startswith("${") or "Dockerfile" in ref:
            continue
        if "@sha256:" not in ref:
            errors.append(f"compose_image_missing_digest:{ref}")
        if re.search(r":(latest|stable|weekly)(@|$)", ref):
            errors.append(f"compose_mutable_tag_forbidden:{ref}")
    return errors


def check_security_workflow() -> list[str]:
    text = _read(".github/workflows/m610-security.yml")
    errors = []
    for needle, code in (
        ("pip-audit", "ci_missing_pip_audit"),
        ("cyclonedx", "ci_missing_cyclonedx"),
        ("gitleaks", "ci_missing_gitleaks"),
        ("semgrep", "ci_missing_semgrep"),
        ("trivy", "ci_missing_trivy"),
        ("trivy-production-image", "ci_missing_trivy_production_image"),
        ("aud_r2_02_production_image_scan.py", "ci_missing_aud_r2_02_image_scan"),
        ("aud-r2-02-production-image-sbom.json", "ci_missing_aud_r2_02_image_sbom_path"),
        ("zap", "ci_missing_zap"),
        ("zap-authenticated-dast", "ci_missing_zap_authenticated_dast"),
        ("zap_authenticated_dast.py", "ci_missing_zap_authenticated_dast_script"),
        ("m610_source_security.py", "ci_missing_source_security"),
        ("sec_1012_contracts.py", "ci_missing_contracts"),
        ("requirements-audit-tools.lock.txt", "ci_missing_audit_tools_lock"),
        ("requirements-build-tools.lock.txt", "ci_missing_build_tools_lock"),
        ("install_trivy_pinned.py", "ci_missing_trivy_pinned_installer"),
        ("version: v0.77.0", "ci_missing_trivy_version_pin"),
        ("security_scan_repro.py", "ci_missing_scan_repro_metadata"),
    ):
        if needle.lower() not in text.lower():
            errors.append(code)
    # AUD-R2-02 path split: never repurpose SEC-12 requirements SBOM for image SBOM.
    if "trivy-production-image" in text and "docs/aud-r2-02-production-image-sbom.json" not in text:
        errors.append("ci_image_sbom_path_collision_risk")
    # AUD-R2-01 / AUD-R3-07: public /health baseline separate from authenticated active DAST.
    if "zap-isolated-rc:" not in text:
        errors.append("ci_missing_zap_isolated_rc_job")
    if "zap-baseline.py -t http://zap-agent:8090/health" not in text:
        errors.append("ci_zap_isolated_health_target_missing")
    if "zap-authenticated-dast:" not in text:
        errors.append("ci_missing_zap_authenticated_dast_job")
    plan = ROOT / "deploy" / "zap" / "authenticated-dast.yaml"
    if plan.is_file():
        plan_text = plan.read_text(encoding="utf-8")
        if "failOnError: true" not in plan_text:
            errors.append("ci_zap_auth_fail_on_error_missing")
        if "type: activeScan" not in plan_text:
            errors.append("ci_zap_auth_active_scan_missing")
        if "type: exitStatus" not in plan_text:
            errors.append("ci_zap_auth_exit_status_missing")
        if "failOnError: false" in plan_text:
            errors.append("ci_zap_auth_fail_on_error_false_forbidden")
    else:
        errors.append("ci_missing_zap_authenticated_dast_plan")
    if "aud-r3-07-evidence.json" not in text:
        errors.append("ci_missing_aud_r3_07_evidence_gate")
    # Prefer SHA-pinned actions for high-risk supply chain.
    unpinned = []
    for line in text.splitlines():
        m = re.match(r"\s*(?:-\s*)?uses:\s*([^\s#]+)", line)
        if not m:
            continue
        ref = m.group(1)
        if ref.startswith(("./", "docker://")):
            continue
        if not re.search(r"@[0-9a-f]{40}$", ref):
            unpinned.append(ref.split("@")[0])
    if unpinned:
        errors.append("ci_actions_not_sha_pinned:" + ",".join(sorted(set(unpinned))))
    # AUD-R2-06: forbid mutable scanner tags in release validation.
    if re.search(r"zaproxy/zaproxy:(stable|weekly|latest)\b", text):
        errors.append("ci_zap_mutable_tag_forbidden")
    if "zaproxy/zaproxy:2.17.1@sha256:" not in text:
        errors.append("ci_zap_missing_version_digest_pin")
    if "semgrep/semgrep:1.110.0@sha256:" not in text:
        errors.append("ci_semgrep_missing_digest_pin")
    if "curlimages/curl:8.10.1@sha256:" not in text:
        errors.append("ci_curl_missing_digest_pin")
    # AUD-R3-06: never execute mutable remote Trivy install.sh from main.
    if re.search(r"aquasecurity/trivy/.*/contrib/install\.sh", text):
        errors.append("ci_mutable_trivy_install_script_forbidden")
    if "pip install --upgrade pip" in text and "requirements-build-tools.lock.txt" not in text:
        errors.append("ci_floating_pip_upgrade_forbidden")
    return errors


def check_continuous_scan_workflow() -> list[str]:
    """AUD-R2-05 + AUD-R3-08: daily continuous scan; never auto-merge/deploy."""
    path = ROOT / ".github/workflows/continuous-security-scan.yml"
    errors = []
    if not path.is_file():
        return ["ci_missing_continuous_security_scan_workflow"]
    text = path.read_text(encoding="utf-8")
    if "schedule:" not in text or "cron:" not in text:
        errors.append("continuous_scan_missing_daily_schedule")
    if "pip-audit" not in text.lower():
        errors.append("continuous_scan_missing_dependency_audit")
    if "scan-type: image" not in text and "scan-type:image" not in text:
        errors.append("continuous_scan_missing_container_image_scan")
    if "auto_merge: False" not in text and "auto_merge\": false" not in text.lower():
        # Explicit policy markers in workflow / summaries.
        if "Never auto-merge" not in text and "never auto-merge" not in text.lower():
            errors.append("continuous_scan_missing_no_automerge_policy")
    # Only fail if a workflow step actually invokes merge/deploy — not guard prose.
    if re.search(r"(?m)^\s*(-\s*)?run:.*\bgh\s+pr\s+merge\b", text):
        errors.append("continuous_scan_automerge_forbidden")
    if re.search(r"(?i)automerge:\s*true", text):
        errors.append("continuous_scan_automerge_true_forbidden")
    # AUD-R3-08: production digest + aggregate + independent legs.
    if "production-digest-scan:" not in text:
        errors.append("continuous_scan_missing_production_digest_job")
    if "aggregate-security-findings:" not in text:
        errors.append("continuous_scan_missing_aggregate_job")
    if "continuous_security_aggregate.py" not in text:
        errors.append("continuous_scan_missing_aggregate_script")
    if "jarvis-daily-briefing-security.json" not in text:
        errors.append("continuous_scan_missing_jarvis_briefing_artifact")
    if "continue-on-error: true" not in text:
        errors.append("continuous_scan_missing_independent_continue_on_error")
    if "production-deployed-digest.json" not in text:
        errors.append("continuous_scan_missing_deployed_digest_preference")
    if "jarvis-daily-briefing-security.json" not in text:
        errors.append("continuous_scan_missing_jarvis_briefing_feed")
    if "install_trivy_pinned.py" not in text:
        errors.append("continuous_scan_missing_trivy_pinned_installer")
    if re.search(r"aquasecurity/trivy/.*/contrib/install\.sh", text):
        errors.append("continuous_scan_mutable_trivy_install_forbidden")
    # Prefer SHA-pinned actions.
    unpinned = []
    for line in text.splitlines():
        m = re.match(r"\s*(?:-\s*)?uses:\s*([^\s#]+)", line)
        if not m:
            continue
        ref = m.group(1)
        if ref.startswith(("./", "docker://")):
            continue
        if not re.search(r"@[0-9a-f]{40}$", ref):
            unpinned.append(ref.split("@")[0])
    if unpinned:
        errors.append("continuous_scan_actions_not_sha_pinned:" + ",".join(sorted(set(unpinned))))
    return errors


def check_managed_production_dockerfile_digest() -> list[str]:
    """AUD-R3-06 / SEC-15: production MANAGED_DOCKERFILE must pin base by digest."""
    text = _read("scripts/runtime_dependencies.py")
    errors = []
    # Historical slim pin kept for enrolled-host allowlist; active MANAGED is Chainguard.
    if "PYTHON_SLIM_DIGEST" not in text or "PYTHON_SLIM_IMAGE" not in text:
        errors.append("managed_dockerfile_missing_base_digest_constant")
    if "sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016" not in text:
        errors.append("managed_dockerfile_base_digest_mismatch_vs_pins")
    if "CHAINGUARD_PYTHON_DIGEST" not in text or "CHAINGUARD_PYTHON_DEV_DIGEST" not in text:
        errors.append("managed_dockerfile_missing_chainguard_digest_constants")
    if "sha256:d6c32247381f39d69ee601d04edf8691c6cf53263623885eeb536311b8c92c2d" not in text:
        errors.append("managed_dockerfile_chainguard_runtime_digest_mismatch")
    if "sha256:30371a2658888f072852e17b80b1f4d7e18d70672564643004d8e61027a4f547" not in text:
        errors.append("managed_dockerfile_chainguard_dev_digest_mismatch")
    managed_start = text.find("MANAGED_DOCKERFILE =")
    if managed_start < 0:
        errors.append("managed_dockerfile_assignment_missing")
    else:
        # Active MANAGED ends before the next historical allowlist constant.
        pre_sec15 = text.find("_MANAGED_DOCKERFILE_NONROOT_PRE_R301", managed_start)
        managed_body = text[
            managed_start : pre_sec15 if pre_sec15 > managed_start else managed_start + 2500
        ]
        if (
            "CHAINGUARD_PYTHON_IMAGE" not in managed_body
            and "cgr.dev/chainguard/python@" not in managed_body
        ):
            errors.append("managed_dockerfile_not_chainguard_pinned")
        if "CHAINGUARD_PYTHON_DEV_IMAGE" not in managed_body and "AS builder" not in managed_body:
            errors.append("managed_dockerfile_missing_chainguard_builder_stage")
        # Package install lines only — comments may mention OpenSSH as forbidden.
        install_lines = [
            ln for ln in managed_body.splitlines()
            if "apt-get install" in ln or "apk add" in ln
        ]
        if any("openssh" in ln.lower() for ln in install_lines):
            errors.append("managed_dockerfile_must_not_install_openssh")
        if "pip>=" in managed_body or "setuptools>=" in managed_body:
            errors.append("managed_dockerfile_floating_build_tool_range")
    if "pip==26.2.0" not in text or "setuptools==84.1.0" not in text or "wheel==0.48.0" not in text:
        errors.append("managed_dockerfile_missing_exact_build_tool_pins")
    if "wheel==0.45.1" in text and "PIP_BUILD_TOOLS" in text:
        # Vulnerable pin must not remain in active PIP_BUILD_TOOLS (CVE-2026-24049 HIGH).
        managed = text[text.find("PIP_BUILD_TOOLS"): text.find("PIP_BUILD_TOOLS") + 200]
        if "wheel==0.45.1" in managed:
            errors.append("managed_dockerfile_wheel_cve_2026_24049_pin")
    for rel in (
        "requirements-build-tools.lock.txt",
        "requirements-audit-tools.lock.txt",
        "scripts/install_trivy_pinned.py",
        "scripts/continuous_security_aggregate.py",
    ):
        if not (ROOT / rel).is_file():
            errors.append(f"missing_supply_chain_artifact:{rel}")
    return errors


def check_scanner_pins_file() -> list[str]:
    path = ROOT / "deploy/security-scanner-pins.json"
    if not path.is_file():
        return ["missing_security_scanner_pins_json"]
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return ["pins_json_invalid"]
    errors: list[str] = []
    policy = data.get("policy") or {}
    if policy.get("auto_merge_dependency_updates") is not False:
        errors.append("pins_policy:auto_merge_must_be_false")
    if policy.get("auto_deploy_on_scan") is not False:
        errors.append("pins_policy:auto_deploy_must_be_false")
    if policy.get("mutable_remote_install_scripts_forbidden") is not True:
        errors.append("pins_policy:mutable_remote_install_scripts_must_be_forbidden")
    scanners = data.get("scanners") or {}
    for key in ("pip-audit", "cyclonedx-bom", "trivy", "semgrep", "zap"):
        if key not in scanners:
            errors.append(f"pins_missing_scanner:{key}")
    trivy = scanners.get("trivy") or {}
    artifact = trivy.get("linux_amd64_tar") or {}
    if not str(artifact.get("sha256") or "") or len(str(artifact.get("sha256"))) != 64:
        errors.append("pins_trivy_missing_artifact_sha256")
    if "contrib/install.sh" in str(artifact.get("url") or ""):
        errors.append("pins_trivy_mutable_install_url")
    zap_image = str((scanners.get("zap") or {}).get("image") or "")
    if ":stable" in zap_image or ":weekly" in zap_image or ":latest" in zap_image:
        errors.append("pins_zap_mutable_tag_forbidden")
    if "@sha256:" not in zap_image:
        errors.append("pins_zap_missing_digest")
    semgrep_image = str((scanners.get("semgrep") or {}).get("image") or "")
    if "@sha256:" not in semgrep_image:
        errors.append("pins_semgrep_missing_digest")
    for name, row in (data.get("images") or {}).items():
        ref = str((row or {}).get("ref") or "")
        if "@sha256:" not in ref:
            errors.append(f"pins_image_missing_digest:{name}")
    build_tools = data.get("build_tools") or {}
    for tool in ("pip", "setuptools", "wheel"):
        row = build_tools.get(tool) or {}
        if not row.get("version") or not row.get("sha256"):
            errors.append(f"pins_missing_build_tool:{tool}")
    if not data.get("update_procedure"):
        errors.append("pins_missing_deliberate_update_procedure")
    return errors


def check_secret_examples() -> list[str]:
    errors = []
    agent_env = _read("deploy/agent.env.example")
    if re.search(r"(?m)^OPENAI_API_KEY=", agent_env):
        errors.append("agent_env_example_has_live_openai_key")
    if "/run/secrets/openai" not in agent_env:
        errors.append("agent_env_example_missing_secret_file_guidance")
    if "JARVIS_ADMIN_PASSWORD_FILE=" not in agent_env:
        errors.append("agent_env_example_missing_admin_password_file")
    if "SECRET_ROTATION.md" not in agent_env:
        errors.append("agent_env_example_missing_rotation_doc_pointer")
    if not re.search(r"(?m)^JARVIS_HTTP_BIND=127\.0\.0\.1\s*$", agent_env):
        errors.append("agent_env_example_missing_loopback_http_bind")
    v237 = _read("upgrades/upgrade-infraops-v237.py")
    if "or '127.0.0.1'" not in v237 or "or '0.0.0.0'" in v237:
        # Residual all-interfaces default in generated runtime bind helper.
        if "get('JARVIS_HTTP_BIND') or '0.0.0.0'" in v237 or 'get("JARVIS_HTTP_BIND") or "0.0.0.0"' in v237:
            errors.append("v237_jarvis_http_bind_defaults_all_interfaces")
        elif "or '127.0.0.1'" not in v237:
            errors.append("v237_jarvis_http_bind_missing_loopback_default")
    grafana = (ROOT / "staging/secrets/grafana_admin_password.txt").read_text(encoding="utf-8")
    if "staging-local-only" not in grafana:
        errors.append("staging_grafana_secret_not_placeholder")
    # Fail-closed Python defaults (SEC-16 F-03).
    agent_py = _read("staging/agent_entrypoint.py")
    recovery_py = _read("staging/recovery_target.py")
    if 'get("INFRAOPS_STAGING_BIND", "127.0.0.1")' not in agent_py.replace("os.environ.", ""):
        if 'os.environ.get("INFRAOPS_STAGING_BIND", "127.0.0.1")' not in agent_py:
            errors.append("agent_entrypoint_default_bind_not_loopback")
    if 'os.environ.get("INFRAOPS_RECOVERY_TARGET_BIND", "127.0.0.1")' not in recovery_py:
        errors.append("recovery_target_default_bind_not_loopback")
    return errors


def frontend_package_json() -> Path | None:
    for candidate in (ROOT / "ui" / "package.json", ROOT / "package.json"):
        if candidate.is_file():
            return candidate
    return None


def run_npm_audit() -> tuple[str, list[str]]:
    """Audit the frontend lockfile when a package.json exists. Fail closed."""
    package = frontend_package_json()
    if package is None:
        return "not_applicable_no_package_json", []
    npm = shutil.which("npm")
    if not npm:
        return "npm_unavailable", ["npm_audit_unavailable"]
    lock = package.parent / "package-lock.json"
    if not lock.is_file():
        return "lockfile_missing", ["npm_audit_lockfile_missing"]
    try:
        completed = subprocess.run(
            [npm, "audit", "--package-lock-only", "--audit-level=high", "--json"],
            cwd=str(package.parent),
            check=False,
            capture_output=True,
            text=True,
            timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "npm_audit_failed", ["npm_audit_execution_failed"]
    payload = {}
    try:
        payload = json.loads(completed.stdout or "{}")
    except json.JSONDecodeError:
        return "npm_audit_unreadable", ["npm_audit_unreadable"]
    metadata = payload.get("metadata") or {}
    vulns = metadata.get("vulnerabilities") or {}
    high = int(vulns.get("high") or 0)
    critical = int(vulns.get("critical") or 0)
    if completed.returncode not in (0, 1):
        return "npm_audit_failed", ["npm_audit_execution_failed"]
    if high or critical or completed.returncode == 1:
        return "vulnerabilities_found", ["npm_audit_high_or_critical"]
    return "pass", []


def review() -> dict:
    findings = []
    for check in (
        check_staging_dockerfile,
        check_staging_compose,
        check_production_privilege_isolation,
        check_aud_r4_08_prod_staging,
        check_security_workflow,
        check_continuous_scan_workflow,
        check_managed_production_dockerfile_digest,
        check_scanner_pins_file,
        check_secret_examples,
    ):
        for code in check():
            findings.append({"check": check.__name__, "code": code})
    npm_audit, audit_errors = run_npm_audit()
    for code in audit_errors:
        findings.append({"check": "run_npm_audit", "code": code})
    return {
        "status": "FAIL" if findings else "PASS",
        "scope": "sec_10_11_12_static_contracts",
        "findings": findings,
        "release_authorized": False,
        "npm_audit": npm_audit,
        "auto_merge": False,
        "auto_deploy": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    result = review()
    print(json.dumps(result, indent=2))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
