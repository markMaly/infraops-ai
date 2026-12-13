#!/usr/bin/env python3
"""SEC-10/11/12 static contracts for PR #19 (secret-free reports).

Checks tracked staging/deploy/CI artefacts for container hardening and
supply-chain scanner wiring. Never prints secret values — only paths/categories.
"""
from __future__ import annotations

import argparse
import json
import re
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
        ("zap", "ci_missing_zap"),
        ("m610_source_security.py", "ci_missing_source_security"),
        ("sec_1012_contracts.py", "ci_missing_contracts"),
    ):
        if needle.lower() not in text.lower():
            errors.append(code)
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


def review() -> dict:
    findings = []
    for check in (
        check_staging_dockerfile,
        check_staging_compose,
        check_security_workflow,
        check_secret_examples,
    ):
        for code in check():
            findings.append({"check": check.__name__, "code": code})
    return {
        "status": "FAIL" if findings else "PASS",
        "scope": "sec_10_11_12_static_contracts",
        "findings": findings,
        "release_authorized": False,
        "npm_audit": "not_applicable_no_package_json",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    result = review()
    print(json.dumps(result, indent=2))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
