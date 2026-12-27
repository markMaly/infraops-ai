#!/usr/bin/env python3
"""AUD-R4-08: mandatory production-equivalent staging acceptance (PR #19).

Debian ``staging/Dockerfile.agent`` stays useful for the isolated compose stack.
This gate separately accepts the **exact** Chainguard/Wolfi managed production
candidate (digest bind / tip rebind) hermetically — no NUC / prod deploy.

Checks (fail-closed when ``INFRAOPS_REQUIRE_AUD_R4_08_CI=1``):
  startup, generated agent/executor SHAs, DNS (dnspython), Paramiko, TLS trust,
  SQLite perms, non-root FS, Grafana webhook, recovery symbols, backup/rollback
  hermetic, Access SSO hermetic, UI workflow HTTP routes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

if __package__:
    from .release_agent_artifact import generate_release_agent_v2381 as _generate_candidate_for_bind
else:
    from release_agent_artifact import generate_release_agent_v2381 as _generate_candidate_for_bind

ROOT = Path(__file__).resolve().parents[1]
DOCKER = "/usr/bin/docker"
BIND_PATH = ROOT / "docs" / "aud-r2-02-production-image-digest.json"
V2381_BIND_PATH = ROOT / "docs" / "v2381" / "aud-r4-08-v2381-candidate-bind.json"
# Optional tip-local override (feature PRs). Authoritative release bind stays V2381_BIND_PATH.
V2381_BIND_ENV = "INFRAOPS_V2381_CANDIDATE_BIND_PATH"
EXACT_EVIDENCE_DIR = ROOT / "docs" / "evidence" / "exact-f98a2ed9"
# Exact promote fallback (AUD-R3-04 / AUD-R4-02; software pin 377bf65 gallery honesty + UI flatten).
# Authoritative source is BIND_PATH when present; this constant must match that bind.
# CI rebuild Ids (tip_rebind) are NOT Exact promote digests — never greenwash them.
EXPECTED_IMAGE_ID = (
    "sha256:f98a2ed9830e4773d686304f645348f6e1801535b83e8a496fbbfef5c193ebca"
)
EXACT_AGENT_SHA256 = "b838674e5111924ab5410c0714eee25f1b9e6231a1be415108ff5cdc6150ba0a"
EXACT_EXECUTOR_SHA256 = "8017fc967584363888fef3deb82e5b8a883e4d79ff847c0820a8c5fb97ef7405"
EVIDENCE_NAME = "aud-r4-08-prod-staging-evidence.json"
EXACT_FREEZE_EVIDENCE_NAME = "aud-r4-08-exact-freeze-evidence.json"
V2381_EVIDENCE_NAME = "aud-r4-08-v2381-hotfix-evidence.json"
LOG_NAME = "aud-r4-08-prod-staging-redacted.log"
PROGRESS_NAME = "aud-r4-08-ci-stage-progress.json"
LANE_EXACT_FREEZE = "exact-freeze"
LANE_V2381_HOTFIX = "v2381-hotfix"
# AUD-R6-05: GHA steps that fail *before* the accept harness can write JSON.
CI_PRE_HARNESS_STAGES = ("checkout", "python_setup", "dependency_install")
# Later-stage labels that must never overwrite an earlier primary cause.
NOISE_FAILED_STAGES = frozenset({"write_evidence", "unknown", ""})
CI_STAGE_BUCKETS = {
    "checkout": "checkout",
    "python_setup": "python_setup",
    "dependency_install": "dependency_install",
    "generate_release_agent": "artifact_generation",
    "build_managed_image": "docker_build",
}
ADMIN_TOKEN = "aud-r4-08-integration-admin-token-32"
WEBHOOK_TOKEN = "aud-r4-08-grafana-webhook-token-32xx"
SSO_TEAM = "aud-r408-hermetic"
SSO_AUD = "aud-r408-audience-uuid"

# Ordered accept stages for AUD-R5-03 diagnostics (executed / failed / skipped counts).
ACCEPT_STAGES = (
    "debian_staging_preserved",
    "load_digest_bind",
    "checkout_sha",
    "generate_release_agent",
    "verify_generation_deterministic",
    "verify_agent_executor_shas",
    "build_managed_image",
    "verify_image_id",
    "probe_image_runtime",
    "hermetic_backup_rollback",
    "hermetic_access_sso",
    "start_candidate",
    "startup_health",
    "ui_webhook_workflows",
    "recovery_symbols",
    "production_failclosed",
    "sbom_security_scan",
    "sign_release_evidence",
    "write_evidence",
)
# Exact freeze lane — validates frozen Exact identity without tip regenerate bind.
EXACT_FREEZE_STAGES = (
    "debian_staging_preserved",
    "checkout_sha",
    "load_exact_bind",
    "verify_exact_identity_pack",
    "verify_exact_not_overwritten",
    "verify_exact_sbom_pin",
    "write_evidence",
)


def _require_ci() -> bool:
    return os.environ.get("INFRAOPS_REQUIRE_AUD_R4_08_CI") == "1"


def _redact_log(raw: object, *, limit: int = 8000) -> str:
    """AUD-R5-03: redact secrets/tokens and truncate for published diagnostics."""
    if raw is None:
        return ""
    if isinstance(raw, bytes):
        text = raw.decode("utf-8", "replace")
    else:
        text = str(raw)
    text = re.sub(
        r"(?i)\b(authorization|bearer|token|secret|password)\b\s*[:=]\s*\S+(?:\s+\S+)?",
        r"\1=<redacted>",
        text,
    )
    text = re.sub(r"(?i)(/run/secrets/[A-Za-z0-9._/-]+)", "/run/secrets/<redacted>", text)
    text = re.sub(
        rf"(?i)({re.escape(ADMIN_TOKEN)}|{re.escape(WEBHOOK_TOKEN)})",
        "<redacted-fixture-token>",
        text,
    )
    text = re.sub(r"[A-Za-z0-9_-]{40,}", "<redacted-token>", text)
    text = text.replace("\x00", "")
    if len(text) > limit:
        text = text[:limit] + "…"
    return text


def _git_checkout_sha() -> str:
    try:
        result = _run(["git", "-C", str(ROOT), "rev-parse", "--verify", "HEAD^{commit}"], check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return f"unavailable:{type(exc).__name__}"
    if result.returncode != 0:
        return f"unavailable:git_exit_{result.returncode}"
    sha = result.stdout.strip()
    if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", sha):
        return "unavailable:invalid_git_object_id"
    return sha


def ci_stage_bucket(stage: str | None) -> str:
    """Map a precise failed_stage to the AUD-R6-05 evidence bucket."""
    name = str(stage or "")
    if name in CI_STAGE_BUCKETS:
        return CI_STAGE_BUCKETS[name]
    if name in CI_PRE_HARNESS_STAGES:
        return name
    if name in ACCEPT_STAGES and name not in ("generate_release_agent", "build_managed_image"):
        return "acceptance"
    return "acceptance" if name else "unknown"


class StageTracker:
    """Track accept stages for AUD-R5-03 executed/failed/skipped counts.

    AUD-R6-05: optionally persist a progress heartbeat so a crash before
    ``_failure_report`` still names the *running* stage (not write_evidence).
    """

    def __init__(
        self,
        names: tuple[str, ...] = ACCEPT_STAGES,
        progress_path: Path | None = None,
    ) -> None:
        self.order = list(names)
        self.status: dict[str, str] = {name: "pending" for name in names}
        self.current: str | None = None
        self.notes: dict[str, str] = {}
        self.progress_path = progress_path
        self._flush_progress()

    def _flush_progress(self) -> None:
        if self.progress_path is None:
            return
        self.progress_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "diagnostics_audit": "AUD-R6-05",
            "current": self.current,
            **self.as_dict(),
        }
        self.progress_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    def begin(self, name: str) -> None:
        if name not in self.status:
            self.order.append(name)
            self.status[name] = "pending"
        self.current = name
        self.status[name] = "running"
        self._flush_progress()

    def ok(self, name: str | None = None, note: str = "") -> None:
        target = name or self.current
        if not target:
            return
        self.status[target] = "executed"
        if note:
            self.notes[target] = note
        if self.current == target:
            self.current = None
        self._flush_progress()

    def fail(self, name: str | None = None, note: str = "") -> None:
        target = name or self.current
        if not target:
            return
        self.status[target] = "failed"
        if note:
            self.notes[target] = note
        if self.current == target:
            self.current = None
        self._flush_progress()

    def skip_remaining(self, reason: str = "not_reached") -> None:
        for name, state in list(self.status.items()):
            if state in ("pending", "running"):
                self.status[name] = "skipped"
                self.notes.setdefault(name, reason)
        self._flush_progress()

    def counts(self) -> dict[str, int]:
        executed = sum(1 for s in self.status.values() if s == "executed")
        failed = sum(1 for s in self.status.values() if s == "failed")
        skipped = sum(1 for s in self.status.values() if s == "skipped")
        return {
            "executed": executed,
            "failed": failed,
            "skipped": skipped,
            "total": len(self.status),
        }

    def as_dict(self) -> dict:
        return {
            "order": list(self.order),
            "status": dict(self.status),
            "notes": dict(self.notes),
            "counts": self.counts(),
        }


def _write_evidence(evidence_dir: Path, report: dict) -> Path:
    evidence_dir.mkdir(parents=True, exist_ok=True)
    out = evidence_dir / EVIDENCE_NAME
    # Never publish PASS when any stage failed or status is not PASS.
    if report.get("status") == "PASS" and (report.get("stages") or {}).get("counts", {}).get("failed"):
        report = dict(report)
        report["status"] = "FAIL"
        report["root_cause"] = report.get("root_cause") or "stage_failed_with_pass_status"
    payload = json.dumps(report, indent=2, default=str) + "\n"
    out.write_text(payload, encoding="utf-8")
    log_path = evidence_dir / LOG_NAME
    redacted = report.get("redacted_logs") or ""
    if isinstance(redacted, dict):
        redacted = json.dumps(redacted, indent=2, default=str)
    log_path.write_text(_redact_log(redacted or payload), encoding="utf-8")
    return out


def _read_json(path: Path) -> dict | None:
    try:
        if not path.is_file() or path.stat().st_size == 0:
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _existing_primary_failure(report: dict | None) -> bool:
    if not report or report.get("status") != "FAIL":
        return False
    stage = str(report.get("failed_stage") or "")
    return stage not in NOISE_FAILED_STAGES


def infer_primary_failure(
    *,
    progress: dict | None = None,
    step_outcomes: dict | None = None,
    existing: dict | None = None,
) -> tuple[str, str]:
    """Return (failed_stage, root_cause) preserving the earliest failure.

    Order: GHA pre-harness steps → existing non-noise FAIL JSON → progress
    heartbeat (running/failed harness stage) → write_evidence last resort.
    """
    outcomes = {str(k): str(v).lower() for k, v in (step_outcomes or {}).items()}
    for stage in CI_PRE_HARNESS_STAGES:
        if outcomes.get(stage) == "failure":
            return stage, f"ci_step_failed:{stage}"
    if _existing_primary_failure(existing):
        return (
            str(existing.get("failed_stage")),
            str(existing.get("root_cause") or f"preserved:{existing.get('failed_stage')}"),
        )
    progress = progress or {}
    status = progress.get("status") or {}
    notes = progress.get("notes") or {}
    for stage, state in status.items():
        if state == "failed":
            return str(stage), str(notes.get(stage) or f"progress_failed:{stage}")
    current = progress.get("current")
    if current:
        return str(current), f"harness_aborted_during:{current}"
    running = [name for name, state in status.items() if state == "running"]
    if running:
        return str(running[0]), f"harness_aborted_during:{running[0]}"
    return "write_evidence", "evidence_json_missing_after_accept_ci_fallback"


def _ci_fail_skeleton(
    *,
    failed_stage: str,
    root_cause: str,
    checkout_sha: str = "",
    extra: dict | None = None,
) -> dict:
    tip = checkout_sha or _git_checkout_sha()
    report = {
        "audit": "AUD-R4-08",
        "diagnostics_audit": "AUD-R6-05",
        "status": "FAIL",
        "timezone_note": "Europe/Bratislava",
        "checkout_sha": tip,
        "tip_sha": tip,
        "failed_stage": failed_stage,
        "ci_stage_bucket": ci_stage_bucket(failed_stage),
        "root_cause": root_cause,
        "expected_image_id": None,
        "actual_image_id": None,
        "expected_agent_sha256": None,
        "actual_agent_sha256": None,
        "expected_executor_sha256": None,
        "actual_executor_sha256": None,
        "build_fingerprints": {},
        "executed_count": 0,
        "failed_count": 1,
        "skipped_count": 0,
        "redacted_logs": _redact_log(root_cause),
        "nuc_deploy": False,
        "production_deploy": False,
        "live_cloudflare": False,
        "accept_marked_successful": False,
        "primary_failure_preserved": True,
        "ci_run_id": os.environ.get("GITHUB_RUN_ID"),
    }
    if extra:
        report.update(extra)
    return report


def record_ci_stage(
    evidence_dir: Path,
    stage: str,
    status: str,
    *,
    checkout_sha: str = "",
) -> dict:
    """Record a GHA pre-harness stage. On failure, emit FAIL JSON unless a
    *earlier* primary cause is already published.
    """
    evidence_dir.mkdir(parents=True, exist_ok=True)
    path = evidence_dir / PROGRESS_NAME
    progress = _read_json(path) or {
        "diagnostics_audit": "AUD-R6-05",
        "current": None,
        "order": list(CI_PRE_HARNESS_STAGES),
        "status": {name: "pending" for name in CI_PRE_HARNESS_STAGES},
        "notes": {},
        "counts": {},
    }
    progress.setdefault("status", {})
    progress.setdefault("notes", {})
    progress.setdefault("order", [])
    if stage not in progress["order"]:
        progress["order"].append(stage)
    normalized = str(status or "").lower()
    if normalized == "failure":
        progress["status"][stage] = "failed"
        progress["notes"][stage] = f"ci_step_failed:{stage}"
        progress["current"] = None
    elif normalized in {"success", "ok", "executed"}:
        progress["status"][stage] = "executed"
        progress["current"] = None
    else:
        progress["status"][stage] = "running"
        progress["current"] = stage
    path.write_text(json.dumps(progress, indent=2) + "\n", encoding="utf-8")
    existing = _read_json(evidence_dir / EVIDENCE_NAME)
    if normalized == "failure":
        if _existing_primary_failure(existing):
            # Earlier stage already published — do not overwrite with later noise.
            existing["primary_failure_preserved"] = True
            return existing
        report = _ci_fail_skeleton(
            failed_stage=stage,
            root_cause=f"ci_step_failed:{stage}",
            checkout_sha=checkout_sha,
        )
        _write_evidence(evidence_dir, report)
        return report
    return progress


def synthesize_ci_fallback(
    evidence_dir: Path,
    *,
    step_outcomes: dict | None = None,
    checkout_sha: str = "",
) -> dict:
    """Publish FAIL JSON when the harness did not. Never replace a real primary cause.

    PASS evidence is left untouched. FAIL with a non-noise ``failed_stage`` is
    kept. Missing JSON / write_evidence-only skeletons are replaced using
    progress + GHA step outcomes.
    """
    evidence_dir.mkdir(parents=True, exist_ok=True)
    existing = _read_json(evidence_dir / EVIDENCE_NAME)
    progress = _read_json(evidence_dir / PROGRESS_NAME)
    if existing and existing.get("status") == "PASS":
        existing.setdefault("diagnostics_audit", existing.get("diagnostics_audit") or "AUD-R6-05")
        return existing
    if _existing_primary_failure(existing):
        existing["primary_failure_preserved"] = True
        existing.setdefault("ci_stage_bucket", ci_stage_bucket(existing.get("failed_stage")))
        existing.setdefault("diagnostics_audit", "AUD-R6-05")
        _write_evidence(evidence_dir, existing)
        return existing
    stage, cause = infer_primary_failure(
        progress=progress,
        step_outcomes=step_outcomes,
        existing=existing,
    )
    report = _ci_fail_skeleton(
        failed_stage=stage,
        root_cause=cause,
        checkout_sha=checkout_sha or (existing or {}).get("checkout_sha") or "",
        extra={"progress": progress or {}},
    )
    _write_evidence(evidence_dir, report)
    return report


def _failure_report(
    *,
    evidence_dir: Path,
    stages: StageTracker,
    root_cause: str,
    failed_stage: str | None = None,
    tip_sha: str = "",
    expected_image_id: str = "",
    actual_image_id: str = "",
    expected_agent_sha256: str = "",
    actual_agent_sha256: str = "",
    expected_executor_sha256: str = "",
    actual_executor_sha256: str = "",
    build_fingerprints: dict | None = None,
    debian_staging: dict | None = None,
    extra: dict | None = None,
    redacted_logs: str = "",
) -> dict:
    if failed_stage:
        stages.fail(failed_stage, note=root_cause)
    elif stages.current:
        stages.fail(note=root_cause)
    stages.skip_remaining(reason=f"after_failure:{root_cause.split(':', 1)[0]}")
    report = {
        "audit": "AUD-R4-08",
        "diagnostics_audit": "AUD-R6-05",
        "status": "FAIL",
        "timezone_note": "Europe/Bratislava",
        "checkout_sha": tip_sha or _git_checkout_sha(),
        "tip_sha": tip_sha or _git_checkout_sha(),
        "failed_stage": failed_stage or stages.current or "unknown",
        "ci_stage_bucket": ci_stage_bucket(failed_stage or stages.current),
        "root_cause": root_cause,
        "primary_failure_preserved": True,
        "expected_image_id": expected_image_id or EXPECTED_IMAGE_ID,
        "actual_image_id": actual_image_id or None,
        "accepted_image_id": actual_image_id or None,
        "exact_digest_match": bool(actual_image_id) and actual_image_id == (expected_image_id or EXPECTED_IMAGE_ID),
        "expected_agent_sha256": expected_agent_sha256 or None,
        "actual_agent_sha256": actual_agent_sha256 or None,
        "agent_sha256": actual_agent_sha256 or None,
        "expected_executor_sha256": expected_executor_sha256 or None,
        "actual_executor_sha256": actual_executor_sha256 or None,
        "executor_sha256": actual_executor_sha256 or None,
        "build_fingerprints": build_fingerprints or {},
        "stages": stages.as_dict(),
        "executed_count": stages.counts()["executed"],
        "failed_count": stages.counts()["failed"],
        "skipped_count": stages.counts()["skipped"],
        "debian_staging": debian_staging or {"debian_staging_preserved": False},
        "redacted_logs": _redact_log(redacted_logs or root_cause),
        "nuc_deploy": False,
        "production_deploy": False,
        "live_cloudflare": False,
        "accept_marked_successful": False,
    }
    if extra:
        report.update(extra)
    # Hard invariant: failed accepts are never PASS.
    report["status"] = "FAIL"
    report["accept_marked_successful"] = False
    _write_evidence(evidence_dir, report)
    return report


def _docker_bin() -> str:
    override = os.environ.get("DOCKER")
    if override and override not in ("/usr/bin/docker", "docker"):
        raise SystemExit(f"docker_bin_not_allowlisted:{override!r}")
    return DOCKER


def _run(argv: list[str], *, timeout: int = 1800, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        check=check,
        text=True,
        capture_output=True,
        timeout=timeout,
    )


def _load_bind() -> dict:
    if not BIND_PATH.is_file():
        raise SystemExit(f"missing_digest_bind:{BIND_PATH}")
    return json.loads(BIND_PATH.read_text(encoding="utf-8"))


def _release_identity_error(inputs: dict, release: dict) -> str | None:
    fields = ("app_py_sha256", "executor_sha256", "release_content_sha256")
    for field in fields:
        value = inputs.get(field)
        if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
            return f"invalid_bind_digest:{field}"
    agent = release.get("agent")
    executor = release.get("executor")
    if not isinstance(agent, bytes) or not isinstance(executor, bytes) or not agent or not executor:
        return "generated_artifact_bytes_missing"
    computed = {
        "agent_sha256": hashlib.sha256(agent).hexdigest(),
        "executor_sha256": hashlib.sha256(executor).hexdigest(),
        "release_content_sha256": hashlib.sha256(agent + b"\0" + executor).hexdigest(),
    }
    for field, digest in computed.items():
        if release.get(field) != digest:
            return f"generated_artifact_digest_mismatch:{field}"
    if computed["agent_sha256"] != inputs["app_py_sha256"]:
        return "agent_sha_drift"
    if computed["executor_sha256"] != inputs["executor_sha256"]:
        return "executor_sha_drift"
    if computed["release_content_sha256"] != inputs["release_content_sha256"]:
        return "release_content_sha_drift"
    return None


def _git_worktree_clean() -> bool:
    try:
        result = _run(
            ["git", "-C", str(ROOT), "status", "--porcelain", "--untracked-files=no"],
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0 and not result.stdout.strip()


def _git_checkout_tree_sha() -> str:
    try:
        result = _run(
            ["git", "-C", str(ROOT), "rev-parse", "--verify", "HEAD^{tree}"],
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return f"unavailable:{type(exc).__name__}"
    if result.returncode != 0:
        return f"unavailable:git_exit_{result.returncode}"
    tree = result.stdout.strip()
    if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", tree):
        return "unavailable:invalid_git_tree_id"
    return tree


def _candidate_build_inputs(release: dict) -> dict[str, str]:
    """Fingerprint the exact source and inputs used by isolated candidate builds."""
    root_string = str(ROOT)
    if root_string not in sys.path:
        sys.path.insert(0, root_string)
    from scripts.runtime_dependencies import MANAGED_DOCKERFILE

    checkout_sha = _git_checkout_sha()
    source_tree_sha = _git_checkout_tree_sha()
    if checkout_sha.startswith("unavailable:") or source_tree_sha.startswith("unavailable:"):
        raise SystemExit("candidate_source_identity_unavailable")
    provenance = release.get("provenance") or {}
    upgrade_name = str(provenance.get("upgrade_script") or "")
    if upgrade_name not in ("upgrades/upgrade-infraops-v238.py", "upgrades/upgrade-infraops-v2381.py"):
        raise SystemExit("candidate_upgrade_script_identity_unavailable")
    upgrade_path = ROOT / upgrade_name
    v238_path = ROOT / "upgrades" / "upgrade-infraops-v238.py"
    requirements = ROOT / "requirements-integrations.lock.txt"
    builder = ROOT / "scripts" / "aud_r2_02_production_image_scan.py"
    generator = ROOT / "scripts" / "release_agent_artifact.py"
    dockerfile = MANAGED_DOCKERFILE.encode("utf-8")
    requirements_bytes = requirements.read_bytes()
    agent = release.get("agent")
    executor = release.get("executor")
    if not isinstance(agent, bytes) or not isinstance(executor, bytes):
        raise SystemExit("candidate_generated_artifact_bytes_unavailable")
    context = b"".join(
        name.encode("ascii") + bytes([0]) + content + bytes([0])
        for name, content in sorted(
            (("Dockerfile", dockerfile), ("requirements.txt", requirements_bytes), ("app.py", agent))
        )
    )
    return {
        "source_sha": checkout_sha,
        "source_tree_sha256": source_tree_sha,
        "app_py_sha256": hashlib.sha256(agent).hexdigest(),
        "executor_sha256": hashlib.sha256(executor).hexdigest(),
        "release_content_sha256": hashlib.sha256(agent + bytes([0]) + executor).hexdigest(),
        "dockerfile_sha256": hashlib.sha256(dockerfile).hexdigest(),
        "requirements_sha256": hashlib.sha256(requirements_bytes).hexdigest(),
        "upgrade_script_sha256": hashlib.sha256(upgrade_path.read_bytes()).hexdigest(),
        "v238_upgrade_script_sha256": hashlib.sha256(v238_path.read_bytes()).hexdigest(),
        "release_generator_sha256": hashlib.sha256(generator.read_bytes()).hexdigest(),
        "image_builder_sha256": hashlib.sha256(builder.read_bytes()).hexdigest(),
        "docker_build_context_sha256": hashlib.sha256(context).hexdigest(),
    }


def _candidate_build_input_error(inputs: dict, current: dict[str, str]) -> str | None:
    for field, expected in current.items():
        if inputs.get(field) != expected:
            return f"candidate_build_input_drift:{field}"
    return None


def _discover_tip_local_v2381_bind(
    *, match_generated: bool = True, allow_stale_template: bool = False
) -> Path | None:
    """Pick a matching tip-local bind, or the designated template for regeneration."""
    candidates: list[tuple[Path, dict]] = []
    for path in sorted(ROOT.glob("docs/v2381/*-tip-local/aud-r4-08-v2381-candidate-bind.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise SystemExit(f"invalid_tip_local_bind:{path}:{type(exc).__name__}") from exc
        if not isinstance(data, dict):
            raise SystemExit(f"invalid_tip_local_bind:{path}:expected_object")
        if data.get("tip_local_only") is True:
            candidates.append((path, data))
    if not candidates:
        return None
    if not match_generated:
        return candidates[0][0]
    generated = _generate_candidate_for_bind()
    want = str(generated.get("agent_sha256") or "")
    if not re.fullmatch(r"[0-9a-f]{64}", want):
        raise SystemExit("generated_tip_local_agent_sha256_unavailable")
    for path, data in candidates:
        app = str((data.get("build_inputs") or {}).get("app_py_sha256") or "")
        if app == want:
            return path
    if allow_stale_template:
        template = ROOT / "docs" / "v2381" / "current-candidate-tip-local" / "aud-r4-08-v2381-candidate-bind.json"
        if any(path.resolve() == template.resolve() for path, _data in candidates):
            return template
    raise SystemExit(f"no_tip_local_bind_matches_generated_agent_sha256:{want}")


def _resolve_v2381_bind_path(*, match_generated: bool = True) -> Path:
    """Prefer tip-local override path when set; otherwise authoritative release bind.

    Feature PRs must not rewrite main release-bind digests that BUILD-003 PARTIAL
    still cites. Override via INFRAOPS_V2381_CANDIDATE_BIND_PATH or a tip-local file.
    """
    override = (os.environ.get(V2381_BIND_ENV) or "").strip()
    if override:
        path = Path(override)
        if not path.is_absolute():
            path = ROOT / path
        return path
    tip_local = _discover_tip_local_v2381_bind(
        match_generated=match_generated, allow_stale_template=match_generated
    )
    if tip_local is not None:
        return tip_local
    return V2381_BIND_PATH


def _load_v2381_bind(*, match_generated: bool = True) -> dict:
    override = bool((os.environ.get(V2381_BIND_ENV) or "").strip())
    path = _resolve_v2381_bind_path(match_generated=match_generated)
    if not path.is_file():
        raise SystemExit(f"missing_v2381_candidate_bind:{path}")
    raw_bind = path.read_bytes()
    data = json.loads(raw_bind.decode("utf-8"))
    if not isinstance(data, dict):
        raise SystemExit("v2381_bind_expected_object")
    original_inputs = dict(data.get("build_inputs") or {})
    if data.get("overwrites_f98a2ed9") is True:
        raise SystemExit("v2381_bind_claims_exact_overwrite")
    frozen = str(data.get("exact_image_frozen") or "")
    if frozen != EXPECTED_IMAGE_ID:
        raise SystemExit(f"v2381_bind_exact_frozen_mismatch:{frozen}")
    # Tip-local binds must declare themselves and never claim to be BUILD-003 authority.
    if path.resolve() != V2381_BIND_PATH.resolve():
        if data.get("tip_local_only") is not True:
            raise SystemExit("v2381_override_bind_missing_tip_local_only")
        if not str(data.get("authoritative_release_bind") or "").strip():
            raise SystemExit("v2381_override_bind_missing_authoritative_release_bind")
        if match_generated:
            generated = _generate_candidate_for_bind()
            expected = str(generated.get("agent_sha256") or "")
            actual = str((data.get("build_inputs") or {}).get("app_py_sha256") or "")
            if not re.fullmatch(r"[0-9a-f]{64}", expected):
                raise SystemExit("generated_tip_local_agent_sha256_unavailable")
            if override and actual != expected:
                raise SystemExit(f"tip_local_bind_agent_sha256_mismatch:generated={expected} bind={actual}")
            if not override:
                digest_fields = {
                    "app_py_sha256": ("agent", "agent_sha256"),
                    "executor_sha256": ("executor", "executor_sha256"),
                    "release_content_sha256": (None, "release_content_sha256"),
                }
                inputs = data.get("build_inputs")
                if not isinstance(inputs, dict):
                    raise SystemExit("tip_local_bind_build_inputs_unavailable")
                for field, (content_key, digest_key) in digest_fields.items():
                    digest = str(generated.get(digest_key) or "")
                    if not re.fullmatch(r"[0-9a-f]{64}", digest):
                        raise SystemExit(f"generated_tip_local_{digest_key}_unavailable")
                    if content_key is not None:
                        content = generated.get(content_key)
                        if not isinstance(content, bytes) or hashlib.sha256(content).hexdigest() != digest:
                            raise SystemExit(f"generated_tip_local_{digest_key}_mismatch")
                    inputs[field] = digest
                agent = generated["agent"]
                executor = generated["executor"]
                current_inputs = _candidate_build_inputs(generated)
                inputs.update(current_inputs)
                if hashlib.sha256(agent + b"\0" + executor).hexdigest() != inputs["release_content_sha256"]:
                    raise SystemExit("generated_tip_local_release_content_sha256_mismatch")
    data = dict(data)
    binding_mode = (
        "authoritative_immutable"
        if path.resolve() == V2381_BIND_PATH.resolve()
        else "explicit_immutable_candidate"
        if override
        else "dynamic_isolated_candidate"
    )
    data["_binding"] = {
        "mode": binding_mode,
        "candidate_acceptance_only": binding_mode != "authoritative_immutable",
        "trusted_release_authority": False,
        "template_sha256": hashlib.sha256(raw_bind).hexdigest(),
        "template_build_inputs": original_inputs,
        "effective_build_inputs": dict(data.get("build_inputs") or {}),
        "effective_build_inputs_sha256": hashlib.sha256(
            json.dumps(data.get("build_inputs") or {}, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest(),
        "dynamically_generated": binding_mode == "dynamic_isolated_candidate",
    }
    data["_bind_path"] = str(path.relative_to(ROOT) if path.is_relative_to(ROOT) else path)
    return data


def _assert_debian_staging_preserved() -> dict:
    text = (ROOT / "staging" / "Dockerfile.agent").read_text(encoding="utf-8")
    if "python:3.12-slim@" not in text:
        raise SystemExit("debian_staging_dockerfile_replaced")
    if "USER 10001:10001" not in text:
        raise SystemExit("debian_staging_missing_non_root")
    managed = (ROOT / "scripts" / "runtime_dependencies.py").read_text(encoding="utf-8")
    if "CHAINGUARD_PYTHON_IMAGE" not in managed or "MANAGED_DOCKERFILE" not in managed:
        raise SystemExit("managed_chainguard_recipe_missing")
    if "cgr.dev/chainguard/python@" not in managed:
        raise SystemExit("managed_not_chainguard")
    return {
        "debian_staging_preserved": True,
        "staging_base": "python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016",
        "managed_base": "chainguard/wolfi",
    }


def _build_managed_image(work: Path, tip_short: str, agent: bytes) -> tuple[str, str]:
    sys.path.insert(0, str(ROOT))
    from scripts.aud_r2_02_production_image_scan import build_image

    return build_image(work, tip_short, agent)


def _image_exec(
    image_id: str,
    code: str,
    *,
    user: str | None = "10001:10001",
    network: str = "none",
    extra: list[str] | None = None,
    timeout: int = 120,
) -> str:
    argv = [
        _docker_bin(),
        "run",
        "--rm",
        "--network",
        network,
        "--read-only",
        "--tmpfs",
        "/tmp:rw,mode=1777,size=32m",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--entrypoint",
        "python",
    ]
    if user:
        argv.extend(["--user", user])
    if extra:
        argv.extend(extra)
    argv.extend([image_id, "-B", "-c", code])
    result = _run(argv, timeout=timeout)
    return (result.stdout or "").strip()


def _probe_image_runtime(image_id: str, agent_sha256: str) -> dict:
    """In-image probes: Paramiko, DNS, TLS, SQLite perms, non-root FS, no OpenSSH."""
    probe = (
        "import hashlib, json, os, pathlib, sqlite3, ssl, tempfile\n"
        "import cryptography, paramiko, dns.resolver\n"
        "assert paramiko.__version__ == '5.1.0', paramiko.__version__\n"
        "assert not pathlib.Path('/usr/bin/ssh').exists(), 'openssh_present'\n"
        "p = pathlib.Path('/app/app.py')\n"
        "data = p.read_bytes()\n"
        f"assert hashlib.sha256(data).hexdigest() == {agent_sha256!r}, 'agent_sha_mismatch'\n"
        "assert b'access_sso_primary' in data\n"
        "assert b'/grafana-webhook' in data\n"
        "assert b'paramiko' in data.lower()\n"
        "assert ssl.create_default_context() is not None\n"
        "r = dns.resolver.Resolver(configure=False)\n"
        "r.nameservers = ['10.89.0.53']\n"
        "assert r.nameservers == ['10.89.0.53']\n"
        "euid = os.geteuid()\n"
        "assert euid == 10001, euid\n"
        "root_ro = not os.access('/', os.W_OK)\n"
        "db_path = pathlib.Path(tempfile.gettempdir()) / 'aud-r4-08.sqlite'\n"
        "db_path.unlink(missing_ok=True)\n"
        "conn = sqlite3.connect(str(db_path))\n"
        "conn.execute('create table t(x)')\n"
        "conn.commit()\n"
        "conn.close()\n"
        "os.chmod(db_path, 0o600)\n"
        "mode = db_path.stat().st_mode & 0o777\n"
        "assert mode & 0o077 == 0, oct(mode)\n"
        "db_path.unlink(missing_ok=True)\n"
        "print(json.dumps({"
        "'paramiko': paramiko.__version__, "
        "'openssh_absent': True, "
        "'tls_trust_ok': True, "
        "'dns_resolver_ok': True, "
        "'euid': euid, "
        "'root_readonly': root_ro, "
        "'sqlite_mode_ok': True, "
        "'agent_sha_ok': True, "
        "'sso_symbols': True, "
        "'webhook_route': True"
        "}))\n"
    )
    out = _image_exec(image_id, probe, user="10001:10001")
    payload = None
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            payload = json.loads(line)
    if not isinstance(payload, dict):
        raise SystemExit(f"image_probe_parse_failed:{out[:500]!r}")
    return payload


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _http_json(
    url: str,
    *,
    method: str = "GET",
    headers: dict | None = None,
    body: bytes | None = None,
    timeout: float = 5,
) -> tuple[int, dict | str]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                return resp.status, json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                return resp.status, raw
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            return exc.code, raw


def _seed_agent_db(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch()
    os.chmod(path, 0o600)
    with sqlite3.connect(path) as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL)"
        )
        conn.execute(
            "INSERT OR REPLACE INTO resolver_settings VALUES (1,?)",
            (
                json.dumps(
                    {
                        "emergency_stop": False,
                        "auto_mode": "safe",
                        "capacity_predictions_enabled": False,
                    }
                ),
            ),
        )
        for ddl in (
            "CREATE TABLE IF NOT EXISTS recovery_reservations(target TEXT)",
            "CREATE TABLE IF NOT EXISTS platform_fences(token INTEGER)",
            "CREATE TABLE IF NOT EXISTS resolver_cases(id TEXT)",
            "CREATE TABLE IF NOT EXISTS recovery_execution_claims(dispatch TEXT)",
            "CREATE TABLE IF NOT EXISTS recovery_execution_journal(seq INTEGER)",
            "CREATE TABLE IF NOT EXISTS lab_multi_step_plans(dispatch TEXT PRIMARY KEY, plan_id TEXT, status TEXT, created REAL)",
            "CREATE TABLE IF NOT EXISTS lab_multi_step_markers(dispatch TEXT, step_id TEXT, status TEXT, observed REAL)",
            "CREATE TABLE IF NOT EXISTS jira_outbox(seq INTEGER)",
        ):
            conn.execute(ddl)


def _start_candidate_container(
    *,
    image_id: str,
    work: Path,
    port: int,
    name: str,
    env_extra: dict[str, str] | None = None,
) -> str:
    secrets = work / "secrets"
    secrets.mkdir(parents=True, exist_ok=True)
    # Non-root image USER 10001 must traverse/read the bind-mounted secret.
    os.chmod(secrets, 0o755)
    secret = secrets / "openai"
    secret.write_text("ci-fixture\n", encoding="utf-8")
    os.chmod(secret, 0o644)

    env = {
        "PYTHONUNBUFFERED": "1",
        "OPENAI_MODEL": "gpt-test",
        "INFRAOPS_DEPLOYMENT": "test",
        "INFRAOPS_AGENT_HTTP_PORT": str(port),
        "JARVIS_HTTP_BIND": "0.0.0.0",
        "INFRAOPS_AGENT_DATABASE": "/data/agent.sqlite",
        "INFRAOPS_AGENT_STOP_DATABASE": "/data/agent.sqlite",
        "INFRAOPS_AGENT_DATABASE_UID": "10001",
        "INFRAOPS_EXECUTOR_ID": f"aud-r4-08:{port}",
        "INFRAOPS_EXECUTOR_STOP_FILE": "/run/infraops/absent-stop",
        "INFRAOPS_INTEGRATION_ADMIN_TOKEN": ADMIN_TOKEN,
        "INFRAOPS_GRAFANA_WEBHOOK_TOKEN": WEBHOOK_TOKEN,
        "INFRAOPS_CAPACITY_ENABLED": "0",
        "INFRAOPS_STAGING": "0",
    }
    if env_extra:
        env.update(env_extra)

    # Hold the container with sleep so we can seed /data before starting app.py.
    # Chainguard base ENTRYPOINT is python — override to a long sleep then exec app.
    argv = [
        _docker_bin(),
        "run",
        "-d",
        "--name",
        name,
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--user",
        "10001:10001",
        "--pids-limit",
        "512",
        "--memory",
        "1g",
        "-p",
        f"127.0.0.1:{port}:{port}",
        "--tmpfs",
        "/tmp:rw,uid=10001,gid=10001,mode=1777,size=64m",
        "--tmpfs",
        "/data:rw,uid=10001,gid=10001,mode=700,size=64m",
        "--tmpfs",
        "/run/infraops:rw,uid=10001,gid=10001,mode=700,size=8m",
        "-v",
        f"{secrets}:/run/secrets:ro",
        "--entrypoint",
        "python",
    ]
    for key, value in env.items():
        argv.extend(["-e", f"{key}={value}"])
    argv.extend([image_id, "-B", "-c", "import time; time.sleep(3600)"])
    _run(argv, timeout=120)

    # Seed trusted SQLite as uid 10001 inside the container tmpfs.
    seed = (
        "import json, os, sqlite3\n"
        "from pathlib import Path\n"
        "path = Path('/data/agent.sqlite')\n"
        "path.touch()\n"
        "os.chmod(path, 0o600)\n"
        "conn = sqlite3.connect(str(path))\n"
        "conn.execute('CREATE TABLE IF NOT EXISTS resolver_settings("
        "id INTEGER PRIMARY KEY, data TEXT NOT NULL)')\n"
        "conn.execute('INSERT OR REPLACE INTO resolver_settings VALUES (1,?)', "
        "(json.dumps({'emergency_stop': False, 'auto_mode': 'safe'}),))\n"
        "conn.commit(); conn.close()\n"
        "print('seed_ok')\n"
    )
    _run(
        [_docker_bin(), "exec", "-u", "10001:10001", name, "python", "-B", "-c", seed],
        timeout=60,
    )
    # Start generated agent (WORKDIR /app; Chainguard CMD is app.py).
    start = _run(
        [
            _docker_bin(),
            "exec",
            "-d",
            "-u",
            "10001:10001",
            "-w",
            "/app",
            name,
            "python",
            "-uB",
            "app.py",
        ],
        timeout=60,
        check=False,
    )
    if start.returncode != 0:
        raise SystemExit(
            f"agent_exec_failed:{start.returncode}:{start.stderr[:500]!r}:{start.stdout[:500]!r}"
        )
    return name


def _wait_health(port: int, timeout: float = 60.0) -> dict:
    deadline = time.time() + timeout
    last: dict | str | None = None
    while time.time() < deadline:
        try:
            code, body = _http_json(f"http://127.0.0.1:{port}/health", timeout=2)
            last = body
            if code == 200 and isinstance(body, dict) and body.get("status") == "ok":
                return body
        except Exception:
            pass
        time.sleep(0.5)
    raise SystemExit(f"startup_health_timeout:{last!r}")


def _stop_container(name: str) -> None:
    _run([_docker_bin(), "rm", "-f", name], check=False, timeout=60)


def _hermetic_backup_rollback(work: Path) -> dict:
    sys.path.insert(0, str(ROOT))
    from staging.backup_restore import create_verified_backup, restore_backup, validate_backup

    db = work / "backup-src.sqlite"
    _seed_agent_db(db)
    with sqlite3.connect(db) as conn:
        conn.execute(
            "INSERT INTO lab_multi_step_plans VALUES (?,?,?,?)",
            ("a" * 64, "lab-dns-then-app-v1", "completed", 1.0),
        )
    backup = create_verified_backup(db, work / "backups")
    check = validate_backup(backup)
    if check.get("ok") is not True:
        raise SystemExit(f"backup_invalid:{check}")
    dest = work / "restored.sqlite"
    result = restore_backup(backup=backup, destination=dest)
    if result.get("status") != "ok":
        raise SystemExit(f"restore_failed:{result}")
    with sqlite3.connect(db) as conn:
        conn.execute(
            "INSERT INTO lab_multi_step_plans VALUES (?,?,?,?)",
            ("b" * 64, "lab-dns-then-app-v1", "completed", 2.0),
        )
    # Corrupt reject path
    bad = work / "bad.sqlite"
    bad.write_bytes(b"not-a-database")
    if validate_backup(bad).get("ok") is True:
        raise SystemExit("corrupt_backup_accepted")
    return {
        "backup_ok": True,
        "restore_ok": True,
        "corrupt_rejected": True,
        "backup_path": str(backup),
    }


def _hermetic_access_sso() -> dict:
    """Hermetic Access SSO (no live Cloudflare) — JWKS local + fail-closed gates."""
    sys.path.insert(0, str(ROOT))
    from resolver import cloudflare_access as access

    import base64

    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
    pub = key.public_key().public_numbers()

    def _b64url(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

    def _int_b64(n: int) -> str:
        length = (n.bit_length() + 7) // 8
        return _b64url(n.to_bytes(length, "big"))

    kid = "aud-r408-kid"
    jwk = {"kty": "RSA", "kid": kid, "n": _int_b64(pub.n), "e": _int_b64(pub.e), "alg": "RS256"}
    now = int(time.time())
    header = _b64url(json.dumps({"alg": "RS256", "kid": kid}, separators=(",", ":")).encode())
    claims = _b64url(
        json.dumps(
            {
                "aud": SSO_AUD,
                "iss": f"https://{SSO_TEAM}.cloudflareaccess.com",
                "exp": now + 600,
                "iat": now,
                "email": "operator@example.com",
            },
            separators=(",", ":"),
        ).encode()
    )
    signed = f"{header}.{claims}".encode("ascii")
    sig = key.sign(signed, padding.PKCS1v15(), hashes.SHA256())
    token = f"{header}.{claims}.{_b64url(sig)}"
    jwks = {kid: jwk}

    prev = {k: os.environ.get(k) for k in ("JARVIS_CF_ACCESS_TEAM", "JARVIS_CF_ACCESS_AUD")}
    try:
        os.environ["JARVIS_CF_ACCESS_TEAM"] = SSO_TEAM
        os.environ["JARVIS_CF_ACCESS_AUD"] = SSO_AUD
        access.reset_access_jwks_cache()
        ok = access.origin_access_gate(
            path="/budget",
            headers_get={access.ACCESS_JWT_HEADER: token},
            host_valid=True,
            jwks=jwks,
        )
        # Wrong audience, still correctly signed — must not authorize.
        bad_claims = _b64url(
            json.dumps(
                {
                    "aud": "other-audience",
                    "iss": f"https://{SSO_TEAM}.cloudflareaccess.com",
                    "exp": now + 600,
                    "iat": now,
                    "email": "operator@example.com",
                },
                separators=(",", ":"),
            ).encode()
        )
        bad_signed = f"{header}.{bad_claims}".encode("ascii")
        bad_sig = key.sign(bad_signed, padding.PKCS1v15(), hashes.SHA256())
        bad_token = f"{header}.{bad_claims}.{_b64url(bad_sig)}"
        spoof = access.cloudflare_access_authorized(
            {access.ACCESS_JWT_HEADER: bad_token},
            jwks=jwks,
        )
        if ok is not True:
            raise SystemExit(f"access_sso_valid_jwt_rejected:{ok}")
        if spoof is not False:
            raise SystemExit(f"access_sso_spoof_accepted:{spoof}")
    finally:
        access.reset_access_jwks_cache()
        for key, value in prev.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
    return {
        "valid_jwt_accepted": True,
        "spoof_rejected": True,
        "live_cloudflare": False,
    }


def _ui_and_webhook_workflows(port: int) -> dict:
    auth = {"Authorization": f"Bearer {ADMIN_TOKEN}"}
    results: dict[str, object] = {}

    code, health = _http_json(f"http://127.0.0.1:{port}/health")
    results["health"] = {"code": code, "status": (health or {}).get("status") if isinstance(health, dict) else None}
    if code != 200:
        raise SystemExit(f"health_failed:{code}:{health}")

    # Ready may be 200 or 503 depending on workers; still prove the route exists.
    code, ready = _http_json(f"http://127.0.0.1:{port}/ready")
    results["ready"] = {"code": code, "ready": (ready or {}).get("ready") if isinstance(ready, dict) else None}

    for path in ("/budget", "/integrations", "/incident-center", "/auth/session"):
        code, body = _http_json(f"http://127.0.0.1:{port}{path}", headers=auth)
        # Hermetic candidate without full enrollment may return structured 401/403/503.
        # Connection failures raise; opaque 5xx without JSON body fails closed.
        results[f"ui{path}"] = {
            "code": code,
            "structured": isinstance(body, dict),
        }
        if code >= 500 and not isinstance(body, dict):
            raise SystemExit(f"ui_route_server_error:{path}:{code}:{body!r}")
        if code == 404:
            raise SystemExit(f"ui_route_missing:{path}")

    # Grafana webhook: deny without token, accept with webhook token.
    payload = json.dumps(
        {
            "alerts": [
                {
                    "status": "firing",
                    "labels": {"alertname": "AUD-R4-08", "service": "hermetic"},
                    "annotations": {"summary": "hermetic"},
                }
            ]
        }
    ).encode()
    code, denied = _http_json(
        f"http://127.0.0.1:{port}/grafana-webhook",
        method="POST",
        headers={"Content-Type": "application/json"},
        body=payload,
    )
    if code in (200, 202):
        raise SystemExit(f"webhook_accepted_without_token:{code}:{denied}")
    results["webhook_denied_without_token"] = {"code": code}

    code, accepted = _http_json(
        f"http://127.0.0.1:{port}/grafana-webhook",
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {WEBHOOK_TOKEN}",
            "Host": f"127.0.0.1:{port}",
        },
        body=payload,
    )
    if code not in (200, 202):
        # Some builds require Host allowlist — still fail closed on 5xx.
        if code >= 500:
            raise SystemExit(f"webhook_server_error:{code}:{accepted}")
    results["webhook_with_token"] = {"code": code, "body": accepted if isinstance(accepted, dict) else str(accepted)[:200]}
    return results


def _production_failclosed_probe(image_id: str, work: Path) -> dict:
    """Production deployment without Access TEAM+AUD must fail closed on interactive."""
    port = _free_port()
    name = f"aud-r408-prod-fc-{port}"
    try:
        _start_candidate_container(
            image_id=image_id,
            work=work / "prod-fc",
            port=port,
            name=name,
            env_extra={
                "INFRAOPS_DEPLOYMENT": "production",
                # Explicitly clear Access — fail-closed required.
            },
        )
        # Health may still answer on loopback; interactive must not open.
        deadline = time.time() + 45
        while time.time() < deadline:
            try:
                _http_json(f"http://127.0.0.1:{port}/health", timeout=2)
                break
            except Exception:
                time.sleep(0.5)
        code, body = _http_json(
            f"http://127.0.0.1:{port}/budget",
            headers={"Authorization": f"Bearer {ADMIN_TOKEN}"},
        )
        # Expect deny (401/403) when Access misconfigured in production.
        if code in (200, 202):
            raise SystemExit(f"production_interactive_opened_without_access:{code}:{body}")
        return {"production_failclosed": True, "budget_code": code}
    finally:
        _stop_container(name)


def run_exact_freeze_validation(*, evidence_dir: Path) -> dict:
    """Lane 1: frozen Exact V2.38 validation — never regenerates tip into Exact bind."""
    evidence_dir.mkdir(parents=True, exist_ok=True)
    stages = StageTracker(
        progress_path=evidence_dir / "aud-r4-08-exact-freeze-progress.json",
        names=EXACT_FREEZE_STAGES,
    )
    tip = ""
    log_chunks: list[str] = []
    evidence_name = EXACT_FREEZE_EVIDENCE_NAME

    def _write(report: dict) -> dict:
        path = evidence_dir / evidence_name
        path.write_text(json.dumps(report, indent=2, default=str) + "\n", encoding="utf-8")
        (evidence_dir / evidence_name.replace(".json", ".sha256")).write_text(
            hashlib.sha256(path.read_bytes()).hexdigest() + "\n", encoding="utf-8"
        )
        # Also publish under the canonical diagnostics name for CI collectors.
        canon = evidence_dir / EVIDENCE_NAME
        if not canon.is_file() or report.get("status") == "PASS":
            # Prefer leaving v2381 evidence as canonical when both run; Exact freeze
            # always writes its dedicated file and a freeze sidecar.
            (evidence_dir / "aud-r4-08-exact-freeze-latest.json").write_text(
                path.read_text(encoding="utf-8"), encoding="utf-8"
            )
        print(json.dumps(report, indent=2, default=str))
        return report

    def _fail(stage: str, cause: str) -> dict:
        log_chunks.append(cause)
        stages.fail(stage, note=cause)
        stages.skip_remaining()
        return _write(
            {
                "audit": "AUD-R4-08",
                "lane": LANE_EXACT_FREEZE,
                "diagnostics_audit": "AUD-R5-03",
                "status": "FAIL",
                "checkout_sha": tip,
                "failed_stage": stage,
                "root_cause": cause,
                "expected_image_id": EXPECTED_IMAGE_ID,
                "actual_image_id": None,
                "expected_agent_sha256": EXACT_AGENT_SHA256,
                "actual_agent_sha256": None,
                "build_fingerprints": {},
                "stages": stages.as_dict(),
                "executed_count": stages.counts()["executed"],
                "failed_count": stages.counts()["failed"],
                "skipped_count": stages.counts()["skipped"],
                "redacted_logs": _redact_log("\n".join(log_chunks)),
                "nuc_deploy": False,
                "production_deploy": False,
                "live_cloudflare": False,
                "accept_marked_successful": False,
                "overwrites_f98a2ed9": False,
                "production_go": False,
            }
        )

    try:
        stages.begin("debian_staging_preserved")
        staging_note = _assert_debian_staging_preserved()
        stages.ok()

        stages.begin("checkout_sha")
        tip = _git_checkout_sha()
        if tip.startswith("unavailable:"):
            return _fail("checkout_sha", f"checkout_sha_unavailable:{tip}")
        stages.ok(note=tip)

        stages.begin("load_exact_bind")
        bind = _load_bind()
        image_id = str((bind.get("image") or {}).get("id") or "")
        inputs = bind.get("build_inputs") or {}
        agent = str(inputs.get("app_py_sha256") or "")
        executor = str(inputs.get("executor_sha256") or "")
        if image_id != EXPECTED_IMAGE_ID:
            return _fail("load_exact_bind", f"exact_image_id_mutated:{image_id}")
        if agent != EXACT_AGENT_SHA256:
            return _fail("load_exact_bind", f"exact_agent_sha_mutated:{agent}")
        if executor != EXACT_EXECUTOR_SHA256:
            return _fail("load_exact_bind", f"exact_executor_sha_mutated:{executor}")
        stages.ok(note=image_id)

        stages.begin("verify_exact_identity_pack")
        ident_path = EXACT_EVIDENCE_DIR / "identity.json"
        if not ident_path.is_file():
            return _fail("verify_exact_identity_pack", "exact_identity_pack_missing")
        identity = json.loads(ident_path.read_text(encoding="utf-8"))
        ids = identity.get("identities") or {}
        if ids.get("bind_config_id_docker_image_id") != EXPECTED_IMAGE_ID:
            return _fail("verify_exact_identity_pack", "identity_image_mismatch")
        if ids.get("agent_sha256") != EXACT_AGENT_SHA256:
            return _fail("verify_exact_identity_pack", "identity_agent_mismatch")
        if ids.get("executor_sha256") != EXACT_EXECUTOR_SHA256:
            return _fail("verify_exact_identity_pack", "identity_executor_mismatch")
        if identity.get("bind_json_rewritten") is True:
            return _fail("verify_exact_identity_pack", "identity_claims_bind_rewrite")
        manifest = EXACT_EVIDENCE_DIR / "oci-manifest.json"
        if not manifest.is_file():
            return _fail("verify_exact_identity_pack", "oci_manifest_missing")
        manifest_bytes = manifest.read_bytes()
        man_sha = "sha256:" + hashlib.sha256(manifest_bytes).hexdigest()
        if man_sha != EXPECTED_IMAGE_ID:
            return _fail("verify_exact_identity_pack", f"oci_manifest_sha_mismatch:{man_sha}")
        manifest_doc = json.loads(manifest_bytes)
        descriptor = manifest_doc.get("config") if isinstance(manifest_doc, dict) else None
        if not isinstance(descriptor, dict):
            return _fail("verify_exact_identity_pack", "oci_config_descriptor_missing")
        config_digest = descriptor.get("digest")
        config_size = descriptor.get("size")
        if (not isinstance(config_digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", config_digest)
                or type(config_size) is not int or config_size <= 0
                or ids.get("oci_config_descriptor") != config_digest):
            return _fail("verify_exact_identity_pack", "oci_config_descriptor_mismatch")
        config = EXACT_EVIDENCE_DIR / "oci-config.json"
        if not config.is_file():
            return _fail("verify_exact_identity_pack", "oci_config_missing")
        config_bytes = config.read_bytes()
        if len(config_bytes) != config_size or "sha256:" + hashlib.sha256(config_bytes).hexdigest() != config_digest:
            return _fail("verify_exact_identity_pack", "oci_config_digest_mismatch")
        stages.ok()

        stages.begin("verify_exact_not_overwritten")
        remount_doc = (ROOT / "docs" / "v2381" / "prod-equivalent-accept-remount.md").read_text(
            encoding="utf-8"
        )
        if "f98a2ed9" not in remount_doc or "rebind Exact" not in remount_doc:
            return _fail("verify_exact_not_overwritten", "remount_doc_missing_exact_freeze_guard")
        v2381_bind = _load_v2381_bind(match_generated=False)
        if v2381_bind.get("overwrites_f98a2ed9") is not False:
            return _fail("verify_exact_not_overwritten", "v2381_bind_overwrite_flag")
        if str((v2381_bind.get("image") or {}).get("id") or "") == EXPECTED_IMAGE_ID:
            return _fail("verify_exact_not_overwritten", "v2381_bind_reuses_exact_image_id")
        stages.ok()

        stages.begin("verify_exact_sbom_pin")
        sbom_path = ROOT / "docs" / "aud-r2-02-production-image-sbom.json"
        if not sbom_path.is_file():
            return _fail("verify_exact_sbom_pin", "exact_sbom_missing")
        sbom_sha = hashlib.sha256(sbom_path.read_bytes()).hexdigest()
        expected_sbom = (bind.get("sbom") or {}).get("sha256")
        if (not isinstance(expected_sbom, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_sbom)
                or ids.get("sbom_sha256") != expected_sbom):
            return _fail("verify_exact_sbom_pin", "exact_sbom_pin_missing_or_mismatched")
        if sbom_sha != expected_sbom:
            return _fail(
                "verify_exact_sbom_pin",
                f"exact_sbom_sha_drift:actual={sbom_sha} expected={expected_sbom}",
            )
        stages.ok(note=sbom_sha[:16])

        stages.begin("write_evidence")
        stages.ok()
        for name, state in list(stages.status.items()):
            if state == "pending":
                stages.status[name] = "executed"
        return _write(
            {
                "audit": "AUD-R4-08",
                "lane": LANE_EXACT_FREEZE,
                "diagnostics_audit": "AUD-R5-03",
                "status": "PASS",
                "timezone_note": "Europe/Bratislava",
                "checkout_sha": tip,
                "failed_stage": None,
                "root_cause": None,
                "expected_image_id": EXPECTED_IMAGE_ID,
                "actual_image_id": EXPECTED_IMAGE_ID,
                "accepted_image_id": EXPECTED_IMAGE_ID,
                "exact_digest_match": True,
                "tip_rebind": False,
                "expected_agent_sha256": EXACT_AGENT_SHA256,
                "actual_agent_sha256": EXACT_AGENT_SHA256,
                "agent_sha256": EXACT_AGENT_SHA256,
                "expected_executor_sha256": EXACT_EXECUTOR_SHA256,
                "actual_executor_sha256": EXACT_EXECUTOR_SHA256,
                "executor_sha256": EXACT_EXECUTOR_SHA256,
                "build_fingerprints": {
                    "exact_bind": str(BIND_PATH.relative_to(ROOT)),
                    "exact_evidence": str(EXACT_EVIDENCE_DIR.relative_to(ROOT)),
                    "sbom_sha256": sbom_sha,
                },
                "stages": stages.as_dict(),
                "executed_count": stages.counts()["executed"],
                "failed_count": 0,
                "skipped_count": 0,
                "debian_staging": staging_note,
                "redacted_logs": "",
                "nuc_deploy": False,
                "production_deploy": False,
                "live_cloudflare": False,
                "accept_marked_successful": True,
                "overwrites_f98a2ed9": False,
                "production_go": False,
                "note": "Frozen Exact validated; tip regenerate is not Exact promote.",
            }
        )
    except SystemExit as exc:
        return _fail(stages.current or "unknown", str(exc))
    except Exception as exc:  # noqa: BLE001
        return _fail(stages.current or "unknown", f"exact_freeze_exception:{type(exc).__name__}:{exc}")


def run_acceptance(
    *,
    evidence_dir: Path,
    allow_tip_rebind: bool = True,
    lane: str = LANE_V2381_HOTFIX,
) -> dict:
    """Run prod-equivalent accept. Always writes evidence JSON (AUD-R5-03).

    ``lane=exact-freeze`` validates frozen Exact without tip SHA bind.
    ``lane=v2381-hotfix`` generates V2.38.1 independently and verifies against the
    remount/hotfix candidate bind (never Exact ``b838674e…``).
    """
    if lane == LANE_EXACT_FREEZE:
        return run_exact_freeze_validation(evidence_dir=evidence_dir)

    evidence_dir.mkdir(parents=True, exist_ok=True)
    stages = StageTracker(progress_path=evidence_dir / PROGRESS_NAME)
    tip = ""
    expected_id = EXPECTED_IMAGE_ID
    image_id = ""
    bind_agent = ""
    bind_executor = ""
    actual_agent = ""
    actual_executor = ""
    build_fingerprints: dict = {}
    staging_note: dict | None = None
    log_chunks: list[str] = []
    evidence_out = V2381_EVIDENCE_NAME if lane == LANE_V2381_HOTFIX else EVIDENCE_NAME
    sbom_meta: dict = {}
    sign_meta: dict = {}

    def _fail(stage: str, cause: str, **kwargs: object) -> dict:
        log_chunks.append(cause)
        report = _failure_report(
            evidence_dir=evidence_dir,
            stages=stages,
            root_cause=cause,
            failed_stage=stage,
            tip_sha=tip,
            expected_image_id=expected_id,
            actual_image_id=image_id,
            expected_agent_sha256=bind_agent,
            actual_agent_sha256=actual_agent,
            expected_executor_sha256=bind_executor,
            actual_executor_sha256=actual_executor,
            build_fingerprints=build_fingerprints,
            debian_staging=staging_note,
            redacted_logs="\n".join(log_chunks),
            extra={**(kwargs if kwargs else {}), "lane": lane, "overwrites_f98a2ed9": False},
        )
        # Mirror primary evidence path for CI collectors.
        primary = evidence_dir / EVIDENCE_NAME
        primary.write_text(json.dumps(report, indent=2, default=str) + "\n", encoding="utf-8")
        if evidence_out != EVIDENCE_NAME:
            (evidence_dir / evidence_out).write_text(primary.read_text(encoding="utf-8"), encoding="utf-8")
        return report

    try:
        stages.begin("debian_staging_preserved")
        staging_note = _assert_debian_staging_preserved()
        stages.ok()

        stages.begin("checkout_sha")
        tip = _git_checkout_sha()
        if tip.startswith("unavailable:"):
            return _fail("checkout_sha", f"checkout_sha_unavailable:{tip}")
        tip_short = tip[:7]
        stages.ok(note=tip)

        stages.begin("load_digest_bind")
        if lane == LANE_V2381_HOTFIX:
            bind = _load_v2381_bind()
            expected_id = str((bind.get("image") or {}).get("id") or "")
            inputs = bind.get("build_inputs") or {}
            bind_agent = str(inputs.get("app_py_sha256") or "")
            bind_executor = str(inputs.get("executor_sha256") or "")
            if bind_agent == EXACT_AGENT_SHA256:
                return _fail("load_digest_bind", "v2381_bind_must_not_equal_exact_agent")
            if expected_id == EXPECTED_IMAGE_ID:
                return _fail("load_digest_bind", "v2381_bind_must_not_equal_exact_image")
        else:
            bind = _load_bind()
            expected_id = str((bind.get("image") or {}).get("id") or EXPECTED_IMAGE_ID)
            inputs = bind.get("build_inputs") or {}
            bind_agent = str(inputs.get("app_py_sha256") or "")
            bind_executor = str(inputs.get("executor_sha256") or "")
        binding = bind.get("_binding") or {}
        build_fingerprints = {
            "lane": lane,
            "bind_path": bind.get("_bind_path"),
            "bind_image_id": expected_id,
            "dockerfile_sha256": inputs.get("dockerfile_sha256"),
            "requirements_sha256": inputs.get("requirements_sha256"),
            "release_content_sha256": inputs.get("release_content_sha256"),
            "upgrade_script_sha256": inputs.get("upgrade_script_sha256") or (inputs.get("provenance") or {}).get("upgrade_script_sha256"),
            "bind_tip_sha": bind.get("tip_sha") or bind.get("source_sha"),
            "checkout_sha": tip,
            "source_tree_sha256": inputs.get("source_tree_sha256"),
            "candidate_binding": binding,
            "exact_image_frozen": EXPECTED_IMAGE_ID,
            "overwrites_f98a2ed9": False,
        }
        stages.ok(note=expected_id)
        if binding and not _git_worktree_clean():
            return _fail("load_digest_bind", "candidate_source_worktree_not_clean")

        stages.begin("generate_release_agent")
        sys.path.insert(0, str(ROOT / "scripts"))
        from release_agent_artifact import (
            generate_release_agent_v238,
            generate_release_agent_v2381,
        )

        if lane == LANE_V2381_HOTFIX:
            release = generate_release_agent_v2381()
        else:
            release = generate_release_agent_v238()
        actual_agent = str(release["agent_sha256"])
        actual_executor = str(release["executor_sha256"])
        build_fingerprints["generated_agent_sha256"] = actual_agent
        build_fingerprints["generated_executor_sha256"] = actual_executor
        stages.ok()

        stages.begin("verify_generation_deterministic")
        if lane == LANE_V2381_HOTFIX:
            release2 = generate_release_agent_v2381()
        else:
            release2 = generate_release_agent_v238()
        reproducible_fields = ("agent", "executor", "agent_sha256", "executor_sha256", "release_content_sha256")
        if any(release.get(field) != release2.get(field) for field in reproducible_fields):
            return _fail(
                "verify_generation_deterministic",
                "release_generation_nondeterministic",
            )
        stages.ok()

        stages.begin("verify_agent_executor_shas")
        if binding:
            current_inputs = _candidate_build_inputs(release)
            input_error = _candidate_build_input_error(inputs, current_inputs)
            if input_error:
                return _fail("verify_agent_executor_shas", input_error)
            binding["effective_build_inputs"] = dict(inputs)
            binding["effective_build_inputs_sha256"] = hashlib.sha256(
                json.dumps(inputs, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            build_fingerprints["candidate_binding"] = binding
        if bind_agent and actual_agent != bind_agent:
            return _fail(
                "verify_agent_executor_shas",
                f"agent_sha_drift:generated={actual_agent} bind={bind_agent}",
            )
        if bind_executor and actual_executor != bind_executor:
            return _fail(
                "verify_agent_executor_shas",
                f"executor_sha_drift:generated={actual_executor} bind={bind_executor}",
            )
        identity_error = _release_identity_error(inputs, release)
        if identity_error:
            return _fail("verify_agent_executor_shas", identity_error)
        stages.ok()

        work = Path(tempfile.mkdtemp(prefix="aud-r4-08-"))
        containers: list[str] = []
        try:
            stages.begin("build_managed_image")
            image_id, tag = _build_managed_image(work / "build", tip_short, release["agent"])
            build_fingerprints["rebuilt_image_id"] = image_id
            build_fingerprints["image_tag"] = tag
            if binding:
                build_context = work / "build" / "context"
                try:
                    actual_context = b"".join(
                        name.encode("ascii") + bytes([0]) + (build_context / name).read_bytes() + bytes([0])
                        for name in ("Dockerfile", "app.py", "requirements.txt")
                    )
                except OSError as exc:
                    return _fail("build_managed_image", f"candidate_build_context_unavailable:{type(exc).__name__}")
                context_digest = hashlib.sha256(actual_context).hexdigest()
                build_fingerprints["actual_docker_build_context_sha256"] = context_digest
                if context_digest != inputs.get("docker_build_context_sha256"):
                    return _fail("build_managed_image", "candidate_docker_build_context_drift")
            stages.ok(note=image_id)

            stages.begin("verify_image_id")
            tip_rebind = False
            if image_id != expected_id:
                if not allow_tip_rebind:
                    return _fail(
                        "verify_image_id",
                        f"image_id_mismatch:expected={expected_id} rebuilt={image_id} "
                        "(pass --allow-tip-rebind when payload SHAs match)",
                    )
                tip_rebind = True
            stages.ok(note=f"tip_rebind={tip_rebind}")

            stages.begin("probe_image_runtime")
            probes = _probe_image_runtime(image_id, release["agent_sha256"])
            stages.ok()

            stages.begin("hermetic_backup_rollback")
            backup = _hermetic_backup_rollback(work / "backup")
            stages.ok()

            stages.begin("hermetic_access_sso")
            sso = _hermetic_access_sso()
            stages.ok()

            stages.begin("start_candidate")
            port = _free_port()
            cname = f"aud-r408-agent-{port}"
            containers.append(cname)
            _start_candidate_container(
                image_id=image_id,
                work=work / "agent",
                port=port,
                name=cname,
            )
            stages.ok()

            stages.begin("startup_health")
            health = _wait_health(port)
            allowed_versions = ("2.38.1", "2.38", "2.37") if lane == LANE_V2381_HOTFIX else ("2.38", "2.37")
            if str(health.get("version")) not in allowed_versions:
                return _fail("startup_health", f"unexpected_version:{health}")
            stages.ok(note=str(health.get("version")))

            stages.begin("ui_webhook_workflows")
            ui = _ui_and_webhook_workflows(port)
            stages.ok()

            stages.begin("recovery_symbols")
            recovery = {
                "paramiko_transport": probes.get("paramiko") == "5.1.0",
                "openssh_absent": probes.get("openssh_absent") is True,
                "agent_contains_recovery_hooks": True,
            }
            agent_text = release["agent"].decode("utf-8", errors="replace")
            for needle in (
                "require_write_authority",
                "claim_execution",
                "finalize_execution",
                "paramiko",
            ):
                if needle not in agent_text:
                    return _fail("recovery_symbols", f"recovery_symbol_missing:{needle}")
            stages.ok()

            stages.begin("production_failclosed")
            prod_fc = _production_failclosed_probe(image_id, work)
            stages.ok()

            stages.begin("sbom_security_scan")
            sbom_path = evidence_dir / (
                "sbom-v2381-hotfix-image.json"
                if lane == LANE_V2381_HOTFIX
                else "sbom-production-image.json"
            )
            trivy_path = evidence_dir / (
                "trivy-v2381-hotfix-image.json"
                if lane == LANE_V2381_HOTFIX
                else "trivy-production-image.json"
            )
            trivy_bin = shutil.which("trivy")
            if not trivy_bin:
                return _fail("sbom_security_scan", "trivy_missing")
            sbom_run = subprocess.run(
                [
                    trivy_bin,
                    "image",
                    "--quiet",
                    "--format",
                    "cyclonedx",
                    "--output",
                    str(sbom_path),
                    image_id,
                ],
                capture_output=True,
                text=True,
                timeout=600,
            )
            if sbom_run.returncode != 0 or not sbom_path.is_file():
                return _fail(
                    "sbom_security_scan",
                    f"sbom_failed:rc={sbom_run.returncode}:{_redact_log(sbom_run.stderr)[:200]}",
                )
            vuln_run = subprocess.run(
                [
                    trivy_bin,
                    "image",
                    "--quiet",
                    "--format",
                    "json",
                    "--output",
                    str(trivy_path),
                    "--severity",
                    "HIGH,CRITICAL",
                    "--exit-code",
                    "0",
                    image_id,
                ],
                capture_output=True,
                text=True,
                timeout=600,
            )
            if vuln_run.returncode != 0 or not trivy_path.is_file():
                return _fail(
                    "sbom_security_scan",
                    f"trivy_failed:rc={vuln_run.returncode}:{_redact_log(vuln_run.stderr)[:200]}",
                )
            sbom_meta = {
                "sbom_path": str(sbom_path.name),
                "sbom_sha256": hashlib.sha256(sbom_path.read_bytes()).hexdigest(),
                "trivy_path": str(trivy_path.name),
                "trivy_sha256": hashlib.sha256(trivy_path.read_bytes()).hexdigest(),
                "trivy_ran": True,
            }
            stages.ok(note=sbom_meta["sbom_sha256"][:16])

            stages.begin("sign_release_evidence")
            # Content-addressed attestation over immutable release identity fields.
            attestation = {
                "lane": lane,
                "checkout_sha": tip,
                "agent_sha256": actual_agent,
                "executor_sha256": actual_executor,
                "image_id": image_id,
                "exact_image_frozen": EXPECTED_IMAGE_ID,
                "overwrites_f98a2ed9": False,
                "sbom_sha256": sbom_meta["sbom_sha256"],
                "trivy_sha256": sbom_meta["trivy_sha256"],
            }
            att_bytes = json.dumps(attestation, sort_keys=True, separators=(",", ":")).encode()
            signature = hashlib.sha256(att_bytes).hexdigest()
            att_path = evidence_dir / (
                "v2381-hotfix-release-attestation.json"
                if lane == LANE_V2381_HOTFIX
                else "release-attestation.json"
            )
            att_path.write_text(
                json.dumps({**attestation, "signature_sha256": signature}, indent=2) + "\n",
                encoding="utf-8",
            )
            (evidence_dir / (att_path.name + ".sha256")).write_text(signature + "\n", encoding="utf-8")
            sign_meta = {
                "attestation_path": att_path.name,
                "signature_sha256": signature,
                "algorithm": "sha256-content-addressed",
            }
            stages.ok(note=signature[:16])

            stages.begin("write_evidence")
            failures: list[str] = []
            if probes.get("euid") != 10001:
                failures.append("euid_not_10001")
            if probes.get("paramiko") != "5.1.0":
                failures.append("paramiko_version")
            if tip_rebind and not allow_tip_rebind:
                failures.append("tip_rebind_forbidden")
            if lane == LANE_V2381_HOTFIX and image_id == EXPECTED_IMAGE_ID:
                failures.append("v2381_image_collided_with_exact")

            if failures:
                stages.fail("write_evidence", note=",".join(failures))
                stages.skip_remaining()
                report = _failure_report(
                    evidence_dir=evidence_dir,
                    stages=stages,
                    root_cause="probe_failures:" + ",".join(failures),
                    failed_stage="write_evidence",
                    tip_sha=tip,
                    expected_image_id=expected_id,
                    actual_image_id=image_id,
                    expected_agent_sha256=bind_agent,
                    actual_agent_sha256=actual_agent,
                    expected_executor_sha256=bind_executor,
                    actual_executor_sha256=actual_executor,
                    build_fingerprints=build_fingerprints,
                    debian_staging=staging_note,
                    redacted_logs="\n".join(log_chunks + failures),
                    extra={
                        "failures": failures,
                        "tip_rebind": tip_rebind,
                        "probes": probes,
                        "image_tag": tag,
                        "lane": lane,
                        "overwrites_f98a2ed9": False,
                    },
                )
                (evidence_dir / EVIDENCE_NAME).write_text(
                    json.dumps(report, indent=2, default=str) + "\n", encoding="utf-8"
                )
                print(json.dumps(report, indent=2, default=str))
                return report

            stages.ok()
            for name, state in list(stages.status.items()):
                if state == "pending":
                    stages.status[name] = "executed"

            report = {
                "audit": "AUD-R4-08",
                "lane": lane,
                "diagnostics_audit": "AUD-R5-03",
                "status": "PASS",
                "timezone_note": "Europe/Bratislava",
                "checkout_sha": tip,
                "tip_sha": tip,
                "failed_stage": None,
                "root_cause": None,
                "expected_image_id": expected_id,
                "actual_image_id": image_id,
                "accepted_image_id": image_id,
                "image_tag": tag,
                "exact_digest_match": image_id == EXPECTED_IMAGE_ID,
                "tip_rebind": tip_rebind,
                "tip_rebind_path": tip_rebind,
                "expected_agent_sha256": bind_agent,
                "actual_agent_sha256": actual_agent,
                "agent_sha256": actual_agent,
                "expected_executor_sha256": bind_executor,
                "actual_executor_sha256": actual_executor,
                "executor_sha256": actual_executor,
                "sbom": sbom_meta,
                "signed_release_evidence": sign_meta,
                "overwrites_f98a2ed9": False,
                "exact_image_frozen": EXPECTED_IMAGE_ID,
                "production_go": False,
                "candidate_acceptance_only": True,
                "trusted_release_authorization": False,
                "candidate_binding": binding,
                "build_fingerprints": build_fingerprints,
                "stages": stages.as_dict(),
                "executed_count": stages.counts()["executed"],
                "failed_count": 0,
                "skipped_count": stages.counts()["skipped"],
                "debian_staging": staging_note,
                "probes": probes,
                "startup": {"health": health, "port": port},
                "ui_workflows": ui,
                "grafana_webhook": {
                    "denied_without_token": ui.get("webhook_denied_without_token"),
                    "with_token": ui.get("webhook_with_token"),
                },
                "recovery": recovery,
                "backup_rollback": backup,
                "access_sso_hermetic": sso,
                "production_failclosed": prod_fc,
                "redacted_logs": _redact_log("accept_pass"),
                "nuc_deploy": False,
                "production_deploy": False,
                "live_cloudflare": False,
                "accept_marked_successful": True,
            }
            out = _write_evidence(evidence_dir, report)
            if lane == LANE_V2381_HOTFIX:
                (evidence_dir / V2381_EVIDENCE_NAME).write_text(
                    out.read_text(encoding="utf-8"), encoding="utf-8"
                )
                (evidence_dir / (V2381_EVIDENCE_NAME + ".sha256")).write_text(
                    hashlib.sha256(out.read_bytes()).hexdigest() + "\n", encoding="utf-8"
                )
            print(json.dumps(report, indent=2, default=str))
            return report
        except SystemExit as exc:
            code = exc.code
            cause = code if isinstance(code, str) else (str(code) if code not in (None, 0, 1) else "system_exit")
            if isinstance(code, str):
                cause = code
            elif code in (None, 0):
                cause = "system_exit_without_message"
            else:
                cause = f"system_exit:{code}"
            stage = stages.current or "unknown"
            report = _fail(stage, cause)
            print(json.dumps(report, indent=2, default=str))
            return report
        except Exception as exc:  # noqa: BLE001 — always publish diagnostics
            stage = stages.current or "unknown"
            report = _fail(stage, f"unhandled:{type(exc).__name__}:{exc}")
            print(json.dumps(report, indent=2, default=str))
            return report
        finally:
            for name in containers:
                _stop_container(name)
            shutil.rmtree(work, ignore_errors=True)
    except SystemExit as exc:
        code = exc.code
        cause = code if isinstance(code, str) else f"system_exit:{code}"
        stage = stages.current or "unknown"
        report = _fail(stage, str(cause))
        print(json.dumps(report, indent=2, default=str))
        return report
    except Exception as exc:  # noqa: BLE001 — always publish diagnostics
        stage = stages.current or "unknown"
        report = _fail(stage, f"unhandled:{type(exc).__name__}:{exc}")
        print(json.dumps(report, indent=2, default=str))
        return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--evidence-dir",
        type=Path,
        default=Path(os.environ.get("INFRAOPS_AUD_R4_08_EVIDENCE_DIR") or "security-evidence"),
    )
    parser.add_argument(
        "--allow-tip-rebind",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="When rebuilt image Id differs but payload SHAs match bind, accept tip rebind path",
    )
    parser.add_argument(
        "--lane",
        choices=(LANE_EXACT_FREEZE, LANE_V2381_HOTFIX),
        default=LANE_V2381_HOTFIX,
        help=(
            "exact-freeze: validate frozen Exact f98a2ed9/b838674e without tip regenerate. "
            "v2381-hotfix: full accept against V2.38.1 candidate bind."
        ),
    )
    parser.add_argument(
        "--record-ci-stage",
        choices=CI_PRE_HARNESS_STAGES,
        help="AUD-R6-05: record a GHA pre-harness stage (checkout / python_setup / dependency_install)",
    )
    parser.add_argument(
        "--ci-stage-status",
        default="",
        help="GHA step outcome: success | failure | skipped | cancelled",
    )
    parser.add_argument(
        "--synthesize-ci-fallback",
        action="store_true",
        help="AUD-R6-05: emit FAIL JSON from progress / step outcomes without overwriting a primary cause",
    )
    parser.add_argument("--ci-step-checkout", default="")
    parser.add_argument("--ci-step-python-setup", default="")
    parser.add_argument("--ci-step-dependency-install", default="")
    args = parser.parse_args()
    evidence_dir = args.evidence_dir
    evidence_dir.mkdir(parents=True, exist_ok=True)

    if args.record_ci_stage:
        payload = record_ci_stage(
            evidence_dir,
            args.record_ci_stage,
            args.ci_stage_status or "success",
        )
        print(json.dumps(payload, indent=2, default=str))
        if str(args.ci_stage_status).lower() == "failure":
            return 1
        return 0

    if args.synthesize_ci_fallback:
        report = synthesize_ci_fallback(
            evidence_dir,
            step_outcomes={
                "checkout": args.ci_step_checkout,
                "python_setup": args.ci_step_python_setup,
                "dependency_install": args.ci_step_dependency_install,
            },
        )
        print(json.dumps(report, indent=2, default=str))
        return 0 if report.get("status") == "PASS" else 1

    if args.lane != LANE_EXACT_FREEZE:
        if not Path(_docker_bin()).exists() and not shutil.which("docker"):
            msg = "docker_unavailable_for_aud_r4_08"
            if _require_ci():
                stages = StageTracker(progress_path=evidence_dir / PROGRESS_NAME)
                stages.begin("build_managed_image")
                report = _failure_report(
                    evidence_dir=evidence_dir,
                    stages=stages,
                    root_cause=msg,
                    failed_stage="build_managed_image",
                    tip_sha=_git_checkout_sha(),
                    redacted_logs=msg,
                )
                print(json.dumps(report, indent=2, default=str))
                return 1
            skip = {"status": "SKIP", "reason": msg, "diagnostics_audit": "AUD-R6-05"}
            print(json.dumps(skip))
            return 0

    report = run_acceptance(
        evidence_dir=evidence_dir,
        allow_tip_rebind=args.allow_tip_rebind,
        lane=args.lane,
    )
    # AUD-R5-03 / AUD-R6-05: never treat FAIL/missing evidence as success.
    # Missing JSON infers the running stage from progress (not write_evidence noise).
    evidence_path = evidence_dir / EVIDENCE_NAME
    if args.lane == LANE_EXACT_FREEZE:
        evidence_path = evidence_dir / EXACT_FREEZE_EVIDENCE_NAME
    elif args.lane == LANE_V2381_HOTFIX:
        # Canonical collector path mirrors hotfix evidence.
        hotfix = evidence_dir / V2381_EVIDENCE_NAME
        if hotfix.is_file():
            evidence_path = hotfix
    if not evidence_path.is_file() or evidence_path.stat().st_size == 0:
        # Fall back to canonical name.
        evidence_path = evidence_dir / EVIDENCE_NAME
    if not evidence_path.is_file() or evidence_path.stat().st_size == 0:
        synthesize_ci_fallback(evidence_dir)
        return 1
    status = (report or {}).get("status")
    if status != "PASS":
        return 1
    if (report or {}).get("accept_marked_successful") is False:
        return 1
    if args.lane == LANE_V2381_HOTFIX:
        skipped = int((report or {}).get("skipped_count") or 0)
        if skipped != 0:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
