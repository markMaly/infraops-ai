#!/usr/bin/env python3
"""BUILD-003 — external immutable release evidence (no tip_sha chore commits).

Assembles a content-addressed attestation that binds:
  source SHA · image digest · agent/executor/content hashes · workflow run id ·
  remount / container E2E / Trivy / SBOM / acceptance gate verdicts.

Authoritative tip_sha+image live in CI artifacts only. Committing digests into
git to "catch up" tip_sha is forbidden (self-invalidating cycle).

Verify with::

    python3 -B scripts/build003_release_evidence.py verify --evidence PATH
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
EXACT_FROZEN = "sha256:f98a2ed9830e4773d686304f645348f6e1801535b83e8a496fbbfef5c193ebca"
KIND = "build003_release_evidence_v1"
EVIDENCE_NAME = "build-003-release-evidence.json"
SHA_NAME = "build-003-release-evidence.sha256"

_SIG_DROP = frozenset({"signature_sha256", "algorithm", "signed_at_utc"})


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _canonical_payload(doc: dict[str, Any]) -> bytes:
    body = {k: v for k, v in doc.items() if k not in _SIG_DROP}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_document(doc: dict[str, Any]) -> dict[str, Any]:
    """Content-addressed integrity helper — NOT a cryptographic signature.

    Authentic BUILD-003 provenance requires ``trusted_release_provenance_v1``
    (Ed25519) from ``scripts/trusted_release_provenance.py``.
    """
    out = dict(doc)
    out["algorithm"] = "sha256-content-addressed"
    out["unkeyed_sha256_insufficient"] = True
    out["signed_at_utc"] = datetime.now(timezone.utc).isoformat()
    out["signature_sha256"] = _sha256_bytes(_canonical_payload(out))
    return out


_REJECTED_IMAGE_PREFIXES = (
    "sha256:8797ed4ffa51f222562e8bfa054fdc7bdb54d6137af00b9497cee6c5528b4d12",
    "sha256:6b934510a7dbd8430726d7eb5cd0cf51c8332ca3743c754b3a0f0246ecfaa734",
    "sha256:ab1afc7d",
    "sha256:29343e7c",  # trivy-production-image lane
)

_FINAL_GATES = (
    "remount_image",
    "container_e2e",
    "trivy_crit_high",
    "sbom_trivy_artifact",
    "prod_equivalent_accept",
    "extended_3600s",
    "security_suite",
    "unique_required_ci",
)


def verify_document(
    doc: dict[str, Any],
    *,
    require_complete_gates: bool = False,
    expect_source_sha: str | None = None,
    expect_image_id: str | None = None,
) -> tuple[bool, str]:
    if doc.get("kind") != KIND:
        return False, "kind_mismatch"
    if doc.get("build_003") != "EXTERNAL_CI_ARTIFACT":
        return False, "build_003_not_external"
    sig = str(doc.get("signature_sha256") or "")
    if not re.fullmatch(r"[0-9a-f]{64}", sig):
        return False, "unsigned_or_bad_signature"
    expected = _sha256_bytes(_canonical_payload(doc))
    if sig != expected:
        return False, "signature_mismatch"
    image_id = str(doc.get("image_id") or "")
    if not image_id.startswith("sha256:") or "pending" in image_id.lower():
        return False, "image_id_unbound"
    if image_id == EXACT_FROZEN or doc.get("overwrites_f98a2ed9") is True:
        return False, "exact_collision"
    if any(image_id == p or image_id.startswith(p) for p in _REJECTED_IMAGE_PREFIXES):
        return False, "stale_rejected_image_id"
    source = str(doc.get("source_sha") or "")
    if not re.fullmatch(r"[0-9a-f]{40}", source):
        return False, "source_sha_invalid"
    if expect_source_sha and source != expect_source_sha:
        return False, "source_sha_mismatch"
    if expect_image_id and image_id != expect_image_id:
        return False, "image_id_mismatch"
    trivy = doc.get("trivy") if isinstance(doc.get("trivy"), dict) else {}
    try:
        crit = int(trivy.get("critical"))
        high = int(trivy.get("high"))
    except (TypeError, ValueError):
        return False, "trivy_incomplete"
    if crit < 0 or high < 0:
        return False, "trivy_incomplete"
    if crit or high:
        return False, "trivy_crit_high"
    if doc.get("forbid_tip_sha_chore_commits") is not True:
        return False, "forbid_tip_sha_chore_commits_required"
    wf = doc.get("workflow") if isinstance(doc.get("workflow"), dict) else {}
    if not str(wf.get("run_id") or "").strip():
        # Allow local/unit assemble without GITHUB_RUN_ID; Final PASS requires it.
        if require_complete_gates:
            return False, "workflow_run_id_missing"
    gates = doc.get("gates") if isinstance(doc.get("gates"), dict) else {}
    for name in ("remount_image", "container_e2e", "trivy_crit_high"):
        if gates.get(name) != "PASS":
            return False, f"gate_incomplete:{name}"
    if require_complete_gates:
        for name in _FINAL_GATES:
            if gates.get(name) != "PASS":
                return False, f"gate_incomplete:{name}"
        for field in ("agent_sha256", "executor_sha256"):
            val = str(doc.get(field) or "")
            if not re.fullmatch(r"[0-9a-f]{64}", val):
                return False, f"{field}_incomplete"
    return True, "ok"


def _resolve_source_sha(*, explicit: str | None = None) -> str:
    if explicit and re.fullmatch(r"[0-9a-f]{40}", explicit):
        return explicit
    event_path = os.environ.get("GITHUB_EVENT_PATH")
    if event_path and Path(event_path).is_file():
        try:
            event = json.loads(Path(event_path).read_text(encoding="utf-8"))
            head = ((event.get("pull_request") or {}).get("head") or {}).get("sha")
            if isinstance(head, str) and re.fullmatch(r"[0-9a-f]{40}", head):
                return head
        except Exception:
            pass
    env_sha = (os.environ.get("GITHUB_SHA") or "").strip()
    if re.fullmatch(r"[0-9a-f]{40}", env_sha):
        return env_sha
    tip = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    ).stdout.strip()
    if re.fullmatch(r"[0-9a-f]{40}", tip):
        return tip
    raise SystemExit("source_sha_unresolved")


def _trivy_counts(path: Path) -> dict[str, int]:
    if not path.is_file():
        return {"critical": -1, "high": -1, "critical_high_count": -1}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {"critical": -1, "high": -1, "critical_high_count": -1}
    crit = high = 0
    for result in data.get("Results") or []:
        for vuln in result.get("Vulnerabilities") or []:
            sev = str(vuln.get("Severity") or "").upper()
            if sev == "CRITICAL":
                crit += 1
            elif sev == "HIGH":
                high += 1
    return {"critical": crit, "high": high, "critical_high_count": crit + high}


def _gate(ok: bool | None) -> str:
    if ok is True:
        return "PASS"
    if ok is False:
        return "FAIL"
    return "PENDING"


def assemble_from_evidence_dir(
    evidence_dir: Path,
    *,
    source_sha: str | None = None,
    ci_matrix: dict[str, Any] | None = None,
) -> dict[str, Any]:
    evidence_dir = evidence_dir.resolve()
    remount = {}
    remount_path = evidence_dir / "v2381-remount-image-evidence.json"
    if remount_path.is_file():
        remount = json.loads(remount_path.read_text(encoding="utf-8"))
    tested = {}
    tested_path = evidence_dir / "v2381-tested-image-bind.json"
    if tested_path.is_file():
        tested = json.loads(tested_path.read_text(encoding="utf-8"))
    e2e = {}
    e2e_path = evidence_dir / "v2381-prod-container-e2e-evidence.json"
    if e2e_path.is_file():
        e2e = json.loads(e2e_path.read_text(encoding="utf-8"))

    image_id = str(
        tested.get("image_id")
        or (remount.get("docker") or {}).get("image_id")
        or e2e.get("image_id")
        or ""
    )
    source = _resolve_source_sha(
        explicit=source_sha or tested.get("source_commit") or None
    )
    trivy_path = evidence_dir / "trivy-v2381-remount-image.json"
    trivy = _trivy_counts(trivy_path)
    agent = str(tested.get("agent_sha256") or "")
    executor = str(tested.get("executor_sha256") or "")
    content = ""
    # Prefer remount-manifest runtime bundle digests.
    manifest_path = evidence_dir / "remount-manifest.json"
    if manifest_path.is_file():
        try:
            man = json.loads(manifest_path.read_text(encoding="utf-8"))
            bundle = man.get("runtime_bundle") or {}
            agent = str(bundle.get("agent_sha256") or agent or "")
            executor = str(bundle.get("executor_sha256") or executor or "")
            content = str(bundle.get("release_content_sha256") or "")
        except Exception:
            pass

    remount_ok = bool((remount.get("docker") or {}).get("built")) and bool(image_id)
    e2e_ok = e2e.get("skipped") is False and e2e.get("error") in (None, "") and bool(
        (e2e.get("checks") or {}).get("tested_image_archive", {}).get("ok")
    )
    trivy_ok = trivy["critical"] == 0 and trivy["high"] == 0 and trivy_path.is_file()

    matrix = ci_matrix if isinstance(ci_matrix, dict) else {}
    gates = {
        "remount_image": _gate(remount_ok),
        "container_e2e": _gate(e2e_ok if e2e else None),
        "trivy_crit_high": _gate(trivy_ok),
        "sbom_trivy_artifact": _gate(trivy_path.is_file()),
        "prod_equivalent_accept": _gate(matrix.get("prod_equivalent_accept")),
        "extended_3600s": _gate(matrix.get("extended")),
        "security_suite": _gate(matrix.get("security_suite")),
        "unique_required_ci": _gate(matrix.get("unique_required_ci")),
    }

    artifact_hashes = {
        "v2381-remount-image-evidence.json": _sha256_file(remount_path),
        "v2381-tested-image-bind.json": _sha256_file(tested_path),
        "v2381-prod-container-e2e-evidence.json": _sha256_file(e2e_path),
        "trivy-v2381-remount-image.json": _sha256_file(trivy_path),
        "remount-manifest.json": _sha256_file(manifest_path),
        "infraops-ai-2.38.1-remount.docker.tar.gz": _sha256_file(
            evidence_dir / "infraops-ai-2.38.1-remount.docker.tar.gz"
        ),
    }

    doc: dict[str, Any] = {
        "kind": KIND,
        "build_003": "EXTERNAL_CI_ARTIFACT",
        "forbid_tip_sha_chore_commits": True,
        "timezone_note": "Europe/Bratislava",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_sha": source,
        "image_id": image_id,
        "image_tag": tested.get("image_tag") or remount.get("new_image_tag") or "infraops-ai:2.38.1-remount",
        "agent_sha256": agent or tested.get("agent_sha256"),
        "executor_sha256": executor or tested.get("executor_sha256"),
        "release_content_sha256": content or None,
        "exact_image_frozen": EXACT_FROZEN,
        "overwrites_f98a2ed9": False,
        "production_go": False,
        "workflow": {
            "run_id": os.environ.get("GITHUB_RUN_ID"),
            "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
            "job": os.environ.get("GITHUB_JOB"),
            "workflow": os.environ.get("GITHUB_WORKFLOW"),
            "repository": os.environ.get("GITHUB_REPOSITORY"),
            "server_url": os.environ.get("GITHUB_SERVER_URL") or "https://github.com",
            "artifact_names": [
                "build-003-release-evidence",
                "v2381-tested-docker-archive",
                "v2381-remount-image-evidence",
            ],
        },
        "gates": gates,
        "ci_matrix": matrix or None,
        "trivy": trivy,
        "artifact_sha256": artifact_hashes,
        "evidence_dir": str(evidence_dir),
        "note": (
            "Immutable bind for BUILD-003. tip_sha+image must not be committed into "
            "git; verify this artifact (+ CI Checks API for pending gates) against source_sha."
        ),
    }
    return sign_document(doc)


def write_evidence(evidence_dir: Path, doc: dict[str, Any]) -> Path:
    evidence_dir.mkdir(parents=True, exist_ok=True)
    path = evidence_dir / EVIDENCE_NAME
    payload = json.dumps(doc, indent=2) + "\n"
    path.write_text(payload, encoding="utf-8")
    (evidence_dir / SHA_NAME).write_text(
        f"{doc['signature_sha256']}  {EVIDENCE_NAME}\n", encoding="utf-8"
    )
    return path


def attach_ci_matrix(doc: dict[str, Any], matrix: dict[str, Any]) -> dict[str, Any]:
    """Return a new signed document with CI matrix / gate updates (external only)."""
    body = {k: v for k, v in doc.items() if k not in _SIG_DROP}
    body["ci_matrix"] = matrix
    gates = dict(body.get("gates") or {})
    for key, gate_name in (
        ("prod_equivalent_accept", "prod_equivalent_accept"),
        ("extended", "extended_3600s"),
        ("security_suite", "security_suite"),
        ("unique_required_ci", "unique_required_ci"),
    ):
        if key in matrix:
            gates[gate_name] = _gate(matrix.get(key))
    body["gates"] = gates
    body["generated_at_utc"] = datetime.now(timezone.utc).isoformat()
    return sign_document(body)


def cmd_assemble(args: argparse.Namespace) -> int:
    matrix = None
    if args.ci_matrix:
        matrix = json.loads(Path(args.ci_matrix).read_text(encoding="utf-8"))
    doc = assemble_from_evidence_dir(
        Path(args.evidence_dir),
        source_sha=args.source_sha,
        ci_matrix=matrix,
    )
    path = write_evidence(Path(args.evidence_dir), doc)
    ok, reason = verify_document(doc)
    print(json.dumps({"path": str(path), "verify": reason, "ok": ok, "doc": doc}, indent=2))
    return 0 if ok else 1


def cmd_verify(args: argparse.Namespace) -> int:
    doc = json.loads(Path(args.evidence).read_text(encoding="utf-8"))
    ok, reason = verify_document(
        doc,
        require_complete_gates=bool(args.require_complete_gates),
        expect_source_sha=args.expect_source_sha,
        expect_image_id=args.expect_image_id,
    )
    print(
        json.dumps(
            {
                "ok": ok,
                "reason": reason,
                "source_sha": doc.get("source_sha"),
                "image_id": doc.get("image_id"),
                "gates": doc.get("gates"),
            },
            indent=2,
        )
    )
    return 0 if ok else 1


def cmd_attach_matrix(args: argparse.Namespace) -> int:
    doc = json.loads(Path(args.evidence).read_text(encoding="utf-8"))
    matrix = json.loads(Path(args.ci_matrix).read_text(encoding="utf-8"))
    out = attach_ci_matrix(doc, matrix)
    dest = Path(args.out or args.evidence)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    (dest.with_suffix(dest.suffix + ".sha256") if dest.suffix else dest.parent / SHA_NAME).write_text(
        f"{out['signature_sha256']}  {dest.name}\n", encoding="utf-8"
    )
    ok, reason = verify_document(out)
    print(json.dumps({"path": str(dest), "ok": ok, "reason": reason, "gates": out.get("gates")}, indent=2))
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_a = sub.add_parser("assemble", help="Assemble+sign evidence from remount evidence dir")
    p_a.add_argument("--evidence-dir", required=True)
    p_a.add_argument("--source-sha")
    p_a.add_argument("--ci-matrix", help="Optional JSON with CI gate booleans")
    p_a.set_defaults(func=cmd_assemble)

    p_v = sub.add_parser("verify", help="Verify signature + bind invariants")
    p_v.add_argument("--evidence", required=True)
    p_v.add_argument("--expect-source-sha")
    p_v.add_argument("--expect-image-id")
    p_v.add_argument(
        "--require-complete-gates",
        action="store_true",
        help="Reject incomplete Final PASS matrix (Extended/security/prod-equiv/…)",
    )
    p_v.set_defaults(func=cmd_verify)

    p_m = sub.add_parser(
        "attach-ci-matrix",
        help="Re-sign evidence with CI matrix (write externally; never tip_sha chore)",
    )
    p_m.add_argument("--evidence", required=True)
    p_m.add_argument("--ci-matrix", required=True)
    p_m.add_argument("--out", help="Output path (default: overwrite --evidence)")
    p_m.set_defaults(func=cmd_attach_matrix)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
