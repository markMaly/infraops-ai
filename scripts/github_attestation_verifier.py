"""Verify actual release archive bytes using GitHub CLI/Sigstore.

Run only from a trusted verifier host with operator-pinned workflow SHA and
a trusted gh installation. No caller-supplied verification result is accepted.
"""
from __future__ import annotations

import hashlib
import re
import subprocess
from pathlib import Path

REPOSITORY = "markMaly/infraops-ai"
WORKFLOW = REPOSITORY + "/.github/workflows/resolver-tests.yml"
_HEX40 = re.compile(r"[0-9a-f]{40}")
_HEX64 = re.compile(r"[0-9a-f]{64}")


def verify_archive_attestation(
    archive: Path, *, expected_sha256: str, source_sha: str,
    trusted_workflow_sha: str, gh_binary: Path,
) -> tuple[bool, str]:
    if not all(isinstance(s, str) and _HEX40.fullmatch(s)
               for s in (source_sha, trusted_workflow_sha)):
        return False, "attestation_sha_invalid"
    if not isinstance(expected_sha256, str) or not _HEX64.fullmatch(expected_sha256):
        return False, "archive_digest_invalid"
    archive = Path(archive)
    gh_binary = Path(gh_binary)
    if not gh_binary.is_absolute() or not gh_binary.is_file():
        return False, "trusted_gh_unavailable"
    if not archive.is_absolute() or not archive.is_file() or archive.is_symlink():
        return False, "archive_unavailable"
    try:
        def digest():
            h = hashlib.sha256()
            with archive.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    h.update(chunk)
            return h.hexdigest()
        if digest() != expected_sha256:
            return False, "archive_digest_mismatch"
        result = subprocess.run(
            [str(gh_binary), "attestation", "verify", str(archive),
             "--repo", REPOSITORY, "--signer-workflow", WORKFLOW,
             "--signer-digest", trusted_workflow_sha,
             "--source-digest", source_sha,
             "--source-ref", "refs/heads/main",
             "--hostname", "github.com",
             "--cert-oidc-issuer", "https://token.actions.githubusercontent.com",
             "--predicate-type", "https://slsa.dev/provenance/v1",
             "--deny-self-hosted-runners"],
            capture_output=True, timeout=120, check=False,
        )
        if result.returncode != 0:
            return False, "github_attestation_denied"
        if digest() != expected_sha256:
            return False, "archive_changed_during_verification"
    except (OSError, subprocess.SubprocessError):
        return False, "github_attestation_unavailable"
    return True, "github_attestation_verified"
