"""Verify operator-issued release approval; never mint approval in CI."""
from __future__ import annotations

import hashlib
import re
import time

from trusted_release_provenance import verify_ed25519_signature

_HEX64 = re.compile(r"[0-9a-f]{64}")


def verify_operator_approval(
    approval: dict, *, provenance: dict, acceptance: dict,
    operator_keys: set[str], target: str,
) -> tuple[bool, str]:
    if not isinstance(approval, dict) or approval.get("kind") != "operator_release_approval_v1":
        return False, "approval_kind_invalid"
    if not operator_keys or approval.get("public_key_ed25519") not in operator_keys:
        return False, "operator_key_untrusted"
    if approval.get("public_key_ed25519") in {
        provenance.get("public_key_ed25519"), acceptance.get("public_key_ed25519")
    }:
        return False, "operator_key_not_independent"
    ok, reason = verify_ed25519_signature(approval)
    if not ok:
        return False, reason
    if approval.get("scope") != "software_install_only" or approval.get("target") != target:
        return False, "approval_scope_mismatch"
    for field in ("source_sha", "git_tree_sha", "image_id"):
        if approval.get(field) != provenance.get(field):
            return False, "approval_release_mismatch"
    for field, doc in (("provenance_sha256", provenance), ("acceptance_sha256", acceptance)):
        digest = doc.get("content_sha256")
        if not isinstance(digest, str) or not _HEX64.fullmatch(digest) or approval.get(field) != digest:
            return False, "approval_evidence_mismatch"
    issued, expires = approval.get("issued_at"), approval.get("expires_at")
    now = int(time.time())
    if type(issued) is not int or type(expires) is not int or not issued <= now < expires or expires - issued > 3600:
        return False, "approval_expired_or_invalid"
    nonce = approval.get("nonce")
    if not isinstance(nonce, str) or not _HEX64.fullmatch(nonce):
        return False, "approval_nonce_invalid"
    return True, hashlib.sha256((approval["public_key_ed25519"] + ":" + nonce).encode("ascii")).hexdigest()
