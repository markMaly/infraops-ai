#!/usr/bin/env python3
"""Independently verify GitHub Actions workflow identity.

Self-asserted GITHUB_* environment values are not a trust root. CI assemble
must bind identity from a GitHub OIDC ID token (JWKS-verified) and confirm the
run via the Actions API. Missing token, JWKS, or API proof fails closed.
"""
from __future__ import annotations

import base64
import json
import os
import time
import urllib.error
import urllib.request
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers

ISSUER = "https://token.actions.githubusercontent.com"
AUDIENCE = "infraops-ai-release-provenance"
JWKS_URL = ISSUER + "/.well-known/jwks"
REPOSITORY = "markMaly/infraops-ai"


def _b64url_decode(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode((text + pad).encode("ascii"))


def _http_json(url: str, *, headers: dict[str, str] | None = None, timeout: int = 20) -> Any:
    req = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def fetch_oidc_token(*, audience: str = AUDIENCE) -> str:
    url = (os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL") or "").strip()
    bearer = (os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN") or "").strip()
    if not url or not bearer:
        raise RuntimeError("github_oidc_request_unavailable")
    sep = "&" if "?" in url else "?"
    payload = _http_json(
        f"{url}{sep}audience={audience}",
        headers={"Authorization": f"bearer {bearer}"},
    )
    token = str((payload or {}).get("value") or "")
    if token.count(".") != 2:
        raise RuntimeError("github_oidc_token_malformed")
    return token


def _rsa_key_from_jwk(jwk: dict[str, Any]):
    n = int.from_bytes(_b64url_decode(str(jwk["n"])), "big")
    e = int.from_bytes(_b64url_decode(str(jwk["e"])), "big")
    return RSAPublicNumbers(e, n).public_key()


def verify_oidc_jwt(
    token: str,
    *,
    audience: str = AUDIENCE,
    jwks: dict[str, Any] | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    try:
        header_b64, payload_b64, sig_b64 = token.split(".")
        header = json.loads(_b64url_decode(header_b64))
        claims = json.loads(_b64url_decode(payload_b64))
        signature = _b64url_decode(sig_b64)
    except Exception as exc:
        raise RuntimeError("github_oidc_token_malformed") from exc
    if header.get("alg") != "RS256":
        raise RuntimeError("github_oidc_alg_untrusted")
    keys = (jwks or _http_json(JWKS_URL)).get("keys") or []
    kid = header.get("kid")
    jwk = next((k for k in keys if isinstance(k, dict) and k.get("kid") == kid), None)
    if jwk is None:
        raise RuntimeError("github_oidc_kid_unknown")
    try:
        _rsa_key_from_jwk(jwk).verify(
            signature,
            f"{header_b64}.{payload_b64}".encode("ascii"),
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
    except (InvalidSignature, ValueError, KeyError) as exc:
        raise RuntimeError("github_oidc_signature_invalid") from exc
    ts = int(now if now is not None else time.time())
    if str(claims.get("iss") or "") != ISSUER:
        raise RuntimeError("github_oidc_issuer_mismatch")
    aud = claims.get("aud")
    audiences = aud if isinstance(aud, list) else [aud]
    if audience not in audiences:
        raise RuntimeError("github_oidc_audience_mismatch")
    exp = claims.get("exp")
    if type(exp) is not int or ts >= exp:
        raise RuntimeError("github_oidc_expired")
    nbf = claims.get("nbf")
    if type(nbf) is int and ts + 60 < nbf:
        raise RuntimeError("github_oidc_not_yet_valid")
    if str(claims.get("repository") or "") != REPOSITORY:
        raise RuntimeError("github_oidc_repository_untrusted")
    return claims


def verify_actions_run(
    *,
    repository: str,
    run_id: str,
    expect_workflow: str | None = None,
    expect_sha: str | None = None,
    token: str | None = None,
) -> tuple[bool, str, dict[str, Any]]:
    auth = (token or os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "").strip()
    if not auth:
        return False, "github_actions_token_unavailable", {}
    if repository != REPOSITORY or not str(run_id).isdigit():
        return False, "github_actions_run_identity_invalid", {}
    url = f"https://api.github.com/repos/{repository}/actions/runs/{run_id}"
    try:
        data = _http_json(
            url,
            headers={
                "Authorization": f"Bearer {auth}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "infraops-ai-provenance",
            },
        )
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, ValueError):
        return False, "github_actions_run_unavailable", {}
    if not isinstance(data, dict):
        return False, "github_actions_run_unavailable", {}
    if str(data.get("id") or "") != str(run_id):
        return False, "github_actions_run_id_mismatch", {}
    repo_full = str(((data.get("repository") or {}).get("full_name")) or "")
    if repo_full and repo_full != repository:
        return False, "github_actions_repository_mismatch", {}
    name = str(data.get("name") or "")
    if expect_workflow and name and name != expect_workflow:
        return False, "github_actions_workflow_mismatch", {}
    # Bind to the independently fetched Actions head SHA (PR head on
    # pull_request). Do not treat OIDC/GITHUB_SHA merge-ref as the source.
    head = str(data.get("head_sha") or "")
    if expect_sha:
        if not head:
            return False, "github_actions_head_sha_missing", data
        if head != expect_sha:
            return False, "github_actions_sha_mismatch", {"head_sha": head}
        event = str(data.get("event") or "")
        if event == "pull_request":
            prs = data.get("pull_requests") or []
            pr_heads = {
                str(((pr or {}).get("head") or {}).get("sha") or "")
                for pr in prs
                if isinstance(pr, dict)
            }
            # Empty pull_requests is allowed only when head_sha already matched.
            if pr_heads and expect_sha not in pr_heads:
                return False, "github_actions_pr_head_mismatch", {"pr_heads": sorted(pr_heads)}
    return True, "ok", data


def bind_ci_workflow_identity(
    env_identity: dict[str, Any],
    *,
    expect_source_sha: str | None = None,
) -> dict[str, Any]:
    """Replace self-asserted CI identity with OIDC + Actions API proof."""
    token = fetch_oidc_token()
    claims = verify_oidc_jwt(token)
    run_id = str(claims.get("run_id") or env_identity.get("run_id") or "")
    workflow = str(claims.get("workflow") or env_identity.get("workflow") or "")
    sha = str(claims.get("sha") or env_identity.get("sha") or "")
    ok, reason, run = verify_actions_run(
        repository=REPOSITORY,
        run_id=run_id,
        expect_workflow=workflow or None,
        expect_sha=expect_source_sha or sha or None,
    )
    if not ok:
        raise RuntimeError(reason)
    bound = dict(env_identity)
    bound.update(
        {
            "repository": REPOSITORY,
            "workflow": workflow or env_identity.get("workflow"),
            "run_id": run_id,
            "run_attempt": str(claims.get("run_attempt") or env_identity.get("run_attempt") or ""),
            "sha": str(run.get("head_sha") or sha or env_identity.get("sha") or ""),
            "actions_head_sha": str(run.get("head_sha") or ""),
            "actions_event": str(run.get("event") or ""),
            "ref": str(claims.get("ref") or env_identity.get("ref") or ""),
            "actor": str(claims.get("actor") or env_identity.get("actor") or ""),
            "job_workflow_ref": claims.get("job_workflow_ref"),
            "oidc_issuer": claims.get("iss"),
            "oidc_subject": claims.get("sub"),
            "oidc_audience": AUDIENCE,
            "independent_binding": "github_oidc+actions_api",
            "actions_run_html_url": run.get("html_url"),
        }
    )
    # Self-asserted env must not diverge from independently verified claims.
    for field, claim_key in (
        ("repository", "repository"),
        ("run_id", "run_id"),
        ("workflow", "workflow"),
    ):
        env_val = str(env_identity.get(field) or "")
        claim_val = str(claims.get(claim_key) or bound.get(field) or "")
        if env_val and claim_val and env_val != claim_val:
            raise RuntimeError(f"github_oidc_env_mismatch:{field}")
    return bound
