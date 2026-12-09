#!/usr/bin/env python3
"""Trusted production release authorization bound to an exact candidate SHA.

A green CI build alone never authorizes deployment. An operator-authored private
authorization file must name the exact commit. Physical recovery writes remain
a separate acceptance gate.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import stat
import time
from pathlib import Path

SHA = re.compile(r"^[0-9a-f]{40}$")
SCOPES = frozenset({"software_install_only", "observe_only", "denied"})
# Authorizations older than this are rejected for software install (P1 hardening).
MAX_AUTHORIZATION_AGE_SECONDS = 7 * 24 * 3600


def _private_file(path: Path) -> None:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("authorization_not_regular_file")
    if os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o077):
        raise ValueError("authorization_not_private")


def load_authorization(path: Path) -> dict:
    path = Path(path)
    if not path.is_absolute():
        raise ValueError("authorization_path_must_be_absolute")
    _private_file(path)
    raw = path.read_bytes()
    if not raw or len(raw) > 65536:
        raise ValueError("authorization_invalid_size")
    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, dict) or payload.get("schema") != 1:
        raise ValueError("authorization_invalid_schema")
    commit = payload.get("authorized_commit")
    if not isinstance(commit, str) or not SHA.fullmatch(commit):
        raise ValueError("authorization_invalid_commit")
    scope = payload.get("scope")
    if scope not in SCOPES:
        raise ValueError("authorization_invalid_scope")
    if payload.get("physical_writes") is not False:
        raise ValueError("authorization_physical_writes_must_be_false")
    if not isinstance(payload.get("authorized_by"), str) or not 1 <= len(payload["authorized_by"]) <= 128:
        raise ValueError("authorization_invalid_operator")
    stamp = payload.get("authorized_at")
    if type(stamp) not in (int, float) or stamp <= 0:
        raise ValueError("authorization_invalid_timestamp")
    return payload


def verify_candidate_authorized(path: Path, candidate: str, *, now: float | None = None) -> dict:
    if not isinstance(candidate, str) or not SHA.fullmatch(candidate):
        raise ValueError("candidate_sha_required")
    auth = load_authorization(path)
    if auth["authorized_commit"] != candidate:
        return {
            "authorized": False,
            "reason": "commit_mismatch",
            "authorized_commit": auth["authorized_commit"],
            "candidate": candidate,
            "scope": auth["scope"],
            "physical_writes": False,
        }
    if auth["scope"] != "software_install_only":
        return {
            "authorized": False,
            "reason": "scope_denied" if auth["scope"] == "denied" else "scope_not_software_install",
            "candidate": candidate,
            "scope": auth["scope"],
            "physical_writes": False,
        }
    stamp = float(auth["authorized_at"])
    clock = time.time() if now is None else float(now)
    if clock + 60 < stamp:
        return {
            "authorized": False,
            "reason": "authorization_timestamp_in_future",
            "candidate": candidate,
            "scope": auth["scope"],
            "physical_writes": False,
        }
    if clock - stamp > MAX_AUTHORIZATION_AGE_SECONDS:
        return {
            "authorized": False,
            "reason": "authorization_expired",
            "candidate": candidate,
            "scope": auth["scope"],
            "physical_writes": False,
            "age_seconds": clock - stamp,
        }
    return {
        "authorized": True,
        "reason": "ok",
        "candidate": candidate,
        "scope": "software_install_only",
        "physical_writes": False,
        "authorized_by": auth["authorized_by"],
        "authorized_at": auth["authorized_at"],
    }


def write_authorization(
    path: Path,
    *,
    commit: str,
    operator: str,
    scope: str = "software_install_only",
    force: bool = False,
) -> dict:
    if not SHA.fullmatch(commit):
        raise ValueError("commit_sha_required")
    if scope not in SCOPES:
        raise ValueError("invalid_scope")
    if not isinstance(operator, str) or not 1 <= len(operator) <= 128:
        raise ValueError("operator_required")
    path = Path(path)
    if not path.is_absolute():
        raise ValueError("authorization_path_must_be_absolute")
    if path.exists() and not force:
        raise ValueError("authorization_exists")
    payload = {
        "schema": 1,
        "authorized_commit": commit,
        "authorized_by": operator,
        "authorized_at": time.time(),
        "scope": scope,
        "physical_writes": False,
        "note": "Authorizes software installation only; never physical recovery writes.",
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    data = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
    _private_file(path)
    return payload


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    verify = sub.add_parser("verify")
    verify.add_argument("--path", type=Path, required=True)
    verify.add_argument("--candidate", required=True)
    write = sub.add_parser("write")
    write.add_argument("--path", type=Path, required=True)
    write.add_argument("--commit", required=True)
    write.add_argument("--operator", required=True)
    write.add_argument("--scope", default="software_install_only", choices=sorted(SCOPES))
    write.add_argument("--force", action="store_true")
    args = parser.parse_args()
    if args.cmd == "verify":
        result = verify_candidate_authorized(args.path, args.candidate)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result.get("authorized") is True else 1
    payload = write_authorization(
        args.path,
        commit=args.commit,
        operator=args.operator,
        scope=args.scope,
        force=args.force,
    )
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
