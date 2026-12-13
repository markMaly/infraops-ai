#!/usr/bin/env python3
"""Securely initialize or reset the JARVIS administrator password.

Does not print or commit the password. Refuses routine overwrite unless --force.
"""
from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from resolver.admin_browser_auth import (  # noqa: E402
    AuthConfigError,
    AuthDenied,
    admin_initialized,
    initialize_admin_password,
    initialize_from_password_file,
    load_auth_config,
    privileged_password_recovery,
)


def _read_password(args: argparse.Namespace) -> str:
    if args.password_file:
        path = Path(args.password_file)
        text = path.read_text(encoding="utf-8").strip("\n")
        if text.endswith("\r"):
            text = text[:-1]
        if not text:
            raise SystemExit("password file empty")
        return text
    if args.password_env:
        value = os.environ.get(args.password_env, "")
        if not value:
            raise SystemExit(f"environment variable {args.password_env} empty")
        return value
    if not sys.stdin.isatty():
        raise SystemExit("interactive password entry requires a TTY (or use --password-file)")
    first = getpass.getpass("New JARVIS administrator password: ")
    second = getpass.getpass("Confirm password: ")
    if first != second:
        raise SystemExit("passwords do not match")
    return first


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--force",
        action="store_true",
        help="Replace an existing administrator password and revoke sessions",
    )
    parser.add_argument(
        "--from-env-file",
        action="store_true",
        help="Initialize from JARVIS_ADMIN_PASSWORD_FILE when unset (deploy-safe)",
    )
    parser.add_argument("--password-file", help="Read password from a protected file")
    parser.add_argument(
        "--password-env",
        help="Read password from a named environment variable (not recommended)",
    )
    parser.add_argument("--operator", default="cli", help="Operator label for audit")
    parser.add_argument(
        "--show-mfa-uri",
        action="store_true",
        help="Include one-time TOTP provisioning URI in JSON stdout (privileged terminal only)",
    )
    args = parser.parse_args(argv)

    try:
        cfg = load_auth_config()
        if args.from_env_file:
            result = initialize_from_password_file(
                config=cfg, force=args.force, operator=args.operator
            )
            if result is None:
                print(
                    json_ok(
                        {
                            "ok": True,
                            "skipped": True,
                            "reason": "already_initialized",
                            "username": cfg.username,
                        }
                    )
                )
                return 0
            if not args.show_mfa_uri:
                result = {k: v for k, v in result.items() if k != "mfa_provisioning_uri"}
            print(json_ok(result))
            return 0
        if admin_initialized(cfg) and not args.force:
            raise AuthDenied(
                "administrator already initialized; refusing overwrite without --force"
            )
        password = _read_password(args)
        if args.force and admin_initialized(cfg):
            # SEC-03: privileged recovery is explicit (operator label audited).
            result = privileged_password_recovery(
                password, operator=args.operator, config=cfg, identity=None
            )
        else:
            result = initialize_admin_password(
                password, config=cfg, force=args.force, operator=args.operator
            )
        # Never print MFA provisioning URI unless explicitly requested.
        if not args.show_mfa_uri:
            result = {k: v for k, v in result.items() if k != "mfa_provisioning_uri"}
        print(json_ok(result))
        return 0
    except (AuthConfigError, AuthDenied) as exc:
        print(json_ok({"ok": False, "error": str(exc)}), file=sys.stderr)
        return 2


def json_ok(payload: dict) -> str:
    import json

    return json.dumps(payload, sort_keys=True)


if __name__ == "__main__":
    raise SystemExit(main())
