"""CLI-first credential management. Secrets are never accepted as command arguments."""
import argparse
import getpass
import json
import os
import sys
from pathlib import Path

from resolver.application.use_cases.credential_manager import (
    credential_manager_add,
    credential_manager_disable,
    credential_manager_list,
    credential_manager_remove,
)
from resolver.application.use_cases.credential_rotation import credential_rotation_activate, credential_rotation_stage, credential_rotation_validate


def _read_secret(secret_file=None):
    if secret_file:
        path = Path(secret_file)
        if not path.is_file():
            raise ValueError("secret_file_missing")
        return path.read_text(encoding="utf-8").rstrip("\n")
    return getpass.getpass("Secret: ")


def _database():
    return os.environ.get("INFRAOPS_AGENT_DATABASE") or os.environ.get("INFRAOPS_DB") or "agent.sqlite"


def build_parser():
    parser = argparse.ArgumentParser(prog="infraops credentials")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list")
    add = sub.add_parser("add")
    add.add_argument("--id", required=True)
    add.add_argument("--name", required=True)
    add.add_argument("--type", required=True)
    add.add_argument("--provider", default="encrypted_local")
    add.add_argument("--secret-file")
    add.add_argument("--secret-ref")
    update = sub.add_parser("update")
    update.add_argument("--id", required=True)
    update.add_argument("--name")
    rotate = sub.add_parser("rotate")
    rotate.add_argument("--id", required=True)
    rotate.add_argument("--secret-file")
    test = sub.add_parser("test")
    test.add_argument("--id", required=True)
    usage = sub.add_parser("usage")
    usage.add_argument("--id", required=True)
    disable = sub.add_parser("disable")
    disable.add_argument("--id", required=True)
    remove = sub.add_parser("remove")
    remove.add_argument("--id", required=True)
    return parser


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if any(item.startswith("--secret=") or item == "--secret" for item in argv):
        print(json.dumps({"error": "plaintext_secret_argument_forbidden"}))
        return 2
    parser = build_parser()
    args = parser.parse_args(argv)
    database = _database()
    actor = os.environ.get("INFRAOPS_CLI_ACTOR") or "cli-admin"
    if args.command == "list":
        print(json.dumps(credential_manager_list(database, actor=actor, role="admin"), default=str))
        return 0
    if args.command == "add":
        secret = None if args.provider in ("environment", "docker_file", "vault") and not args.secret_file else _read_secret(args.secret_file)
        result = credential_manager_add(
            database,
            {"id": args.id, "display_name": args.name, "credential_type": args.type, "secret_provider": args.provider, "secret_ref": args.secret_ref},
            actor=actor,
            role="admin",
            secret=secret,
            source="cli",
        )
        print(json.dumps(result, default=str))
        return 0
    if args.command == "update":
        listing = credential_manager_list(database, actor=actor, role="admin")
        print(json.dumps({"updated": False, "reason": "metadata_update_requires_existing_profile", "profiles": [p["id"] for p in listing["profiles"] if p["id"] == args.id]}, default=str))
        return 0
    if args.command == "rotate":
        secret = _read_secret(args.secret_file)
        staged = credential_rotation_stage(database, args.id, secret, actor=actor, role="admin")
        print(json.dumps({"staged": staged, "activated": False, "reason": "activation_requires_server_validation", "secrets_returned": False}, default=str))
        return 0
    if args.command == "test":
        listing = credential_manager_list(database, actor=actor, role="admin")
        match = next((p for p in listing["profiles"] if p["id"] == args.id), None)
        print(json.dumps({"id": args.id, "found": bool(match), "secrets_returned": False}, default=str))
        return 0 if match else 1
    if args.command == "usage":
        listing = credential_manager_list(database, actor=actor, role="admin")
        match = next((p for p in listing["profiles"] if p["id"] == args.id), None)
        print(json.dumps(match or {"error": "unknown_credential"}, default=str))
        return 0 if match else 1
    if args.command == "disable":
        print(json.dumps(credential_manager_disable(database, args.id, actor=actor, role="admin"), default=str))
        return 0
    if args.command == "remove":
        print(json.dumps(credential_manager_remove(database, args.id, actor=actor, role="admin"), default=str))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
