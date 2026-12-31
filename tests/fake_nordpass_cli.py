#!/usr/bin/env python3
"""Synthetic NordPass CLI for isolated tests. Not a NordPass product."""
import json
import os
import sys
from pathlib import Path


def state():
    path = Path(os.environ["INFRAOPS_NORDPASS_FAKE_STATE"])
    return json.loads(path.read_text(encoding="utf-8"))


def main(argv):
    data = state()
    if argv == ["--version"]:
        print("np 1.1.1-test")
        return 0
    if data.get("cli_missing"):
        print("cli missing", file=sys.stderr)
        return 127
    if argv[:2] == ["whoami", "--format"]:
        if not data.get("signed_in"):
            print("not signed in; run np signin", file=sys.stderr)
            return 2
        if data.get("locked"):
            print("vault locked; run np unlock", file=sys.stderr)
            return 3
        print(json.dumps({"email": data.get("account")}))
        return 0
    if argv[:2] == ["item", "list"]:
        folder = argv[argv.index("--folder") + 1]
        rows = [item for item in data.get("items", []) if item.get("folder") == folder]
        print(json.dumps([{"id": item["id"], "title": item["title"], "type": item["type"], "folder": folder} for item in rows]))
        return 0
    if argv[:2] == ["item", "get"]:
        if not data.get("signed_in"):
            print("session expired; sign in", file=sys.stderr)
            return 2
        if data.get("locked"):
            print("vault locked", file=sys.stderr)
            return 3
        item_id = argv[2]
        match = next((item for item in data.get("items", []) if item["id"] == item_id), None)
        if not match:
            print("item not found", file=sys.stderr)
            return 4
        if "--field" in argv:
            field = argv[argv.index("--field") + 1]
            print(json.dumps({"value": match.get(field) or match.get("password")}))
            return 0
        print(json.dumps({"id": match["id"], "title": match["title"], "type": match["type"], "folder": match.get("folder"), "updated": match.get("updated")}))
        return 0
    print("unsupported", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
