#!/usr/bin/env python3
"""InfraOps operator CLI."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        print("usage: infraops credentials <command>")
        return 0
    if argv[0] != "credentials":
        print("unknown command", file=sys.stderr)
        return 2
    from resolver.infrastructure.persistence import integration_management_store as _bind  # noqa: F401
    from resolver.infrastructure.persistence import workspace_store as _workspace_bind  # noqa: F401
    from resolver.presentation.cli.credentials_cli import main as credentials_main
    return credentials_main(argv[1:])


if __name__ == "__main__":
    raise SystemExit(main())
