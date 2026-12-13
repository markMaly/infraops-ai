"""V2.38.1 package-remount agent entrypoint.

Importing this module must never bind HTTP or start workers. All side-effecting
startup runs only under ``python -m resolver.bootstrap.agent_main`` / ``__main__``.

This path prefers proper ``resolver.*`` packages over flattened ``app.py`` globals.
Exact ``f98a2ed9`` remains frozen until operator-approved rebuild; remount images
ship only after operator sign-off.
"""
from __future__ import annotations

import os
import sys


def _refuse_physical_writes() -> None:
    if (os.environ.get("INFRAOPS_ALLOW_PHYSICAL_WRITES") or "0").strip() in ("1", "true", "TRUE"):
        # Remount default is fail-closed; production override requires explicit operator path.
        if (os.environ.get("INFRAOPS_OPERATING_MODE") or "").strip().lower() != "live_authorized":
            raise SystemExit("physical_writes_refused_without_live_authorized_mode")


def build_container():
    """Composition root — typed wiring, no globals() resolution."""
    from resolver.bootstrap.wiring import bootstrap_application

    return bootstrap_application(environ=os.environ)


def run_http() -> None:
    """Start the management HTTP server (main only).

    Remount images may still embed a generated Handler via ``INFRAOPS_AGENT_HANDLER_MODULE``
    for transitional deploys. Prefer package handlers when available.
    """
    _refuse_physical_writes()
    bind = (os.environ.get("JARVIS_HTTP_BIND") or "127.0.0.1").strip() or "127.0.0.1"
    port = int(os.environ.get("INFRAOPS_AGENT_HTTP_PORT") or "8090")
    handler_mod = (os.environ.get("INFRAOPS_AGENT_HANDLER_MODULE") or "").strip()
    if not handler_mod:
        # Package-native path: staging-compatible readiness server is not the full
        # production Handler. Operators must set HANDLER_MODULE to the remount
        # adapter module once collision audit renames land.
        raise SystemExit("agent_handler_module_required")
    import importlib
    from http.server import ThreadingHTTPServer

    mod = importlib.import_module(handler_mod)
    handler = getattr(mod, "Handler", None)
    if handler is None:
        raise SystemExit("agent_handler_missing")
    # Workers / reconcile only when explicitly requested by the handler module.
    startup = getattr(mod, "infraops_main_startup", None)
    if callable(startup):
        startup()
    httpd = ThreadingHTTPServer((bind, port), handler)
    print(f"agent_listening {bind}:{port}", flush=True)
    httpd.serve_forever()


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "--check-import-safe":
        build_container()
        print("agent_import_safe_ok", flush=True)
        return 0
    build_container()
    run_http()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
