"""V2.38.1 package-native agent entrypoint.

Importing this module must never bind HTTP or start workers. All side-effecting
startup runs only under ``python -m resolver.bootstrap.agent_main`` / ``__main__``.

Default Handler: ``resolver.bootstrap.agent_handler`` (no mandatory
``INFRAOPS_AGENT_HANDLER_MODULE``). Optional env override remains for lab adapters.
Exact ``f98a2ed9`` remains frozen; remount images ship only after operator sign-off.
"""
from __future__ import annotations

import importlib
import os
import sys


DEFAULT_HANDLER_MODULE = "resolver.bootstrap.agent_handler"


def _refuse_physical_writes() -> None:
    if (os.environ.get("INFRAOPS_ALLOW_PHYSICAL_WRITES") or "0").strip() in ("1", "true", "TRUE"):
        if (os.environ.get("INFRAOPS_OPERATING_MODE") or "").strip().lower() != "live_authorized":
            raise SystemExit("physical_writes_refused_without_live_authorized_mode")


def build_container():
    """Composition root — typed wiring, no globals() resolution.

    Wires Phase 2 EDA stack via ``bootstrap_application`` →
    ``bootstrap_production_event_bus`` / ``wire_event_bus_stack`` when a DB
    path is configured (package-native production path, not sandbox-only).
    """
    from resolver.bootstrap.wiring import bootstrap_application

    return bootstrap_application(environ=os.environ)


def _resolve_handler_module():
    override = (os.environ.get("INFRAOPS_AGENT_HANDLER_MODULE") or "").strip()
    name = override or DEFAULT_HANDLER_MODULE
    mod = importlib.import_module(name)
    handler = getattr(mod, "Handler", None)
    if handler is None:
        raise SystemExit("agent_handler_missing")
    return mod, handler


def _secure_agent_database_files() -> None:
    """SQLite sidecars must stay private or readiness and operator config fail closed."""
    raw = (os.environ.get("INFRAOPS_AGENT_DATABASE") or "").strip()
    if not raw.startswith("/"):
        return
    os.umask(0o077)
    for suffix in ("", "-wal", "-shm", "-journal"):
        path = raw + suffix
        try:
            if os.path.isfile(path) and os.stat(path).st_uid == os.geteuid():
                os.chmod(path, 0o600)
        except OSError:
            continue


def run_http() -> None:
    """Start the management HTTP server (main only)."""
    _refuse_physical_writes()
    os.umask(0o077)
    container = build_container()
    # Production EDA path: one observational tick when bus is wired (fail-closed).
    if getattr(container, "event_bus", None) is not None:
        container.event_bus_tick(drain=True, publish=True)
    bind = (os.environ.get("JARVIS_HTTP_BIND") or "127.0.0.1").strip() or "127.0.0.1"
    port = int(os.environ.get("INFRAOPS_AGENT_HTTP_PORT") or "8090")
    from http.server import ThreadingHTTPServer

    from resolver.bootstrap.agent_handler import bind_runtime_container

    bind_runtime_container(container)
    mod, handler = _resolve_handler_module()
    startup = getattr(mod, "infraops_main_startup", None)
    if callable(startup):
        startup()
    _secure_agent_database_files()
    httpd = ThreadingHTTPServer((bind, port), handler)
    print(f"agent_listening {bind}:{port}", flush=True)
    httpd.serve_forever()


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "--check-import-safe":
        container = build_container()
        from resolver.bootstrap.agent_handler import bind_runtime_container

        bind_runtime_container(container)
        # Touch default handler module without listening.
        importlib.import_module(DEFAULT_HANDLER_MODULE)
        # Prove production wiring surface exists (may be unwired without DB).
        stack = getattr(container, "event_bus_stack", None)
        if isinstance(stack, dict) and stack.get("wired"):
            lifecycle = stack.get("lifecycle") or {}
            if lifecycle.get("ok"):
                print("agent_import_safe_ok event_bus_wired lifecycle_ok", flush=True)
            else:
                print("agent_import_safe_ok event_bus_wired", flush=True)
        else:
            print("agent_import_safe_ok", flush=True)
        return 0
    if argv and argv[0] == "--verify-eda-lifecycle":
        # ARCH-002: production entrypoint lifecycle verification (no HTTP listen).
        _refuse_physical_writes()
        container = build_container()
        stack = getattr(container, "event_bus_stack", None)
        from resolver.infrastructure.persistence.event_bus_lifecycle import verify_eda_lifecycle

        result = verify_eda_lifecycle(stack if isinstance(stack, dict) else None)
        if not result.get("ok"):
            print(f"eda_lifecycle_fail {result}", flush=True)
            return 2
        # One observational tick when wired.
        if getattr(container, "event_bus", None) is not None:
            tick = container.event_bus_tick(drain=True, publish=True)
            if tick.get("physical_writes"):
                print("eda_lifecycle_fail physical_writes", flush=True)
                return 2
        print("eda_lifecycle_ok", flush=True)
        return 0
    run_http()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
