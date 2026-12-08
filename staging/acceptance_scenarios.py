#!/usr/bin/env python3
"""Functional staging acceptance scenarios against lab transports.

These invoke real InfraOps modules with INFRAOPS_STAGING=1. External side
effects use injected transports only.
"""
from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ.setdefault("INFRAOPS_STAGING", "1")


def run_scenarios():
    from resolver.lab_multi_step import execute_lab_dns_then_app, reconcile_lab_multi_step
    from resolver.lab_rollback_adapters import (
        LabSystemdTransport,
        execute_lab_systemd_start_and_rollback,
    )
    from resolver.recovery_authority import require_write_authority, write_path_call_graph
    from unittest.mock import patch

    failures = []
    with tempfile.TemporaryDirectory() as root:
        db = Path(root) / "staging.sqlite"
        db.touch()
        dispatch = "e" * 64

        # Scenario A-ish: authority inventory is reachable.
        graph = write_path_call_graph()
        if graph.get("boundary") != "resolver.recovery_authority.require_write_authority":
            failures.append("authority_call_graph")

        # Scenario D: DNS peer loss -> zero writes.
        app = LabSystemdTransport()
        lost = execute_lab_dns_then_app(
            database=db,
            dispatch=dispatch,
            dns_peer_healthy=lambda: False,
            app_transport=app,
            stop=lambda: False,
        )
        if lost.get("writes") != 0 or app.read()["ActiveState"] != "inactive":
            failures.append("dns_peer_loss")

        # Scenario E: Emergency Stop before write.
        stop_dispatch = "f" * 64
        stopped = execute_lab_dns_then_app(
            database=db,
            dispatch=stop_dispatch,
            dns_peer_healthy=lambda: True,
            app_transport=LabSystemdTransport(),
            stop=lambda: True,
        )
        if stopped.get("status") != "blocked":
            failures.append("emergency_stop")

        # Scenario F: rollback.
        with patch("resolver.lab_rollback_adapters.unified_executor_stop_active", return_value=False):
            rb = execute_lab_systemd_start_and_rollback(
                database=db,
                dispatch="1" * 64,
                transport=LabSystemdTransport(),
            )
        if rb.get("status") != "rolled_back":
            failures.append("rollback")

        # Scenario G/H: multi-step interrupt + reconcile no replay.
        mid = "2" * 64
        interrupted = execute_lab_dns_then_app(
            database=db,
            dispatch=mid,
            dns_peer_healthy=lambda: True,
            app_transport=LabSystemdTransport(),
            interrupt_after="app_start_marker",
            stop=lambda: False,
        )
        recon = reconcile_lab_multi_step(db, mid)
        if interrupted.get("status") != "interrupted" or recon.get("replay") is not False:
            failures.append("crash_reconcile")

        # Successful multi-step after peer healthy.
        ok = execute_lab_dns_then_app(
            database=db,
            dispatch="3" * 64,
            dns_peer_healthy=lambda: True,
            app_transport=LabSystemdTransport(),
            stop=lambda: False,
        )
        if ok.get("status") != "completed":
            failures.append("multi_step_success")

    return failures


def main():
    failures = run_scenarios()
    if failures:
        print("FAIL", ",".join(failures))
        return 1
    print("PASS staging acceptance scenarios", time.time())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
