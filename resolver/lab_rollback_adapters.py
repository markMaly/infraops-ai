"""Executable lab rollback adapters.

Mutates only injected lab transports under INFRAOPS_STAGING=1. Production
rollback registries remain empty until external acceptance.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from .executor_guard import unified_executor_stop_active
from .recovery_authority import LAB_ROLLBACK_CONTRACTS

SHA256 = re.compile(r"^[a-f0-9]{64}$")
UNIT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,79}\.service$")
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


def _staging_required():
    if os.environ.get("INFRAOPS_STAGING") != "1":
        raise PermissionError("lab_rollback_requires_staging")


def _stop_clear():
    return unified_executor_stop_active() is False


def ensure_journal(database):
    path = Path(database)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(
            """CREATE TABLE IF NOT EXISTS lab_rollback_journal(
                dispatch TEXT PRIMARY KEY,
                target TEXT NOT NULL,
                contract TEXT NOT NULL,
                before_state TEXT NOT NULL,
                after_state TEXT NOT NULL,
                status TEXT NOT NULL,
                observed REAL NOT NULL
            )"""
        )
    return path


def record_journal(database, *, dispatch, target, contract, before_state, after_state, status):
    ensure_journal(database)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute(
            """INSERT OR REPLACE INTO lab_rollback_journal
               VALUES (?,?,?,?,?,?,?)""",
            (
                dispatch,
                target,
                contract,
                json.dumps(before_state, sort_keys=True),
                json.dumps(after_state, sort_keys=True),
                status,
                time.time(),
            ),
        )


class LabSystemdTransport:
    def __init__(self, unit="lab-app.service"):
        if not UNIT.fullmatch(unit):
            raise ValueError("Invalid unit")
        self.unit = unit
        self.state = {"ActiveState": "inactive", "InvocationID": "inv-0", "started_by": None}

    def read(self):
        return dict(self.state)

    def start(self, dispatch):
        if self.state["ActiveState"] == "active":
            return False
        self.state = {
            "ActiveState": "active",
            "InvocationID": f"inv-{dispatch[:8]}",
            "started_by": dispatch,
        }
        return True

    def stop_if_started_by(self, dispatch):
        if self.state.get("started_by") != dispatch:
            return False
        self.state = {"ActiveState": "inactive", "InvocationID": "inv-stop", "started_by": None}
        return True


class LabDockerTransport:
    def __init__(self, name="lab-app"):
        if not NAME.fullmatch(name):
            raise ValueError("Invalid container")
        self.name = name
        self.state = {"Id": "0" * 64, "State": "exited", "started_by": None}

    def read(self):
        return dict(self.state)

    def start(self, dispatch):
        if self.state["State"] == "running":
            return False
        self.state = {"Id": "a" * 64, "State": "running", "started_by": dispatch}
        return True

    def stop_if_started_by(self, dispatch):
        if self.state.get("started_by") != dispatch:
            return False
        self.state = {"Id": "a" * 64, "State": "exited", "started_by": None}
        return True


class LabConfigTransport:
    def __init__(self, property_name="feature_flag", value="off"):
        if not NAME.fullmatch(property_name):
            raise ValueError("Invalid property")
        self.property_name = property_name
        self.value = value
        self.previous = None
        self.changed_by = None

    def read(self):
        return {"property": self.property_name, "value": self.value, "changed_by": self.changed_by}

    def apply(self, dispatch, new_value):
        self.previous = self.value
        self.value = new_value
        self.changed_by = dispatch
        return True

    def rollback(self, dispatch, expected_current):
        if self.value != expected_current or self.changed_by != dispatch:
            return False
        self.value = self.previous
        self.changed_by = None
        self.previous = None
        return True


def _run_start_rollback(*, database, dispatch, transport, contract_key, start, stop_fn, verify_after, verify_restored, read):
    _staging_required()
    if not SHA256.fullmatch(dispatch):
        raise ValueError("Invalid dispatch")
    contract = LAB_ROLLBACK_CONTRACTS[contract_key]
    before = read()
    if not _stop_clear():
        return {"status": "blocked", "reason": "emergency_stop"}
    if not start(dispatch):
        return {"status": "blocked", "reason": "apply_failed"}
    after = read()
    if not verify_after(after, dispatch):
        return {"status": "failed", "reason": "post_state"}
    record_journal(
        database,
        dispatch=dispatch,
        target=contract_key[0],
        contract=f"{contract_key[0]}:{contract_key[1]}",
        before_state=before,
        after_state=after,
        status="applied",
    )
    if read() != after:
        return {"status": "blocked", "reason": "independently_modified"}
    if not _stop_clear():
        return {"status": "blocked", "reason": "emergency_stop_before_rollback"}
    if not stop_fn(dispatch):
        return {"status": "blocked", "reason": "rollback_denied"}
    restored = read()
    if not verify_restored(restored):
        return {"status": "failed", "reason": "rollback_verify"}
    record_journal(
        database,
        dispatch=dispatch,
        target=contract_key[0],
        contract=f"{contract_key[0]}:{contract_key[1]}",
        before_state=after,
        after_state=restored,
        status="rolled_back",
    )
    return {"status": "rolled_back", "contract": dict(contract), "before": before, "restored": restored}


def execute_lab_systemd_start_and_rollback(*, database, dispatch, transport):
    return _run_start_rollback(
        database=database,
        dispatch=dispatch,
        transport=transport,
        contract_key=("lab-systemd-start", "v1"),
        start=transport.start,
        stop_fn=transport.stop_if_started_by,
        verify_after=lambda after, d: after.get("ActiveState") == "active" and after.get("started_by") == d,
        verify_restored=lambda restored: restored.get("ActiveState") == "inactive",
        read=transport.read,
    )


def execute_lab_docker_start_and_rollback(*, database, dispatch, transport):
    return _run_start_rollback(
        database=database,
        dispatch=dispatch,
        transport=transport,
        contract_key=("lab-docker-start", "v1"),
        start=transport.start,
        stop_fn=transport.stop_if_started_by,
        verify_after=lambda after, d: after.get("State") == "running" and after.get("started_by") == d,
        verify_restored=lambda restored: restored.get("State") == "exited",
        read=transport.read,
    )


def execute_lab_config_apply_and_rollback(*, database, dispatch, transport, new_value="on"):
    _staging_required()
    if not SHA256.fullmatch(dispatch):
        raise ValueError("Invalid dispatch")
    before = transport.read()
    if not _stop_clear():
        return {"status": "blocked", "reason": "emergency_stop"}
    if not transport.apply(dispatch, new_value):
        return {"status": "blocked", "reason": "apply_failed"}
    after = transport.read()
    record_journal(
        database,
        dispatch=dispatch,
        target=transport.property_name,
        contract="lab-config-property:v1",
        before_state=before,
        after_state=after,
        status="applied",
    )
    if transport.read().get("changed_by") != dispatch or transport.read().get("value") != new_value:
        return {"status": "blocked", "reason": "independently_modified"}
    if not _stop_clear() or not transport.rollback(dispatch, new_value):
        return {"status": "blocked", "reason": "rollback_denied"}
    restored = transport.read()
    record_journal(
        database,
        dispatch=dispatch,
        target=transport.property_name,
        contract="lab-config-property:v1",
        before_state=after,
        after_state=restored,
        status="rolled_back",
    )
    return {"status": "rolled_back", "before": before, "restored": restored}
