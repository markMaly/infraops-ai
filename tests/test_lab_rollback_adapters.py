import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from resolver.lab_rollback_adapters import (
    LabConfigTransport,
    LabDockerTransport,
    LabSystemdTransport,
    execute_lab_config_apply_and_rollback,
    execute_lab_docker_start_and_rollback,
    execute_lab_systemd_start_and_rollback,
)


class LabRollbackAdapterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "lab.sqlite"
        self.db.touch()
        self.dispatch = "a" * 64
        self.env = patch.dict(os.environ, {"INFRAOPS_STAGING": "1"})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.stop = patch("resolver.lab_rollback_adapters.unified_executor_stop_active", return_value=False)
        self.stop.start()
        self.addCleanup(self.stop.stop)

    def test_systemd_start_and_rollback(self):
        transport = LabSystemdTransport()
        result = execute_lab_systemd_start_and_rollback(
            database=self.db, dispatch=self.dispatch, transport=transport
        )
        self.assertEqual(result["status"], "rolled_back")
        self.assertEqual(transport.read()["ActiveState"], "inactive")

    def test_docker_start_and_rollback(self):
        transport = LabDockerTransport()
        result = execute_lab_docker_start_and_rollback(
            database=self.db, dispatch=self.dispatch, transport=transport
        )
        self.assertEqual(result["status"], "rolled_back")
        self.assertEqual(transport.read()["State"], "exited")

    def test_config_apply_and_rollback(self):
        transport = LabConfigTransport()
        result = execute_lab_config_apply_and_rollback(
            database=self.db, dispatch=self.dispatch, transport=transport, new_value="on"
        )
        self.assertEqual(result["status"], "rolled_back")
        self.assertEqual(transport.read()["value"], "off")

    def test_independent_modification_blocks_rollback(self):
        transport = LabSystemdTransport()
        transport.start(self.dispatch)
        transport.state["InvocationID"] = "external"
        # After apply path: simulate modification between apply and rollback by
        # running through apply then mutating before stop.
        transport = LabSystemdTransport()

        def mutate_then_read():
            state = LabSystemdTransport.read(transport)
            if state.get("started_by") == self.dispatch and state.get("ActiveState") == "active":
                transport.state["started_by"] = "other"
            return dict(transport.state)

        # Direct API: start then mutate ownership before rollback helper check.
        transport.start(self.dispatch)
        transport.state["started_by"] = "intruder"
        self.assertFalse(transport.stop_if_started_by(self.dispatch))

    def test_requires_staging(self):
        with patch.dict(os.environ, {"INFRAOPS_STAGING": "0"}, clear=False):
            with self.assertRaises(PermissionError):
                execute_lab_systemd_start_and_rollback(
                    database=self.db,
                    dispatch=self.dispatch,
                    transport=LabSystemdTransport(),
                )
