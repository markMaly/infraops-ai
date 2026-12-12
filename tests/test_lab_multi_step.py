import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from resolver.lab_multi_step import execute_lab_dns_then_app, reconcile_lab_multi_step
from resolver.lab_rollback_adapters import LabSystemdTransport


class LabMultiStepTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "lab.sqlite"
        self.db.touch()
        self.dispatch = "b" * 64
        self.env = patch.dict(os.environ, {"INFRAOPS_STAGING": "1"})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.stop = patch("resolver.lab_multi_step.unified_executor_stop_active", return_value=False)
        self.stop.start()
        self.addCleanup(self.stop.stop)

    def test_successful_dns_then_app(self):
        app = LabSystemdTransport()
        result = execute_lab_dns_then_app(
            database=self.db,
            dispatch=self.dispatch,
            dns_peer_healthy=lambda: True,
            app_transport=app,
            stop=lambda: False,
        )
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["writes"], 1)
        self.assertEqual(result["mutation_outcome"], "VERIFIED")
        self.assertEqual(app.read()["ActiveState"], "active")

    def test_dns_peer_loss_blocks_write(self):
        app = LabSystemdTransport()
        result = execute_lab_dns_then_app(
            database=self.db,
            dispatch=self.dispatch,
            dns_peer_healthy=lambda: False,
            app_transport=app,
            stop=lambda: False,
        )
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["writes"], 0)
        self.assertEqual(app.read()["ActiveState"], "inactive")

    def test_interrupt_before_write_reconciles(self):
        app = LabSystemdTransport()
        result = execute_lab_dns_then_app(
            database=self.db,
            dispatch=self.dispatch,
            dns_peer_healthy=lambda: True,
            app_transport=app,
            interrupt_after="dns_peer_verify",
            stop=lambda: False,
        )
        self.assertEqual(result["status"], "interrupted")
        self.assertEqual(result["writes"], 0)
        recon = reconcile_lab_multi_step(self.db, self.dispatch, app_transport=app)
        self.assertEqual(recon["status"], "resume_candidate")

    def test_interrupt_after_marker_quarantines(self):
        app = LabSystemdTransport()
        result = execute_lab_dns_then_app(
            database=self.db,
            dispatch=self.dispatch,
            dns_peer_healthy=lambda: True,
            app_transport=app,
            interrupt_after="app_start_marker",
            stop=lambda: False,
        )
        self.assertEqual(result["status"], "interrupted")
        recon = reconcile_lab_multi_step(self.db, self.dispatch)
        self.assertEqual(recon["status"], "quarantined")
        self.assertFalse(recon["replay"])

    def test_replay_blocked(self):
        app = LabSystemdTransport()
        execute_lab_dns_then_app(
            database=self.db,
            dispatch=self.dispatch,
            dns_peer_healthy=lambda: True,
            app_transport=app,
            stop=lambda: False,
        )
        again = execute_lab_dns_then_app(
            database=self.db,
            dispatch=self.dispatch,
            dns_peer_healthy=lambda: True,
            app_transport=LabSystemdTransport(),
            stop=lambda: False,
        )
        self.assertEqual(again["status"], "replay_blocked")
