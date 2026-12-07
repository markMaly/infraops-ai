import unittest
from unittest.mock import Mock, patch

from resolver.worker_supervisor import WorkerSupervisor


class WorkerHeartbeatGraceTests(unittest.TestCase):
    def test_invalid_heartbeat_revokes_responsive_status_during_grace(self):
        now = [100]
        heartbeat = Mock(return_value=0)
        stale = Mock()
        with patch("resolver.worker_supervisor.threading.Thread") as thread:
            thread.return_value.is_alive.return_value = True
            supervisor = WorkerSupervisor(
                {"incident": lambda: None}, clock=lambda: now[0],
                heartbeat=heartbeat, limits={"incident": 60}, on_stale=stale)
            supervisor.tick()
            now[0] = 110
            supervisor.tick()
            self.assertEqual(supervisor.snapshot()["incident"]["status"], "responsive")
            for invalid in (None, float("nan"), -1, 100, True):
                heartbeat.return_value = invalid
                supervisor.tick()
                self.assertEqual(supervisor.snapshot()["incident"]["status"], "starting")
                self.assertIsNone(supervisor.snapshot()["incident"]["heartbeat_age_seconds"])
                heartbeat.return_value = 0
                supervisor.tick()
                self.assertEqual(supervisor.snapshot()["incident"]["status"], "responsive")
            heartbeat.side_effect = OSError("heartbeat unavailable")
            supervisor.tick()
            self.assertEqual(supervisor.snapshot()["incident"]["status"], "starting")
            stale.assert_not_called()
            now[0] = 161
            supervisor.tick()
            self.assertEqual(supervisor.snapshot()["incident"]["status"], "stalled_or_unobservable")
            stale.assert_called_once_with("incident")
            self.assertEqual(thread.call_count, 1)
