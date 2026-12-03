import unittest
from unittest.mock import patch,Mock
from resolver.worker_supervisor import WorkerSupervisor

class SupervisorTests(unittest.TestCase):
    def test_dead_only_and_restart_cooldown(self):
        now=[0]
        callback=Mock()
        with patch("resolver.worker_supervisor.threading.Thread") as thread:
            first,second=Mock(),Mock()
            thread.side_effect=[first,second]
            first.is_alive.return_value=True
            supervisor=WorkerSupervisor({"incident":lambda:None},callback,lambda:now[0])
            supervisor.tick()
            now[0]=100
            supervisor.tick()
            self.assertEqual(thread.call_count,1)
            first.is_alive.return_value=False
            now[0]=20
            supervisor.tick()
            self.assertEqual(thread.call_count,1)
            now[0]=120
            supervisor.tick()
            self.assertEqual(thread.call_count,2)
            callback.assert_called_once_with("incident")
