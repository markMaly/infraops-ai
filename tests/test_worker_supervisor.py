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

    def test_stalled_live_worker_is_reported_once_and_never_replaced(self):
        now=[0]
        age=[None]
        stale=Mock()
        restart=Mock()
        with patch("resolver.worker_supervisor.threading.Thread") as thread:
            first,second=Mock(),Mock()
            first.is_alive.return_value=True
            thread.side_effect=[first,second]
            supervisor=WorkerSupervisor({"incident":lambda:None},restart,lambda:now[0],heartbeat=lambda _:age[0],limits={"incident":600},on_stale=stale)
            supervisor.tick()
            now[0]=599
            supervisor.tick()
            stale.assert_not_called()
            now[0]=601
            supervisor.tick()
            supervisor.tick()
            stale.assert_called_once_with("incident")
            self.assertEqual(thread.call_count,1)
            restart.assert_not_called()
            self.assertEqual(supervisor.snapshot()["incident"]["status"],"stalled_or_unobservable")
            age[0]=1
            supervisor.tick()
            self.assertEqual(supervisor.snapshot()["incident"]["status"],"responsive")
            age[0]=700
            supervisor.tick()
            self.assertEqual(stale.call_count,2)
            first.is_alive.return_value=False
            supervisor.tick()
            self.assertEqual(thread.call_count,2)
            restart.assert_called_once_with("incident")
    def test_heartbeat_reader_failure_is_observable(self):
        now=[0]
        with patch("resolver.worker_supervisor.threading.Thread") as thread:
            thread.return_value.is_alive.return_value=True
            supervisor=WorkerSupervisor({"jira":lambda:None},clock=lambda:now[0],heartbeat=Mock(side_effect=RuntimeError),limits={"jira":60})
            supervisor.tick()
            now[0]=61
            supervisor.tick()
            self.assertEqual(supervisor.snapshot()["jira"]["status"],"stalled_or_unobservable")
            self.assertEqual(thread.call_count,1)


    def test_invalid_and_previous_worker_heartbeat_ages(self):
        now=[100]
        age=[0]
        with patch("resolver.worker_supervisor.threading.Thread") as thread:
            first,second=Mock(),Mock()
            first.is_alive.return_value=True
            second.is_alive.return_value=True
            thread.side_effect=[first,second]
            supervisor=WorkerSupervisor({"incident":lambda:None},clock=lambda:now[0],heartbeat=lambda _:age[0],limits={"incident":60})
            supervisor.tick()
            now[0]=170
            for invalid in (float("nan"),float("inf"),True,"1",-1):
                age[0]=invalid
                supervisor.tick()
                self.assertEqual(supervisor.snapshot()["incident"]["status"],"stalled_or_unobservable")
                self.assertIsNone(supervisor.snapshot()["incident"]["heartbeat_age_seconds"])
            first.is_alive.return_value=False
            supervisor.tick()
            now[0]=180
            age[0]=20
            supervisor.tick()
            self.assertEqual(supervisor.snapshot()["incident"]["status"],"starting")
            now[0]=231
            age[0]=70
            supervisor.tick()
            self.assertEqual(supervisor.snapshot()["incident"]["status"],"stalled_or_unobservable")
            age[0]=1
            supervisor.tick()
            self.assertEqual(supervisor.snapshot()["incident"]["status"],"responsive")
            self.assertEqual(thread.call_count,2)

    def test_invalid_limits(self):
        for limit in (0,-1,float("nan"),float("inf"),True):
            with self.assertRaises(ValueError):
                WorkerSupervisor({"incident":lambda:None},limits={"incident":limit})


    def test_concurrent_ticks_never_replace_live_worker(self):
        import threading
        from concurrent.futures import ThreadPoolExecutor
        entered=threading.Event()
        release=threading.Event()
        starts=[]
        now=[0]
        def target():
            starts.append(threading.get_ident())
            entered.set()
            release.wait(5)
        supervisor=WorkerSupervisor({"incident":target},clock=lambda:now[0],heartbeat=lambda _:None,limits={"incident":60})
        try:
            with ThreadPoolExecutor(max_workers=8) as pool:
                list(pool.map(lambda _:supervisor.tick(),range(32)))
            self.assertTrue(entered.wait(2))
            now[0]=61
            with ThreadPoolExecutor(max_workers=8) as pool:
                list(pool.map(lambda _:supervisor.tick(),range(32)))
            self.assertEqual(len(starts),1)
            self.assertEqual(supervisor.snapshot()["incident"]["status"],"stalled_or_unobservable")
        finally:
            release.set()
            if "incident" in supervisor.threads:
                supervisor.threads["incident"].join(2)

    def test_restart_reconciliation_failure_prevents_replacement(self):
        now=[0]
        restart=Mock(side_effect=RuntimeError("database unavailable"))
        with patch("resolver.worker_supervisor.threading.Thread") as thread:
            first,second=Mock(),Mock()
            first.is_alive.return_value=False
            thread.side_effect=[first,second]
            supervisor=WorkerSupervisor({"incident":lambda:None},restart,lambda:now[0])
            supervisor.tick()
            now[0]=61
            with self.assertRaises(RuntimeError):
                supervisor.tick()
            self.assertIs(supervisor.threads["incident"],first)
            self.assertEqual(thread.call_count,1)
            restart.side_effect=None
            supervisor.tick()
            self.assertIs(supervisor.threads["incident"],second)
            second.start.assert_called_once()

    def test_snapshot_is_independent_of_internal_health(self):
        with patch("resolver.worker_supervisor.threading.Thread"):
            supervisor=WorkerSupervisor({"incident":lambda:None})
            supervisor.tick()
            snapshot=supervisor.snapshot()
            snapshot["incident"]["status"]="tampered"
            self.assertEqual(supervisor.snapshot()["incident"]["status"],"starting")


    def test_failed_reconciliation_does_not_starve_other_workers(self):
        now=[0]
        def restart(name):
            if name=="incident":
                raise RuntimeError("reconciliation unavailable")
        with patch("resolver.worker_supervisor.threading.Thread") as thread:
            first,second,third=Mock(),Mock(),Mock()
            first.is_alive.return_value=False
            second.is_alive.return_value=False
            thread.side_effect=[first,second,third]
            supervisor=WorkerSupervisor({"incident":lambda:None,"jira":lambda:None},restart,lambda:now[0])
            supervisor.tick()
            now[0]=61
            with self.assertRaises(RuntimeError):
                supervisor.tick()
            self.assertIs(supervisor.threads["incident"],first)
            self.assertIs(supervisor.threads["jira"],third)
            self.assertEqual(supervisor.snapshot()["incident"]["status"],"supervisor_error")
            third.start.assert_called_once()

    def test_failed_thread_start_does_not_create_phantom_worker(self):
        with patch("resolver.worker_supervisor.threading.Thread") as thread:
            first,second=Mock(),Mock()
            first.start.side_effect=RuntimeError("thread unavailable")
            thread.side_effect=[first,second]
            supervisor=WorkerSupervisor({"incident":lambda:None},clock=lambda:100)
            with self.assertRaises(RuntimeError):
                supervisor.tick()
            self.assertNotIn("incident",supervisor.threads)
            self.assertNotIn("incident",supervisor.last_start)
            supervisor.tick()
            self.assertIs(supervisor.threads["incident"],second)
            second.start.assert_called_once()

    def test_stuck_restart_does_not_block_health_snapshot(self):
        import threading
        from concurrent.futures import ThreadPoolExecutor
        now=[0]
        entered=threading.Event()
        release=threading.Event()
        def reconcile(name):
            entered.set()
            release.wait(5)
        supervisor=WorkerSupervisor({"incident":lambda:None},reconcile,lambda:now[0])
        supervisor.tick()
        supervisor.threads["incident"].join(2)
        now[0]=61
        with ThreadPoolExecutor(max_workers=2) as pool:
            tick=pool.submit(supervisor.tick)
            try:
                self.assertTrue(entered.wait(2))
                snapshot=pool.submit(supervisor.snapshot).result(timeout=1)
                self.assertEqual(snapshot["incident"]["status"],"supervisor_unobservable")
            finally:
                release.set()
            tick.result(timeout=2)
            supervisor.threads["incident"].join(2)
