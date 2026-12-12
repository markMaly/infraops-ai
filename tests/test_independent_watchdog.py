import tempfile
import unittest
import sqlite3
from pathlib import Path
from unittest.mock import Mock
from resolver.independent_watchdog import watchdog_tick,watchdog_config

class WatchdogTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"db"
        self.cfg={"mode":"full","services":{"prometheus":"http://127.0.0.1:9090/-/ready"}}
        self.inspect=Mock(return_value=("a"*64,"exited",False))
        self.probe=Mock(return_value="down")
        self.start=Mock()
        self.now=1000
        self.stop=Mock(return_value=False)
    def tick(self):
        return watchdog_tick(self.db,self.cfg,self.inspect,self.probe,self.start,self.stop,lambda:self.now,lambda _:None)[0]["status"]
    def test_confirm_then_start_and_verify(self):
        self.assertEqual(self.tick(),"awaiting_confirmation")
        self.now+=60
        self.inspect.side_effect=[("a"*64,"exited",False),("a"*64,"exited",False),("a"*64,"running",True)]
        self.probe.side_effect=["down","down","healthy"]
        self.assertEqual(self.tick(),"verified")
        self.start.assert_called_once_with("a"*64)
    def test_observe_only_and_stop(self):
        self.cfg["mode"]="observe"
        self.assertEqual(self.tick(),"observe_only")
        self.cfg["mode"]="full"
        self.stop.return_value=True
        self.now+=60
        self.assertEqual(self.tick(),"observe_only")
        self.start.assert_not_called()
    def test_running_unhealthy_not_restarted(self):
        self.inspect.return_value=("a"*64,"running",True)
        self.assertEqual(self.tick(),"unverified_failure")
        self.start.assert_not_called()
    def test_uncertain_quarantine_after_cooldown(self):
        self.tick()
        self.now+=60
        self.start.side_effect=TimeoutError
        self.assertEqual(self.tick(),"uncertain")
        self.now+=4000
        self.tick()
        self.now+=60
        self.assertEqual(self.tick(),"quarantined_or_cooldown")
        self.start.assert_called_once()
    def test_unknown_probe_never_starts(self):
        self.probe.return_value="unknown"
        self.assertEqual(self.tick(),"unverified_failure")
        self.now+=60
        self.assertEqual(self.tick(),"unverified_failure")
        self.start.assert_not_called()
    def test_invalid_config(self):
        for url in ("http://example.org:9090/-/ready","http://127.0.0.1:9090/other","http://127.0.0.1/-/ready"):
            with self.assertRaises(ValueError):
                watchdog_config({"mode":"full","services":{"prometheus":url}})


    def test_identity_change_before_start_blocks(self):
        self.tick()
        self.now+=60
        self.inspect.side_effect=[("a"*64,"exited",False),("b"*64,"exited",False)]
        self.assertEqual(self.tick(),"blocked")
        self.start.assert_not_called()
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT status FROM watchdog_attempts").fetchone(),("blocked",))

    def test_stop_after_durable_claim_blocks(self):
        self.tick()
        self.now+=60
        self.stop.side_effect=[False,False,True]
        self.assertEqual(self.tick(),"blocked")
        self.start.assert_not_called()

    def test_start_without_application_health_is_quarantined(self):
        self.tick()
        self.now+=60
        self.inspect.side_effect=[("a"*64,"exited",False)]*2+[("a"*64,"running",True)]*6
        self.assertEqual(self.tick(),"verification_unknown")
        self.start.assert_called_once()
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT status FROM watchdog_attempts").fetchone(),("verification_unknown",))

    def test_healthy_endpoint_with_stopped_container_is_conflict(self):
        self.probe.return_value="healthy"
        self.assertEqual(self.tick(),"identity_or_endpoint_conflict")
        self.inspect.return_value=("a"*64,"running",True)
        self.assertEqual(self.tick(),"healthy")
        self.start.assert_not_called()

    def test_observation_gap_and_replacement_reset_confirmation(self):
        self.tick()
        self.now+=181
        self.assertEqual(self.tick(),"awaiting_confirmation")
        self.now+=60
        self.inspect.return_value=("b"*64,"exited",False)
        self.assertEqual(self.tick(),"awaiting_confirmation")
        self.start.assert_not_called()

    def test_failed_preflight_preserves_claim(self):
        self.tick()
        self.now+=60
        self.inspect.side_effect=[("a"*64,"exited",False),OSError("unavailable")]
        self.assertEqual(self.tick(),"unknown")
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT status FROM watchdog_attempts").fetchone(),("claimed",))
        self.start.assert_not_called()


class WatchdogBoundaryTests(unittest.TestCase):
    def test_readiness_probe_classifies_only_refusal_as_down(self):
        import urllib.error
        from unittest.mock import patch,MagicMock
        from resolver import independent_watchdog as w
        opener=MagicMock()
        response=opener.open.return_value.__enter__.return_value
        response.status=200
        with patch.object(w.urllib.request,"build_opener",return_value=opener):
            for service,body,expected in (("grafana",b'{"database":"ok"}',"healthy"),("grafana",b'{"database":"failed"}',"unknown"),("grafana",b'invalid',"unknown"),("prometheus",b"Prometheus Server is Ready.\n","healthy"),("prometheus",b"not ready","unknown"),("prometheus",b"x"*4097,"unknown")):
                response.read.return_value=body
                self.assertEqual(w.watchdog_probe(service,"http://127.0.0.1:9090/-/ready"),expected)
            response.status=503
            self.assertEqual(w.watchdog_probe("prometheus","http://127.0.0.1:9090/-/ready"),"unknown")
            for error,expected in ((urllib.error.URLError(ConnectionRefusedError()),"down"),(urllib.error.URLError(TimeoutError()),"unknown"),(OSError(),"unknown")):
                opener.open.side_effect=error
                self.assertEqual(w.watchdog_probe("prometheus","http://127.0.0.1:9090/-/ready"),expected)
    def test_docker_identity_and_fixed_socket(self):
        from unittest.mock import patch,Mock
        from resolver import independent_watchdog as w
        with patch.object(w.subprocess,"run",return_value=Mock(stdout=b"ok\n")) as run:
            self.assertEqual(w.watchdog_docker("start","a"*64),"ok")
            self.assertEqual(run.call_args.args[0],["/usr/bin/docker","--host","unix:///var/run/docker.sock","start","a"*64])
            run.return_value.stdout=b"x"*4097
            with self.assertRaises(ValueError):
                w.watchdog_docker("inspect")
        with patch.object(w,"watchdog_docker",return_value="a"*64+"|/grafana|exited|false") as docker:
            self.assertEqual(w.watchdog_inspect("grafana"),("a"*64,"exited",False))
            with self.assertRaises(ValueError):
                w.watchdog_inspect("unknown")
            for raw in ("a"*64+"|/other|exited|false","bad|/grafana|exited|false","a"*64+"|/grafana|exited|maybe"):
                docker.return_value=raw
                with self.assertRaises(ValueError):
                    w.watchdog_inspect("grafana")
    def test_private_files_and_local_stop(self):
        import os
        from unittest.mock import patch
        from resolver import independent_watchdog as w
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"file"
            path.touch(mode=0o600)
            w.private_watchdog_file(path)
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                w.private_watchdog_file(path)
            link=Path(d)/"link"
            link.symlink_to(path)
            with self.assertRaises(ValueError):
                w.private_watchdog_file(link)
            with patch.object(w,"STOP",path),patch.object(w,"watchdog_deployment_blocked",return_value=False),patch.dict(os.environ,{"INFRAOPS_EXECUTOR_STOP_FILE":str(path)}):
                self.assertTrue(w.watchdog_stopped())
                path.unlink()
                with patch("resolver.distributed_stop.distributed_stop_active",return_value=False) as remote:
                    self.assertFalse(w.watchdog_stopped())
                    remote.assert_called_once_with("watchdog")
                with patch.dict(os.environ,{"INFRAOPS_EXECUTOR_STOP_FILE":"relative"}):
                    self.assertTrue(w.watchdog_stopped())

    def test_deployment_markers_and_untrusted_state_block_watchdog(self):
        import os
        import stat
        from unittest.mock import patch,Mock
        from resolver import independent_watchdog as w
        state=Path("/var/lib/infraops-deploy/state.json")
        directory=Mock(st_mode=stat.S_IFDIR|0o700,st_uid=0)
        regular=Mock(st_mode=stat.S_IFREG|0o600,st_uid=0,st_nlink=1)
        for marker in (None,".pending",".lock"):
            def lstat(path):
                if path==state:
                    return regular
                if path in state.parents:
                    return directory
                if marker is not None and path==Path(str(state)+marker):
                    return regular
                raise FileNotFoundError(path)
            with patch.object(Path,"lstat",lstat),patch.dict(os.environ,{"INFRAOPS_DEPLOY_STATE_PATH":str(state)}):
                self.assertEqual(w.watchdog_deployment_blocked(),marker is not None)
        with patch.object(w,"watchdog_deployment_blocked",return_value=True),patch("resolver.distributed_stop.distributed_stop_active") as authority:
            self.assertTrue(w.watchdog_stopped())
            authority.assert_not_called()

    def test_unresolved_watchdog_write_blocks_other_monitoring_container(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            cfg={"mode":"full","services":{"grafana":"http://127.0.0.1:3000/api/health"}}
            inspect=Mock(return_value=("a"*64,"exited",False))
            probe=Mock(return_value="down")
            start=Mock()
            watchdog_tick(db,cfg,inspect,probe,start,lambda:False,lambda:1000,lambda _:None)
            with sqlite3.connect(db) as conn:
                conn.execute("INSERT INTO watchdog_attempts(service,container,created,status) VALUES ('prometheus',?,1,'uncertain')",("b"*64,))
            result=watchdog_tick(db,cfg,inspect,probe,start,lambda:False,lambda:1060,lambda _:None)
            self.assertEqual(result[0]["status"],"quarantined_or_cooldown")
            start.assert_not_called()
