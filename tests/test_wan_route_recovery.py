import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch,Mock
from resolver.routeros_wan_route_read import wan_route_command,wan_route_parse
import resolver.routeros_wan_route_read as read
from resolver.wan_route_recovery import wan_route_diagnosis,scheduler_progress,wan_route_bindings

class WanRouteTests(unittest.TestCase):
    def setUp(self):
        self.spec={"table":"main","primary_comment":"STARLINK","backup_comment":"5G","scheduler":"multiwan"}
        self.binding={"instance":"core","device":"core","profile":"default","client_probe":"lan-internet"}
        self.state={"status":"observed","device":"core","profile":"default",**wan_route_parse(b"primary,false,true,1\nbackup,false,false,2\nscheduler,false,12\n")}
        self.wan={"status":"primary_path_failed_backup_observed_healthy"}
    def test_fixed_read_only_command(self):
        cmd=wan_route_command("core",self.spec)
        self.assertIn('routing-table="main"',cmd)
        self.assertNotIn("/system script run",cmd)
        self.assertNotIn("/ip route set",cmd)
        with self.assertRaises(ValueError):
            wan_route_command("core",dict(self.spec,table='main"; reboot'))
    def test_strict_parser(self):
        for raw in (b"primary,false,true,1",b"primary,true,true,1\nbackup,false,false,2\nscheduler,false,12",b"primary,false,true,1\nbackup,false,false,999\nscheduler,false,12"):
            with self.assertRaises(ValueError):
                wan_route_parse(raw)
    def test_mismatch_and_backup_observation(self):
        self.assertEqual(wan_route_diagnosis(self.binding,self.wan,self.state,{"status":"unhealthy"})["status"],"suspected_failover_mismatch")
        self.state["primary"]["active"]=False
        self.state["backup"]["active"]=True
        result=wan_route_diagnosis(self.binding,self.wan,self.state,{"status":"healthy"})
        self.assertEqual(result["status"],"backup_route_and_client_health_observed")
        self.assertFalse(result["automatic_write"])
    def test_unknown_management_and_disabled_scheduler(self):
        self.assertEqual(wan_route_diagnosis(self.binding,{"status":"lan_or_management_unverified"},self.state,{"status":"healthy"})["status"],"management_unverified")
        self.state["scheduler"]["disabled"]=True
        self.assertEqual(wan_route_diagnosis(self.binding,self.wan,self.state,{"status":"unhealthy"})["status"],"scheduler_disabled")
    def test_progress_requires_separate_observations(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            self.assertEqual(scheduler_progress(db,self.binding,self.state,100),"unknown")
            self.assertEqual(scheduler_progress(db,self.binding,self.state,160),"not_advanced")
            self.state["scheduler"]["run_count"]=13
            self.assertEqual(scheduler_progress(db,self.binding,self.state,220),"advanced")
    def test_executor_projection(self):
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)/"stdout"
            out.write_bytes(b"primary,false,true,1\nbackup,false,false,2\nscheduler,false,12\n")
            out.chmod(0o600)
            runner=Mock(return_value={"exit_code":0,"timed_out":False,"output":{"stdout":{"path":str(out)}}})
            with patch.object(read,"routeros_cli_config",return_value={"wan_route_profiles":{"default":self.spec}},create=True),patch.object(read,"routeros_cli_identity",return_value={"identity":"core"},create=True),patch.object(read,"routeros_cli_run",runner,create=True):
                result=read.routeros_wan_route_dispatch({"_ui":"routeros_wan_route_read","device":"core","profile":"default"})
                self.assertEqual(result,self.state)
                with self.assertRaises(ValueError):
                    read.routeros_wan_route_dispatch({"_ui":"routeros_wan_route_read","device":"core","profile":"other"})
                runner.assert_called_once()
    def test_binding_validation(self):
        self.assertEqual(wan_route_bindings([self.binding])["core"],self.binding)
        with self.assertRaises(ValueError):
            wan_route_bindings([self.binding,self.binding])
