import importlib.util
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock,patch
from resolver import production_device_adapters as adapter

spec=importlib.util.spec_from_file_location("device_write_helper",Path(__file__).resolve().parents[1]/"scripts/device_write_helper.py")
helper=importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)

class ProductionHostFlows(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"writes.sqlite"
        self.unit="dns.service"
        self.old="a"*32
        self.new="b"*32
        self.state="failed:"+self.old
        self.policy={"systemd":{self.unit:["start","restart"]}}
        self.calls=[]
    def run_command(self,argv):
        if argv[1]=="show":
            state,invocation=self.state.split(":")
            return "ActiveState="+state+"\nInvocationID="+invocation
        self.calls.append(argv)
        self.state="active:"+self.new
        return ""
    def execute(self,token=1,dispatch="a"*64,expected=None,run=None,stop=lambda:False):
        return helper.execute(self.db,self.policy,"systemd",self.unit,"start",token,dispatch,expected or "failed:"+self.old,run=run or self.run_command,stop=stop)
    def test_completed_and_duplicate_after_restart(self):
        self.assertEqual(self.execute(),"applied")
        self.assertEqual(self.execute(),"duplicate")
        self.assertEqual(self.execute(2),"identity_conflict")
        self.state="failed:"+self.old
        self.assertEqual(self.execute(1,"b"*64),"blocked")
        self.assertEqual(len(self.calls),1)
    def test_lost_response_quarantines_even_new_token(self):
        def lost(argv):
            result=self.run_command(argv)
            if argv[1]!="show":
                raise TimeoutError("lost response")
            return result
        with self.assertRaises(TimeoutError):
            self.execute(run=lost)
        self.state="failed:"+self.old
        self.assertEqual(self.execute(2,"b"*64),"blocked")
        self.assertEqual(self.execute(),"duplicate")
        self.assertEqual(len(self.calls),1)
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT status FROM host_writes").fetchone(),("applying",))
    def test_state_conflict_and_stop_never_write(self):
        self.state="active:"+self.new
        self.assertEqual(self.execute(),"blocked")
        self.state="failed:"+self.old
        self.assertEqual(self.execute(stop=lambda:True),"blocked")
        self.assertEqual(self.calls,[])
    def test_stop_after_durable_claim(self):
        def stop():
            if not self.db.exists():
                return False
            with sqlite3.connect(self.db) as db:
                return bool(db.execute("SELECT 1 FROM host_writes").fetchone())
        self.assertEqual(self.execute(stop=stop),"blocked")
        self.assertEqual(self.calls,[])
    def test_service_transport_to_real_helper_logic(self):
        config={"device_fencing":"host-helper-v1"}
        def ssh(cfg,command):
            self.assertEqual(cfg,config)
            prefix,kind,target,action,token,dispatch,expected=command.split()[2:]
            self.assertEqual(prefix,"/usr/local/sbin/infraops-device-write")
            result=helper.execute(self.db,self.policy,kind,target,action,int(token),dispatch,expected,run=self.run_command)
            return (0 if result=="applied" else 1,result)
        with patch.object(adapter,"production_dispatch_token",return_value=9),patch("resolver.recovery_authority.authorize_transport_write",return_value={"allowed":True,"reason":"ok"}),patch("resolver.executor_guard.unified_executor_stop_active",return_value=False):
            self.assertTrue(adapter.production_service_write(config,"dns1",self.unit,"start","a"*64,{"ActiveState":"failed","InvocationID":self.old},ssh))
            self.assertFalse(adapter.production_service_write(config,"dns1",self.unit,"start","a"*64,{"ActiveState":"failed","InvocationID":self.old},ssh))
        self.assertEqual(len(self.calls),1)
    def test_unenrolled_service_never_calls_ssh(self):
        ssh=Mock()
        self.assertFalse(adapter.production_service_write({},"dns1",self.unit,"start","a"*64,{"ActiveState":"failed","InvocationID":self.old},ssh))
        ssh.assert_not_called()
    def test_docker_fixed_identity_and_no_replay(self):
        ident="c"*64
        policy={"docker":{ident:["start"]}}
        calls=[]
        def run(argv):
            if argv[1]=="inspect":
                return ident+(":running" if calls else ":exited")
            calls.append(argv)
            return ""
        self.assertEqual(helper.execute(self.db,policy,"docker",ident,"start",1,"a"*64,ident+":exited",run=run),"applied")
        self.assertEqual(helper.execute(self.db,policy,"docker",ident,"start",1,"a"*64,ident+":exited",run=run),"duplicate")
        self.assertEqual(calls,[["/usr/bin/docker","start","--",ident]])


    def test_all_maintenance_transports_and_duplicate_protection(self):
        for i,kind in enumerate(("plex","fibaro","wan","certificate"),1):
            with self.subTest(kind=kind):
                resource="test-resource"
                executable=helper.MAINTENANCE_HELPERS[kind]
                policy={kind:{resource:["apply"]}}
                calls=[]
                def run(argv):
                    self.assertEqual(argv[0],executable)
                    self.assertEqual(argv[2],resource)
                    if argv[1]=="status":
                        return "ready"
                    calls.append(argv)
                    return "applied"
                def ssh(config,command):
                    prefix,k,t,a,token,d,e=command.split()[2:]
                    self.assertEqual(prefix,"/usr/local/sbin/infraops-device-write")
                    result=helper.execute(self.db,policy,k,t,a,int(token),d,e,run=run)
                    return (0 if result=="applied" else 1,result)
                config={"device_fencing":"host-helper-v1"}
                dispatch=format(i,"064x")
                with patch.object(adapter,"production_dispatch_token",return_value=i),patch("resolver.recovery_authority.authorize_transport_write",return_value={"allowed":True,"reason":"ok"}),patch("resolver.executor_guard.unified_executor_stop_active",return_value=False):
                    self.assertTrue(adapter.production_maintenance_write(config,"host",kind,resource,dispatch,ssh))
                    self.assertFalse(adapter.production_maintenance_write(config,"host",kind,resource,dispatch,ssh))
                self.assertEqual(calls,[[executable,"apply",resource]])

    def test_maintenance_unconfirmed_result_quarantines(self):
        resource="test"
        policy={"plex":{resource:["apply"]}}
        run=Mock(side_effect=["ready","ready","unknown"])
        self.assertEqual(helper.execute(self.db,policy,"plex",resource,"apply",1,"a"*64,"ready",run=run),"uncertain")
        self.assertEqual(helper.execute(self.db,policy,"plex",resource,"apply",2,"b"*64,"ready",run=run),"blocked")
        self.assertEqual(run.call_count,3)

    def test_maintenance_unenrolled_or_invalid_never_executes(self):
        ssh=Mock()
        self.assertFalse(adapter.production_maintenance_write({},"host","plex","test","a"*64,ssh))
        self.assertFalse(adapter.production_maintenance_write({"device_fencing":"host-helper-v1"},"host","wan","-option","a"*64,ssh))
        ssh.assert_not_called()


    def test_docker_cli_success_without_running_state_quarantines(self):
        ident="c"*64
        policy={"docker":{ident:["start"]}}
        run=Mock(side_effect=[ident+":exited",ident+":exited","",ident+":exited"])
        args=(self.db,policy,"docker",ident,"start")
        self.assertEqual(helper.execute(*args,1,"a"*64,ident+":exited",run=run),"uncertain")
        self.assertEqual(helper.execute(*args,2,"b"*64,ident+":exited",run=run),"blocked")
        self.assertEqual(run.call_count,4)
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT status FROM host_writes").fetchone(),("applying",))

    def test_systemd_same_invocation_after_start_quarantines(self):
        def run(argv):
            if argv[1]=="show":
                state,invocation=self.state.split(":")
                return "ActiveState="+state+"\nInvocationID="+invocation
            self.calls.append(argv)
            self.state="active:"+self.old
            return ""
        self.assertEqual(self.execute(run=run),"uncertain")
        self.assertEqual(self.execute(2,"b"*64,run=run),"blocked")
        self.assertEqual(len(self.calls),1)
