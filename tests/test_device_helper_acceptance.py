import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock,patch

def load(name):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).resolve().parents[1]/"scripts"/(name+".py"))
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

installer=load("install_device_helpers")
storage=load("qnap_storage_health")
plex=load("qnap_plex_recovery")
host=load("device_write_helper")

class DeploymentAcceptance(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.dest=self.root/"bin"
        self.state=self.root/"state"
        self.dest.mkdir()
        self.state.mkdir()
        self.files={"infraops-device-write":b"print('v1')\n"}
    def install(self,commit="a"*40,files=None):
        return installer.install(self.dest,self.state,commit,self.files if files is None else files,validate=lambda *args:None)
    def test_signed_candidate_verification_precedes_read(self):
        git=Mock(side_effect=RuntimeError("signature rejected"))
        with self.assertRaises(RuntimeError):
            installer.candidates(self.root,"a"*40,self.root/"signers","linux",git_run=git)
        git.assert_called_once()
        self.assertIn("verify-commit",git.call_args.args)
    def test_install_update_idempotency_and_ledger_preservation(self):
        ledger=self.state/"writes.sqlite"
        ledger.write_bytes(b"existing ledger")
        self.assertEqual(self.install(),"installed")
        self.assertEqual(self.install(),"unchanged")
        self.assertEqual(self.install("b"*40,{"infraops-device-write":b"print('v2')\n"}),"installed")
        self.assertEqual(ledger.read_bytes(),b"existing ledger")
        self.assertEqual((self.dest/"infraops-device-write").read_bytes(),b"print('v2')\n")
        self.assertFalse((self.state/"helpers.pending").exists())
    def test_drift_blocks_before_marker(self):
        self.install()
        (self.dest/"infraops-device-write").write_bytes(b"modified")
        with self.assertRaises(ValueError):
            self.install("b"*40)
        self.assertFalse((self.state/"helpers.pending").exists())
        self.assertEqual((self.dest/"infraops-device-write").read_bytes(),b"modified")
    def test_interruption_blocks_next_update(self):
        real=installer.atomic
        def fail(path,data,mode):
            if path.parent==self.dest:
                raise OSError("simulated power loss")
            real(path,data,mode)
        with patch.object(installer,"atomic",side_effect=fail):
            with self.assertRaises(OSError):
                self.install()
        self.assertTrue((self.state/"helpers.pending").exists())
        with self.assertRaises(ValueError):
            self.install()

class QnapAcceptance(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"writes.sqlite"
        self.storage_policy={"zpool":"/sbin/zpool","smartctl":"/sbin/smartctl","pools":["tank"],"disks":{"serial1":"/dev/sda"}}
        self.plex_policy={"package_script":"/share/ZFS/.qpkg/PlexMediaServer/start.sh","storage_probe":"/usr/local/sbin/infraops-qnap-storage-health","pools":["tank"],"disks":["serial1"]}
        self.pool="tank ONLINE 20"
        self.serial="serial1"
        self.smart=True
        self.running=False
        self.starts=0
    def run_command(self,argv):
        if argv[0]=="/sbin/zpool":
            return self.pool
        if argv[0]=="/sbin/smartctl":
            return json.dumps({"serial_number":self.serial,"smart_status":{"passed":self.smart}})
        if argv[0]==self.plex_policy["storage_probe"]:
            return json.dumps(storage.collect(self.storage_policy,self.run_command,now=lambda:100))
        if argv[0]==self.plex_policy["package_script"]:
            if argv[1]=="status":
                return "running" if self.running else "stopped"
            self.assertEqual(argv[1],"start")
            self.starts+=1
            self.running=True
            return ""
        self.fail("Unexpected command")
    def recovery(self,action):
        return plex.recovery(self.plex_policy,action,"plex",runner=self.run_command,now=lambda:100)
    def test_fenced_plex_start_and_no_replay(self):
        def run(argv):
            self.assertEqual(argv[0],host.MAINTENANCE_HELPERS["plex"])
            return self.recovery(argv[1])
        policy={"plex":{"plex":["apply"]}}
        args=(self.db,policy,"plex","plex","apply",1,"a"*64,"ready")
        self.assertEqual(host.execute(*args,run=run),"applied")
        self.assertEqual(host.execute(*args,run=run),"duplicate")
        self.assertEqual(self.recovery("status"),"healthy")
        self.assertEqual(self.starts,1)
    def test_degraded_full_or_wrong_disk_blocks_start(self):
        for pool,serial,smart in (("tank DEGRADED 20","serial1",True),("tank ONLINE 85","serial1",True),("tank ONLINE 20","wrong",True),("tank ONLINE 20","serial1",False)):
            self.pool,self.serial,self.smart=pool,serial,smart
            self.assertEqual(self.recovery("apply"),"blocked")
        self.assertEqual(self.starts,0)
    def test_unknown_pool_and_duplicate_inventory_fail(self):
        for pool in ("other ONLINE 20","tank ONLINE 20\ntank ONLINE 20"):
            self.pool=pool
            with self.assertRaises(ValueError):
                self.recovery("apply")
        self.assertEqual(self.starts,0)
    def test_storage_changes_between_preflight_and_apply(self):
        calls=0
        def run(argv):
            nonlocal calls
            if argv[0]==self.plex_policy["storage_probe"]:
                calls+=1
                if calls==2:
                    self.smart=False
            return self.run_command(argv)
        self.assertEqual(plex.recovery(self.plex_policy,"apply","plex",runner=run,now=lambda:100),"blocked")
        self.assertEqual(self.starts,0)


    def test_stop_during_final_observation_prevents_host_write(self):
        import sqlite3
        stopped=False
        reads=0
        def run(argv):
            nonlocal stopped,reads
            self.assertEqual(argv[1],"status")
            reads+=1
            if reads==2:
                stopped=True
            return "ready"
        args=(self.db,{"plex":{"plex":["apply"]}},"plex","plex","apply",1,"a"*64,"ready")
        self.assertEqual(host.execute(*args,run=run,stop=lambda:stopped),"blocked")
        self.assertEqual(reads,2)
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT status FROM host_writes").fetchone(),("blocked",))
