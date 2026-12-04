import unittest
import json
import tempfile
import stat
from pathlib import Path
from unittest.mock import Mock,patch
from types import SimpleNamespace
from resolver import reconciliation_cli as cli

class ReconciliationCLITests(unittest.TestCase):
    def setUp(self):
        self.units={"agent":"agent.service","executor":"executor.service","watchdog":"watchdog.service","watchdog_timer":"watchdog.timer","authority":"authority.service"}
    def runner(self,args,**kwargs):
        unit=args[-1]
        return SimpleNamespace(stdout="Id="+unit+"\nLoadState=masked\nActiveState=inactive\nSubState=dead\nUnitFileState=masked\nMainPID=0\nControlPID=0\nJob=0\nControlGroup=/system.slice/"+unit+"\n")
    def test_requires_all_writers_masked_and_inactive(self):
        runner=Mock(side_effect=self.runner)
        self.assertTrue(cli.units_quiescent(self.units,runner,cgroup_check=lambda **kw:True))
        self.assertEqual(runner.call_count,5)
        for old,new in (("LoadState=masked","LoadState=loaded"),("UnitFileState=masked","UnitFileState=masked-runtime"),("ActiveState=inactive","ActiveState=active"),("SubState=dead","SubState=running"),("MainPID=0","MainPID=123"),("ControlPID=0","ControlPID=123"),("Job=0","Job=42"),("Id=agent.service","Id=other.service")):
            def bad(args,**kwargs):
                r=self.runner(args,**kwargs)
                r.stdout=r.stdout.replace(old,new)
                return r
            with self.subTest(field=old):
                self.assertFalse(cli.units_quiescent(self.units,bad,cgroup_check=lambda **kw:True))
        self.assertFalse(cli.units_quiescent(self.units,Mock(side_effect=TimeoutError)))
    def test_local_stop_requires_marker_and_revoked_allow(self):
        with patch.object(cli,"STOP") as stop,patch.object(cli,"ALLOW") as allow:
            stop.lstat.return_value=SimpleNamespace(st_mode=stat.S_IFREG|0o600,st_uid=0)
            allow.lstat.side_effect=FileNotFoundError
            self.assertTrue(cli.local_stop_confirmed())
            allow.lstat.side_effect=None
            self.assertFalse(cli.local_stop_confirmed())
            allow.lstat.side_effect=PermissionError
            self.assertFalse(cli.local_stop_confirmed())
            stop.lstat.return_value=SimpleNamespace(st_mode=stat.S_IFLNK|0o600,st_uid=0)
            self.assertFalse(cli.local_stop_confirmed())
            stop.lstat.side_effect=FileNotFoundError
            self.assertFalse(cli.local_stop_confirmed())
    def test_enrollment_rejects_incomplete_writer_inventory(self):
        import os
        with tempfile.TemporaryDirectory() as d:
            base=Path(d).resolve()
            p=base/"config.json"
            c={"executor_base":str(base),"agent_database":str(base/"agent.sqlite"),"units":self.units}
            p.write_text(json.dumps(c))
            p.chmod(0o600)
            real=os.fstat
            def owned(fd):
                return SimpleNamespace(st_mode=real(fd).st_mode,st_uid=0)
            with patch("os.fstat",side_effect=owned):
                self.assertEqual(cli.load_enrollment(p),c)
                for bad in (dict(c,units={}),dict(c,units=dict(self.units,agent="other.timer")),dict(c,units=dict(self.units,agent="executor.service")),dict(c,agent_database="relative")):
                    p.write_text(json.dumps(bad))
                    with self.assertRaises(ValueError):
                        cli.load_enrollment(p)
                p.chmod(0o644)
                with self.assertRaises(ValueError):
                    cli.load_enrollment(p)
    def test_cli_denies_noninteractive_or_unprivileged(self):
        with patch("sys.argv",["cli","inventory"]),patch("os.geteuid",return_value=1000):
            with self.assertRaises(ValueError):
                cli.main()
        with patch("sys.argv",["cli","inventory"]),patch("os.geteuid",return_value=0),patch("sys.stdin.isatty",return_value=False):
            with self.assertRaises(ValueError):
                cli.main()


    def test_cgroup_recursive_population_and_missing_property(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            (root/"cgroup.controllers").touch()
            group=root/"system.slice"/"agent.service"
            child=group/"child"
            child.mkdir(parents=True)
            (group/"cgroup.events").write_text("populated 1\nfrozen 0\n")
            self.assertFalse(cli.cgroup_tree_empty(root,"agent.service",""))
            (group/"cgroup.events").write_text("populated 0\nfrozen 0\n")
            self.assertTrue(cli.cgroup_tree_empty(root,"agent.service","/system.slice/agent.service"))
            (group/"cgroup.events").unlink()
            self.assertFalse(cli.cgroup_tree_empty(root,"agent.service",""))
            self.assertFalse(cli.cgroup_tree_empty(root,"agent.service","/other.service"))
            (root/"cgroup.controllers").unlink()
            self.assertFalse(cli.cgroup_tree_empty(root,"agent.service",""))
        self.assertFalse(cli.units_quiescent(self.units,self.runner,cgroup_check=lambda **kw:False))
