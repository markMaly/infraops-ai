import json
from pathlib import Path
import tempfile
import unittest
from scripts import m69_resource_monitor as monitor


class ResourceMonitorTests(unittest.TestCase):
    def test_sizes(self):
        self.assertEqual(monitor.size("2 MiB"), 2097152)
        self.assertEqual(monitor.size("2 kB"), 2000)
        with self.assertRaises(ValueError):
            monitor.size("unknown")

    def test_database_and_missing_wal(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "history.db"
            self.assertEqual(monitor.sample_database(path), {"up":0})
            path.write_bytes(b"abc")
            result = monitor.sample_database(path)
            self.assertEqual(result["up"], 1)
            self.assertEqual(result["bytes"], 3)
            self.assertEqual(result["wal_bytes"], 0)
            wal = Path(str(path)+"-wal")
            wal.write_bytes(b"12345")
            self.assertEqual(monitor.sample_database(path)["wal_bytes"], 5)
            wal.unlink()
            wal.symlink_to(path)
            self.assertEqual(monitor.sample_database(path), {"up":0})

    def test_container_identity_and_failure(self):
        with tempfile.TemporaryDirectory() as root:
            proc = Path(root)
            pid = proc / "123"
            pid.mkdir()
            (pid / "status").write_text("VmRSS: 100 kB\nThreads: 4\n")
            (pid / "fd").mkdir()
            (pid / "fd" / "0").touch()
            def run(args):
                if args[0]=="inspect":
                    return "a"*64+" 123 0"
                return json.dumps({"CPUPerc":"12.5%","MemUsage":"2 MiB / 4 MiB","PIDs":"5"})
            result=monitor.sample_container("agent",run,proc)
            self.assertEqual(result["up"],1)
            self.assertEqual(result["main_threads"],4)
            self.assertEqual(result["main_fds"],1)
            self.assertEqual(result["memory_bytes"],2097152)
            calls=[]
            def changed(args):
                if args[0]=="inspect":
                    calls.append(1)
                    return "a"*64+" 123 "+str(len(calls))
                return run(args)
            self.assertEqual(monitor.sample_container("agent",changed,proc),{"up":0})
            def broken(args):
                raise OSError("unavailable")
            self.assertEqual(monitor.sample_container("agent",broken,proc),{"up":0})

    def test_prometheus_unavailable(self):
        report={"timestamp":1,"containers":{"agent":{"up":0}},"databases":{}}
        result=monitor.prometheus(report)
        self.assertIn('infraops_soak_containers_up{container="agent"} 0',result)
        self.assertNotIn("memory_bytes",result)
