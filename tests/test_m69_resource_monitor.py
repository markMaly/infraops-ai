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

    def test_host_snapshot_and_prometheus(self):
        with tempfile.TemporaryDirectory() as root:
            proc=Path(root)
            (proc/"meminfo").write_text("MemTotal: 16384 kB\nMemAvailable: 8192 kB\nSwapTotal: 1024 kB\nSwapFree: 512 kB\n")
            (proc/"uptime").write_text("100.5 200.0\n")
            (proc/"loadavg").write_text("0.10 0.20 0.30 1/100 42\n")
            result=monitor.sample_host(proc,proc)
            self.assertEqual(result["up"],1)
            self.assertEqual(result["memory_total_bytes"],16384*1024)
            self.assertEqual(result["memory_available_bytes"],8192*1024)
            self.assertEqual(result["swap_free_bytes"],512*1024)
            self.assertEqual(result["uptime_seconds"],100.5)
            self.assertEqual(result["load15"],0.30)
            output=monitor.prometheus(dict(timestamp=100,host=result,containers={},databases={}))
            self.assertIn("infraops_soak_host_up 1",output)
            self.assertIn("infraops_soak_host_memory_available_bytes 8388608",output)

    def test_invalid_host_evidence_fails_closed(self):
        with tempfile.TemporaryDirectory() as root:
            proc=Path(root)
            (proc/"uptime").write_text("100 200")
            (proc/"loadavg").write_text("0 0 0")
            valid="MemTotal: 100 kB\nMemAvailable: 50 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n"
            for value in (valid.replace("50 kB","101 kB"),valid+"MemTotal: 100 kB\n",valid.replace("50 kB","50 MB"),""):
                (proc/"meminfo").write_text(value)
                self.assertEqual(monitor.sample_host(proc,proc),{"up":0})
            (proc/"meminfo").write_text(valid)
            (proc/"loadavg").write_text("nan 0 0")
            self.assertEqual(monitor.sample_host(proc,proc),{"up":0})
            (proc/"loadavg").write_text("0 0 0")
            (proc/"uptime").write_text("-1 0")
            self.assertEqual(monitor.sample_host(proc,proc),{"up":0})
