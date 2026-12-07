"""Regression: ambiguous host writes fence all cooperating resource kinds."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from scripts.device_write_helper import execute

class HostQuarantineTests(unittest.TestCase):
    def test_lost_service_response_blocks_different_docker_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            db=Path(tmp)/"writes.sqlite"
            ident="d"*64
            policy={"systemd":{"dns.service":["start"]},"docker":{ident:["start"]}}
            def runner(argv):
                if argv[0].endswith("systemctl") and argv[1]=="show":
                    return "ActiveState=inactive\nInvocationID="+"0"*32
                raise TimeoutError("ambiguous response")
            with self.assertRaises(TimeoutError):
                execute(db,policy,"systemd","dns.service","start",1,"a"*64,"inactive:"+"0"*32,run=runner)
            later=Mock()
            self.assertEqual(execute(db,policy,"docker",ident,"start",2,"b"*64,ident+":exited",run=later),"blocked")
            later.assert_not_called()
    def test_verified_service_does_not_quarantine_other_resource(self):
        with tempfile.TemporaryDirectory() as tmp:
            db=Path(tmp)/"writes.sqlite"
            policy={"systemd":{"dns.service":["start"],"other.service":["start"]}}
            state={}
            def runner(argv):
                unit=argv[-1]
                if argv[1]=="show":
                    return ("ActiveState=active\nInvocationID="+"1"*32) if state.get(unit) else ("ActiveState=inactive\nInvocationID="+"0"*32)
                state[unit]=True
                return ""
            for i,unit in enumerate(policy["systemd"],1):
                self.assertEqual(execute(db,policy,"systemd",unit,"start",i,str(i)*64,"inactive:"+"0"*32,run=runner),"applied")
