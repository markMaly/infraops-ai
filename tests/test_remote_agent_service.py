import tempfile
import time
import unittest
from pathlib import Path
from scripts.remote_agent_service import tick
from resolver.remote_observation_sender import ObservationQueue
from resolver.remote_site_agent import remote_site_ingest_request,remote_site_agent_snapshot

class RemoteAgentServiceTests(unittest.TestCase):
    def test_live_and_buffered_delivery(self):
        with tempfile.TemporaryDirectory() as d:
            config={"agent_id":"remote","origin":"https://example.invalid","secret":"a"*32,"targets":[{"id":"switch","address":"192.168.10.2","port":443}],"interval_seconds":60}
            q=ObservationQueue(Path(d)/"queue.db",{k:config[k] for k in ("agent_id","origin","secret")})
            db=Path(d)/"receiver.db"
            enrollment=[{"agent_id":"remote","site_id":"malachov","write_authority_enrolled":False}]
            def fail(*args):
                raise TimeoutError
            self.assertEqual(tick(q,config,request=fail,probe=lambda _:True),"buffered")
            reports=[]
            def deliver(c,payload,mac):
                result=remote_site_ingest_request(db,payload,mac,enrollment,{"remote":config["secret"]})
                reports.append(result)
                return {"accepted":True,"applied":result["applied"],"status":result["status"],"agent_id":"remote","authority":"none"}
            self.assertEqual(tick(q,config,request=deliver,probe=lambda _:True),"delivered")
            self.assertFalse(reports[0]["buffered"][0]["live_evidence"])
            self.assertTrue(reports[-1]["buffered"][0]["live_evidence"])
            self.assertFalse(reports[-1]["buffered"][0]["payload"]["application_health_verified"])
            self.assertEqual(q.flush(deliver)["status"],"empty")
