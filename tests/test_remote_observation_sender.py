import tempfile
import time
import unittest
from pathlib import Path
from resolver.remote_observation_sender import ObservationQueue
from resolver.remote_site_agent import remote_site_ingest_request,remote_site_agent_snapshot

class SenderTests(unittest.TestCase):
    def test_outage_restart_and_reconnect(self):
        with tempfile.TemporaryDirectory() as d:
            config={"agent_id":"remote","origin":"https://example.invalid","secret":"a"*32}
            path=Path(d)/"queue.db"
            q=ObservationQueue(path,config)
            q.enqueue("health",{"ok":True},time.time()-600)
            def fail(*args):
                raise TimeoutError
            with self.assertRaises(TimeoutError):
                q.flush(fail)
            q=ObservationQueue(path,config)
            target=Path(d)/"receiver.db"
            enrollment=[{"agent_id":"remote","site_id":"malachov","write_authority_enrolled":False}]
            def deliver(c,payload,mac):
                result=remote_site_ingest_request(target,payload,mac,enrollment,{"remote":config["secret"]})
                return {"accepted":True,"applied":result["applied"],"status":result["status"],"agent_id":"remote","authority":"none"}
            self.assertEqual(q.flush(deliver)["delivered"],1)
            self.assertEqual(q.flush(deliver)["status"],"empty")
            event=remote_site_agent_snapshot(target)["agents"][0]["buffered"][0]
            self.assertFalse(event["live_evidence"])
            self.assertTrue(event["held_during_outage"])
    def test_write_and_bad_ack(self):
        with tempfile.TemporaryDirectory() as d:
            q=ObservationQueue(Path(d)/"queue.db",{"agent_id":"remote","origin":"https://example.invalid","secret":"a"*32})
            with self.assertRaises(ValueError):
                q.enqueue("remote_write",{},time.time())
            q.enqueue("health",{},time.time())
            self.assertEqual(q.flush(lambda *a:{"accepted":True,"applied":False})["status"],"unconfirmed")
            self.assertEqual(q.flush(lambda *a:{"accepted":True,"applied":False})["status"],"unconfirmed")
