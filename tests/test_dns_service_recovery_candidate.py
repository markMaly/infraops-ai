import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from resolver.dns_service_recovery_candidate import execute
from resolver.dns_peer_protection import quarantine


class DnsRecoveryCandidateTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"claims.db"
        self.rows=[dict(role=r,device=r,address=a,name="canary.example.test",expected_a="192.168.7.99")
                   for r,a in (("dns1","192.168.7.36"),("dns2","192.168.7.23"))]
        self.tick=100
        self.calls=0

    def evidence(self, mode):
        self.calls+=1
        after=self.calls>=4
        self.tick=110 if after else 100
        result={"plain":{},"encrypted":{},"services":{}}
        stamp=109 if after and mode!="stale" else 99
        for row in self.rows:
            role=row["role"]
            ident=dict(device=role,address=row["address"])
            healthy=after or role=="dns2"
            if ((mode=="peer_lost" and self.calls==2) or (mode=="late_peer_lost" and self.calls==3)) and role=="dns2":
                healthy=False
            result["plain"][role]=dict(ident,dns_transports={"udp":healthy,"tcp":healthy},
                transport_source_times={"udp":stamp,"tcp":stamp})
            result["services"][role]=dict(ident,process="running" if healthy else "stopped",observed=stamp)
            result["encrypted"][role]=dict(ident,protocols={p:dict(status="healthy",healthy=True,observed=stamp)
                for p in ("doh","dot")} if healthy else {})
        if after and mode=="dot_failed":
            result["encrypted"]["dns1"]["protocols"]["dot"].update(status="certificate_invalid",healthy=False)
        return result

    def run_candidate(self,mode):
        def start(target,dispatch):
            with sqlite3.connect(self.path) as db:
                self.assertEqual(db.execute("SELECT state FROM dns_recovery_attempts").fetchone()[0],"executing")
            self.assertEqual(target["role"],"dns1")
            if mode=="timeout":
                raise TimeoutError()
            return True
        action=Mock(side_effect=start)
        result=execute(self.path,"dns1","a"*64,self.rows,observe=lambda:self.evidence(mode),
                       admit=lambda *_:True,start=action,clock=lambda:self.tick)
        return result,action

    def test_verified_but_reserved(self):
        result,action=self.run_candidate("healthy")
        self.assertEqual(result,"verified_reserved")
        action.assert_called_once()
        with sqlite3.connect(self.path) as db:
            self.assertTrue(quarantine(db))
            self.assertEqual(db.execute("SELECT state FROM dns_recovery_attempts").fetchone()[0],result)

    def test_peer_loss_prevents_start(self):
        result,action=self.run_candidate("peer_lost")
        self.assertEqual(result,"blocked_reserved")
        action.assert_not_called()
        with sqlite3.connect(self.path) as db:
            self.assertTrue(quarantine(db))

    def test_timeout_preserves_reservation_and_prevents_replay(self):
        result,action=self.run_candidate("timeout")
        self.assertEqual(result,"uncertain")
        action.assert_called_once()
        with sqlite3.connect(self.path) as db:
            self.assertEqual(db.execute("SELECT state FROM dns_recovery_reservation").fetchone()[0],"uncertain")
        self.calls=0
        result,action=self.run_candidate("healthy")
        self.assertEqual(result,"blocked")
        action.assert_not_called()

    def test_old_post_recovery_samples(self):
        result,action=self.run_candidate("stale")
        self.assertEqual(result,"uncertain")
        action.assert_called_once()

    def test_partial_encrypted_failure(self):
        result,action=self.run_candidate("dot_failed")
        self.assertEqual(result,"uncertain")
        action.assert_called_once()

    def test_peer_loss_after_execution_marker_prevents_start(self):
        result,action=self.run_candidate("late_peer_lost")
        self.assertEqual(result,"uncertain")
        action.assert_not_called()
        with sqlite3.connect(self.path) as db:
            self.assertEqual(db.execute("SELECT state FROM dns_recovery_reservation").fetchone()[0],"uncertain")
            self.assertEqual(db.execute("SELECT state FROM dns_recovery_attempts").fetchone()[0],"executing")
