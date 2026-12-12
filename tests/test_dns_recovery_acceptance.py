import copy
import sqlite3
import tempfile
import unittest
from pathlib import Path
from resolver.dns_configuration_review import FIELDS,field_digest
from resolver.dns_service_recovery_candidate import execute
from resolver.dns_recovery_acceptance import assess
from resolver.dns_peer_protection import quarantine


class AcceptanceTests(unittest.TestCase):
    def run_flow(self,role,mode):
        with tempfile.TemporaryDirectory() as root:
            path=Path(root)/"dns.db"
            rows=[dict(role=r,device=r,address=a,name="internal.example.test",expected_a="192.168.7.99")
                  for r,a in (("dns1","192.168.7.36"),("dns2","192.168.7.23"))]
            baseline={r["role"]:dict(device=r["device"],address=r["address"],
                      digests={k:field_digest(k) for k in FIELDS}) for r in rows}
            tick=[100]
            actions=[]
            dispatch="a"*64
            def snapshot(stamp,after=False,canary=None):
                out={"plain":{},"encrypted":{},"services":{}}
                for r in rows:
                    name=r["role"]
                    ident=dict(device=name,address=r["address"])
                    healthy=after or name!=role
                    out["plain"][name]=dict(ident,dns_transports={"udp":healthy,"tcp":healthy},
                        transport_source_times={"udp":stamp,"tcp":stamp})
                    out["services"][name]=dict(ident,process="running" if healthy else "stopped",observed=stamp)
                    out["encrypted"][name]=dict(ident,protocols={p:dict(status="healthy",healthy=True,observed=stamp)
                        for p in ("doh","dot")} if healthy else {})
                if canary is not None:
                    out["canary"]=canary
                return out
            def observe():
                return snapshot(tick[0]-1,bool(actions))
            def start(target,key):
                self.assertEqual(target["role"],role)
                actions.append(key)
                if mode=="crash":
                    raise SystemExit(1)
                tick[0]=110
                return True
            def collect(targets,started):
                samples=[]
                external=copy.deepcopy(rows)
                for r in external:
                    r.update(name="external.example.test",expected_a="203.0.113.1")
                for t in (115,125,135):
                    config=copy.deepcopy(baseline)
                    for c in config.values():
                        c["observed"]=t-1
                    samples.append(dict(observed=t,configuration=config,
                        internal=snapshot(t-1,True,copy.deepcopy(rows)),
                        external=snapshot(t-1,True,copy.deepcopy(external))))
                tick[0]=136
                return samples
            def run():
                return execute(path,role,dispatch,rows,observe=observe,admit=lambda *_:True,
                    start=start,clock=lambda:tick[0],baseline=baseline,collect_verification=collect)
            if mode=="crash":
                with self.assertRaises(SystemExit):
                    run()
            else:
                self.assertEqual(run(),"verified_reserved")
            with sqlite3.connect(path) as db:
                report=assess(db,role,dispatch)
                self.assertTrue(quarantine(db))
                self.assertFalse(report["production_authorized"])
                self.assertFalse(report["release_authorized"])
                self.assertFalse(report["replay_authorized"])
                self.assertEqual(report["decision"],"NO_GO")
                self.assertEqual(report["evidence"],"INTERRUPTED_OR_AMBIGUOUS" if mode=="crash" else "CONSISTENT_UNAUTHENTICATED")
                if mode!="crash":
                    db.execute("UPDATE dns_recovery_verification SET token=token+1")
                    self.assertEqual(assess(db,role,dispatch)["evidence"],"UNVERIFIED")
            self.assertEqual(actions,[dispatch])
            self.assertEqual(run(),"blocked")
            self.assertEqual(actions,[dispatch])

    def test_both_roles(self):
        for role in ("dns1","dns2"):
            with self.subTest(role=role):
                self.run_flow(role,"healthy")

    def test_interrupted_execution(self):
        for role in ("dns1","dns2"):
            with self.subTest(role=role):
                self.run_flow(role,"crash")
