import tempfile
import unittest
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from resolver.distributed_incidents import coordinate_incidents,distributed_incidents_collect,distributed_incidents_snapshot,cross_site_coordination_claim

class CascadeChaosTests(unittest.TestCase):
    def setUp(self):
        self.specs=[dict(incident_id="a",site_id="bernolakovo",resource_id="dns",scope="global",depends_on=["wan"]),dict(incident_id="b",site_id="malachov",resource_id="dns",scope="global",depends_on=["wan"]),dict(incident_id="c",site_id="malachov",resource_id="ap",scope="local",depends_on=["wan"])]
        self.cause=dict(dependency="wan",verified=True,observed=100)
    def test_stale_ambiguous_and_local_causes(self):
        for causes in ([dict(self.cause,observed=1)],[self.cause,self.cause],[dict(self.cause,verified=False)]):
            self.assertEqual(coordinate_incidents(self.specs,{"shared_causes":causes},now=200)["groups"],[])
        result=coordinate_incidents(self.specs,{"shared_causes":[self.cause]},now=100)
        self.assertEqual(len(result["groups"][0]["incidents"]),2)
        self.assertEqual(len(result["local_incidents"]),1)
    def test_collector_outage_and_expiry(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            distributed_incidents_collect(db,self.specs,{"shared_causes":[self.cause]},now=100)
            self.assertEqual(distributed_incidents_snapshot(db,221)["groups"],[])
            distributed_incidents_collect(db,self.specs,None,now=101)
            self.assertEqual(distributed_incidents_snapshot(db,101)["status"],"unavailable")
    def test_concurrent_claims_only_one_owner(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            with ThreadPoolExecutor(max_workers=8) as pool:
                results=list(pool.map(lambda i:cross_site_coordination_claim(db,"wan","owner"+str(i),1,now=100),range(16)))
            self.assertEqual(sum(r is not None for r in results),1)
