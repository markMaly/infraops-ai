import tempfile
import unittest
from pathlib import Path
from resolver.predictive_prevention import prevention_projection,prevention_collect,prevention_snapshot,prevention_maintenance_signals
from resolver.preventive_maintenance import maintenance_update,maintenance_snapshot

class PredictivePreventionTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"db"
        self.enrollment={"dns":{"device":"dns1","metrics":["memory_pressure"]}}
        self.now=20000
    def samples(self,now,recent=95,older=40):
        return [(t,t,older if t<now-600 else recent) for t in range(int(now)-1800,int(now)+1,30)]
    def collect(self,now,recent=95,older=40):
        prevention_collect(self.db,self.enrollment,now,lambda *a:self.samples(now,recent,older))
    def test_sustained_and_rising(self):
        self.assertEqual(prevention_projection("memory_pressure",self.samples(self.now),self.now)["status"],"sustained_pressure")
        self.assertEqual(prevention_projection("memory_pressure",self.samples(self.now,85),self.now)["status"],"rising_pressure")
    def test_stale_data(self):
        points=[(t,t-90,v) for t,_,v in self.samples(self.now)]
        self.assertEqual(prevention_projection("memory_pressure",points,self.now)["status"],"unknown")
    def test_two_separated_samples_create_backlog(self):
        self.collect(self.now)
        self.assertEqual(prevention_maintenance_signals(self.db,self.now),[])
        self.collect(self.now+300)
        signals=prevention_maintenance_signals(self.db,self.now+300)
        self.assertEqual(len(signals),1)
        maintenance_update(self.db,signals,self.now+300)
        self.assertEqual(maintenance_snapshot(self.db,self.now+300)[0]["state"],"open")
    def test_duplicate_scrape_not_counted(self):
        self.collect(self.now)
        prevention_collect(self.db,self.enrollment,self.now+30,lambda *a:self.samples(self.now))
        self.assertEqual(prevention_snapshot(self.db,self.now+30)[0]["confirmations"],1)
    def test_missing_data_does_not_clear_and_normal_requires_confirmation(self):
        self.collect(self.now)
        self.collect(self.now+300)
        maintenance_update(self.db,prevention_maintenance_signals(self.db,self.now+300),self.now+300)
        prevention_collect(self.db,self.enrollment,self.now+600,lambda *a:[])
        maintenance_update(self.db,prevention_maintenance_signals(self.db,self.now+600),self.now+600)
        self.assertEqual(maintenance_snapshot(self.db,self.now+600)[0]["state"],"open")
        self.collect(self.now+900,40)
        self.assertEqual(prevention_maintenance_signals(self.db,self.now+900),[])
        self.collect(self.now+1200,40)
        maintenance_update(self.db,prevention_maintenance_signals(self.db,self.now+1200),self.now+1200)
        self.assertEqual(maintenance_snapshot(self.db,self.now+1200)[0]["state"],"cleared_observed")
    def test_stale_risk_no_new_signal(self):
        self.collect(self.now)
        self.collect(self.now+300)
        self.assertEqual(prevention_maintenance_signals(self.db,self.now+1500),[])
