import tempfile
import unittest
from pathlib import Path
from resolver.predictive_prevention import prevention_trend,prevention_projection,prevention_collect,prevention_snapshot,prevention_maintenance_signals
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
    def confirm(self,now,recent=95,older=40):
        for offset in range(0,2101,300):
            self.collect(now+offset,recent,older)
        return now+2100
    def test_two_separated_samples_create_backlog(self):
        self.collect(self.now)
        for offset in range(300,1801,300):
            self.collect(self.now+offset)
            self.assertEqual(prevention_snapshot(self.db,self.now+offset)[0]["confirmations"],1)
            self.assertEqual(prevention_maintenance_signals(self.db,self.now+offset),[])
        end=self.now+2100
        self.collect(end)
        signals=prevention_maintenance_signals(self.db,end)
        self.assertEqual(len(signals),1)
        maintenance_update(self.db,signals,end)
        self.assertEqual(maintenance_snapshot(self.db,end)[0]["state"],"open")
    def test_duplicate_scrape_not_counted(self):
        self.collect(self.now)
        prevention_collect(self.db,self.enrollment,self.now+30,lambda *a:self.samples(self.now))
        self.assertEqual(prevention_snapshot(self.db,self.now+30)[0]["confirmations"],1)
    def test_missing_data_does_not_clear_and_normal_requires_confirmation(self):
        end=self.confirm(self.now)
        maintenance_update(self.db,prevention_maintenance_signals(self.db,end),end)
        prevention_collect(self.db,self.enrollment,end+300,lambda *a:[])
        maintenance_update(self.db,prevention_maintenance_signals(self.db,end+300),end+300)
        self.assertEqual(maintenance_snapshot(self.db,end+300)[0]["state"],"open")
        self.collect(end+600,40)
        self.assertEqual(prevention_maintenance_signals(self.db,end+600),[])
        normal_end=self.confirm(end+600,40)
        maintenance_update(self.db,prevention_maintenance_signals(self.db,normal_end),normal_end)
        self.assertEqual(maintenance_snapshot(self.db,normal_end)[0]["state"],"cleared_observed")
    def test_stale_risk_no_new_signal(self):
        end=self.confirm(self.now)
        self.assertEqual(prevention_maintenance_signals(self.db,end+1500),[])

    def test_consistent_trend_estimates_threshold(self):
        points=[(t,50+t/60) for t in range(0,1801,30)]
        result=prevention_trend(points,90,10)
        self.assertEqual(result["trend_status"],"consistent_rise")
        self.assertEqual(result["slope_per_minute"],1)
        self.assertEqual(result["threshold_eta_seconds"],660)
    def test_plateau_and_noisy_trend_do_not_forecast(self):
        plateau=[(t,50 if t<600 else 85) for t in range(0,1801,30)]
        self.assertIsNone(prevention_trend(plateau,90,10)["threshold_eta_seconds"])
        noisy=[(t,50+t/60+(-1)**(t//30)*12) for t in range(0,1801,30)]
        self.assertIsNone(prevention_trend(noisy,95,10)["threshold_eta_seconds"])
    def test_gaps_and_long_horizon_are_rejected(self):
        points=[(t,50+t/60) for t in range(0,1801,30) if not 600<=t<=900]
        self.assertEqual(prevention_trend(points,90,10)["trend_status"],"insufficient_evidence")
        points=[(t,50+t/60) for t in range(0,1801,30)]
        self.assertIsNone(prevention_trend(points,120,10)["threshold_eta_seconds"])
        self.assertEqual(prevention_trend(points,70,10)["trend_status"],"threshold_already_reached")
    def test_projection_preserves_existing_status_and_authority(self):
        result=prevention_projection("memory_pressure",self.samples(self.now),self.now)
        self.assertEqual(result["status"],"sustained_pressure")
        self.assertEqual(result["authority"],"none")
        self.assertIn("trend_status",result)


    def test_long_term_history_and_threshold_projection(self):
        import sqlite3
        from resolver.predictive_prevention import prevention_schema,prevention_long_term
        now=10*86400
        start=now-86400
        with sqlite3.connect(self.db) as db:
            prevention_schema(db)
            db.executemany("INSERT INTO prevention_history VALUES ('dns1','memory_pressure',?,?)",[(start+i*300,50+i*300/3600*1.25) for i in range(288)])
            result=prevention_long_term(db,"dns1","memory_pressure",now)
            self.assertEqual(result["24h"]["status"],"consistent_rise")
            self.assertEqual(result["24h"]["covered_hours"],24)
            self.assertEqual(result["24h"]["slope_per_hour"],1.25)
            self.assertTrue(0<result["24h"]["threshold_eta_seconds"]<=86400)
            self.assertEqual(result["7d"]["status"],"insufficient_evidence")
            self.assertEqual(result["24h"]["authority"],"none")
            db.execute("DELETE FROM prevention_history WHERE bucket BETWEEN ? AND ?",(start+3600,start+5*3600))
            self.assertEqual(prevention_long_term(db,"dns1","memory_pressure",now)["24h"]["status"],"insufficient_evidence")

    def test_seven_day_trend_and_flat_series(self):
        import sqlite3
        from resolver.predictive_prevention import prevention_schema,prevention_long_term
        now=10*86400
        start=now-7*86400
        with sqlite3.connect(self.db) as db:
            prevention_schema(db)
            db.executemany("INSERT INTO prevention_history VALUES ('nas','storage_capacity',?,?)",[(start+i*300,40+i*300/86400*6) for i in range(2016)])
            result=prevention_long_term(db,"nas","storage_capacity",now)
            self.assertEqual(result["7d"]["status"],"consistent_rise")
            self.assertEqual(result["7d"]["covered_hours"],168)
            self.assertEqual(result["7d"]["slope_per_hour"],.25)
            self.assertTrue(0<result["7d"]["threshold_eta_seconds"]<=7*86400)
            db.execute("UPDATE prevention_history SET value=70")
            self.assertEqual(prevention_long_term(db,"nas","storage_capacity",now)["7d"]["status"],"not_consistently_rising")

    def test_history_deduplication_retention_and_removed_enrollment(self):
        import sqlite3
        now=10*86400
        self.collect(now)
        self.collect(now+30)
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM prevention_history").fetchone()[0],1)
            db.execute("INSERT INTO prevention_history VALUES ('dns1','memory_pressure',0,50)")
        self.collect(now+300)
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM prevention_history").fetchone()[0],2)
        self.assertIn("long_term",prevention_snapshot(self.db,now+300)[0])
        prevention_collect(self.db,{},now+600)
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM prevention_history").fetchone()[0],0)


    def test_calibration_hit_miss_and_unknown(self):
        import sqlite3
        from resolver.predictive_prevention import prevention_schema,prevention_calibration_update,prevention_calibration_snapshot
        now=20000
        def observation(t,value,forecast=False):
            return {"sample_time":t,"current_median":value,"trend_status":"consistent_rise" if forecast else "not_consistently_rising","threshold_eta_seconds":1200 if forecast else None}
        with sqlite3.connect(self.db) as db:
            prevention_schema(db)
            for device in ("hit","miss","unknown"):
                prevention_calibration_update(db,device,"memory_pressure",observation(now,80,True),now)
                prevention_calibration_update(db,device,"memory_pressure",observation(now+300,80,True),now+300)
            prevention_calibration_update(db,"hit","memory_pressure",observation(now+900,95),now+900)
            for t in (600,900,1200):
                prevention_calibration_update(db,"miss","memory_pressure",observation(now+t,80),now+t)
            for device in ("miss","unknown"):
                prevention_calibration_update(db,device,"memory_pressure",{},now+1260)
            for device,verdict,precision in (("hit","hit",1),("miss","miss",0),("unknown","unknown",None)):
                stats=prevention_calibration_snapshot(db,device,"memory_pressure",now+1260)["30m"]
                self.assertEqual(stats[verdict],1)
                self.assertEqual(stats["precision"],precision)
                self.assertEqual(stats["authority"],"none")
                self.assertEqual(stats["pending"],0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM prevention_forecasts").fetchone()[0],3)

    def test_calibration_excludes_stale_and_preissue_window(self):
        import sqlite3
        from resolver.predictive_prevention import prevention_schema,prevention_calibration_update
        now=20000
        with sqlite3.connect(self.db) as db:
            prevention_schema(db)
            forecast={"sample_time":now,"current_median":80,"trend_status":"consistent_rise","threshold_eta_seconds":1200}
            prevention_calibration_update(db,"dns1","memory_pressure",forecast,now+61)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM prevention_forecasts").fetchone()[0],0)
            prevention_calibration_update(db,"dns1","memory_pressure",forecast,now)
            prevention_calibration_update(db,"dns1","memory_pressure",{"sample_time":now+300,"current_median":95},now+300)
            self.assertEqual(db.execute("SELECT verdict FROM prevention_forecasts").fetchone()[0],"pending")
            prevention_calibration_update(db,"dns1","memory_pressure",{"sample_time":now+600,"current_median":95},now+661)
            self.assertEqual(db.execute("SELECT verdict FROM prevention_forecasts").fetchone()[0],"pending")

    def test_calibration_long_horizons_and_removed_target(self):
        import sqlite3
        from resolver.predictive_prevention import prevention_schema,prevention_calibration_update,prevention_calibration_snapshot
        now=20000
        with sqlite3.connect(self.db) as db:
            prevention_schema(db)
            prevention_calibration_update(db,"dns1","memory_pressure",{"sample_time":now,"current_median":80,"long_term":{"24h":{"status":"consistent_rise","threshold_eta_seconds":7200},"7d":{"status":"consistent_rise","threshold_eta_seconds":86400}}},now)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM prevention_forecasts").fetchone()[0],2)
        prevention_collect(self.db,{},now+300)
        with sqlite3.connect(self.db) as db:
            stats=prevention_calibration_snapshot(db,"dns1","memory_pressure",now+300)
            self.assertEqual(stats["24h"]["unknown"],1)
            self.assertEqual(stats["7d"]["unknown"],1)
            self.assertIsNone(stats["24h"]["precision"])


    def test_recall_counts_crossings_not_repeated_high_samples(self):
        import sqlite3
        from resolver.predictive_prevention import prevention_schema,prevention_calibration_update,prevention_calibration_snapshot
        now=20000
        def observe(db,device,t,value,forecast=False):
            prevention_calibration_update(db,device,"memory_pressure",{"sample_time":t,"current_median":value,"trend_status":"consistent_rise" if forecast else "not_consistently_rising","threshold_eta_seconds":1200 if forecast else None},t)
        with sqlite3.connect(self.db) as db:
            prevention_schema(db)
            for device in ("missed","predicted"):
                for offset in range(0,2100,300):
                    observe(db,device,now+offset,70,device=="predicted" and offset==1200)
                observe(db,device,now+2100,95)
                observe(db,device,now+2400,95)
            missed=prevention_calibration_snapshot(db,"missed","memory_pressure",now+2400)["30m"]
            predicted=prevention_calibration_snapshot(db,"predicted","memory_pressure",now+2400)["30m"]
            self.assertEqual(missed["crossings"]["false_negative"],1)
            self.assertEqual(missed["recall"],0)
            self.assertEqual(predicted["crossings"]["predicted"],1)
            self.assertEqual(predicted["recall"],1)
            self.assertEqual(missed["recall_evaluated"],1)
            self.assertEqual(prevention_calibration_snapshot(db,"missed","memory_pressure",now+2400)["24h"]["crossings"]["unknown"],1)

    def test_recall_censors_first_high_and_monitoring_gap(self):
        import sqlite3
        from resolver.predictive_prevention import prevention_schema,prevention_calibration_update,prevention_calibration_snapshot
        now=20000
        with sqlite3.connect(self.db) as db:
            prevention_schema(db)
            def observe(t,value):
                prevention_calibration_update(db,"dns1","memory_pressure",{"sample_time":t,"current_median":value},t)
            observe(now,95)
            observe(now+300,70)
            observe(now+1200,95)
            observe(now+1500,95)
            stats=prevention_calibration_snapshot(db,"dns1","memory_pressure",now+1500)["30m"]
            self.assertEqual(stats["crossings"],{"predicted":0,"false_negative":0,"unknown":2,"intervened":0})
            self.assertIsNone(stats["recall"])


    def test_intervention_censors_only_bound_series_and_excludes_precision(self):
        import sqlite3
        from resolver.predictive_prevention import prevention_schema,prevention_calibration_update,prevention_calibration_snapshot,prevention_record_intervention
        now=20000
        with sqlite3.connect(self.db) as db:
            prevention_schema(db)
            forecast={"sample_time":now,"current_median":80,"trend_status":"consistent_rise","threshold_eta_seconds":1200}
            for device in ("dns1","dns2"):
                prevention_calibration_update(db,device,"memory_pressure",forecast,now)
            prevention_record_intervention(db,"dns1","memory_pressure","a"*64,now+300)
            prevention_record_intervention(db,"dns1","memory_pressure","a"*64,now+300)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM prevention_interventions").fetchone()[0],1)
            for device in ("dns1","dns2"):
                prevention_calibration_update(db,device,"memory_pressure",{"sample_time":now+900,"current_median":95},now+900)
            stats=prevention_calibration_snapshot(db,"dns1","memory_pressure",now+900)["30m"]
            self.assertEqual(stats["intervened"],1)
            self.assertEqual(stats["crossings"]["intervened"],1)
            self.assertEqual(stats["evaluated"],0)
            self.assertIsNone(stats["precision"])
            self.assertIsNone(stats["recall"])
            self.assertEqual(prevention_calibration_snapshot(db,"dns2","memory_pressure",now+900)["30m"]["hit"],1)
            with self.assertRaises(ValueError):
                prevention_record_intervention(db,"dns2","memory_pressure","a"*64,now+900)

    def test_intervention_after_forecast_due_does_not_censor_earlier_forecast(self):
        import sqlite3
        from resolver.predictive_prevention import prevention_schema,prevention_calibration_update,prevention_record_intervention
        now=20000
        with sqlite3.connect(self.db) as db:
            prevention_schema(db)
            prevention_calibration_update(db,"dns1","memory_pressure",{"sample_time":now,"current_median":80,"trend_status":"consistent_rise","threshold_eta_seconds":1200},now)
            prevention_record_intervention(db,"dns1","memory_pressure","b"*64,now+1300)
            self.assertEqual(db.execute("SELECT verdict FROM prevention_forecasts").fetchone()[0],"pending")


    def test_threshold_change_censors_old_forecasts_and_separates_statistics(self):
        import sqlite3
        from unittest.mock import patch
        from resolver.predictive_prevention import prevention_schema,prevention_calibration_update,prevention_calibration_snapshot,CORRELATION_METRICS
        now=20000
        spec=CORRELATION_METRICS["memory_pressure"]
        threshold=spec[3]
        with sqlite3.connect(self.db) as db:
            prevention_schema(db)
            forecast={"sample_time":now,"current_median":threshold-10,"trend_status":"consistent_rise","threshold_eta_seconds":1200}
            prevention_calibration_update(db,"pending","memory_pressure",forecast,now)
            prevention_calibration_update(db,"hit","memory_pressure",forecast,now)
            prevention_calibration_update(db,"hit","memory_pressure",{"sample_time":now+900,"current_median":threshold},now+900)
            with patch.dict(CORRELATION_METRICS,{"memory_pressure":(*spec[:3],threshold-5,*spec[4:])}):
                prevention_calibration_update(db,"pending","memory_pressure",dict(forecast,sample_time=now+900),now+900)
                self.assertEqual(db.execute("SELECT verdict FROM prevention_forecasts WHERE device='pending' AND threshold=?",(threshold,)).fetchone(),("unknown",))
                self.assertEqual(prevention_calibration_snapshot(db,"pending","memory_pressure",now+900)["30m"]["pending"],1)
                self.assertIsNone(prevention_calibration_snapshot(db,"hit","memory_pressure",now+900)["30m"]["precision"])
            self.assertEqual(prevention_calibration_snapshot(db,"hit","memory_pressure",now+900)["30m"]["precision"],1)


    def test_external_intervention_retroactive_censoring_and_idempotency(self):
        import sqlite3
        from resolver.predictive_prevention import prevention_schema,prevention_calibration_update,prevention_record_external_intervention,prevention_calibration_snapshot
        now=20000
        with sqlite3.connect(self.db) as db:
            prevention_schema(db)
            forecast={"sample_time":now,"current_median":80,"trend_status":"consistent_rise","threshold_eta_seconds":1200}
            for device in ("dns1","dns2"):
                prevention_calibration_update(db,device,"memory_pressure",forecast,now)
                prevention_calibration_update(db,device,"memory_pressure",{"sample_time":now+900,"current_median":95},now+900)
            self.assertTrue(prevention_record_external_intervention(db,"dns1","memory_pressure","operator-1",now+600,now+1000))
            self.assertFalse(prevention_record_external_intervention(db,"dns1","memory_pressure","operator-1",now+600,now+1000))
            self.assertEqual(prevention_calibration_snapshot(db,"dns1","memory_pressure",now+1000)["30m"]["intervened"],1)
            self.assertEqual(prevention_calibration_snapshot(db,"dns2","memory_pressure",now+1000)["30m"]["hit"],1)
            with self.assertRaises(ValueError):
                prevention_record_external_intervention(db,"dns1","memory_pressure","operator-1",now+700,now+1000)
            with self.assertRaises(ValueError):
                prevention_record_external_intervention(db,"dns1","memory_pressure","future",now+2000,now+1000)

    def test_external_intervention_preserves_hit_before_action(self):
        import sqlite3
        from resolver.predictive_prevention import prevention_schema,prevention_calibration_update,prevention_record_external_intervention,prevention_calibration_snapshot
        now=20000
        with sqlite3.connect(self.db) as db:
            prevention_schema(db)
            prevention_calibration_update(db,"dns1","memory_pressure",{"sample_time":now,"current_median":80,"trend_status":"consistent_rise","threshold_eta_seconds":1200},now)
            prevention_calibration_update(db,"dns1","memory_pressure",{"sample_time":now+600,"current_median":95},now+600)
            prevention_record_external_intervention(db,"dns1","memory_pressure","later-action",now+900,now+1000)
            self.assertEqual(prevention_calibration_snapshot(db,"dns1","memory_pressure",now+1000)["30m"]["hit"],1)
