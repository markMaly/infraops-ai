import unittest
from unittest.mock import patch
from resolver.incident_correlation import CorrelationIndex,IncidentCorrelation,correlation_engine,find_correlated_incidents

class CorrelationTests(unittest.TestCase):
    def setUp(self):
        self.engine=IncidentCorrelation()
    def add(self,ident,service,stamp):
        self.engine.add_incident(ident,ident+"-fp","failure",{"service":service},stamp)
    def query(self,service="app",now=1000):
        return self.engine.find_correlations_for_incident("current","new","failure",{"service":service},now)
    def test_exact_temporal_window(self):
        index=CorrelationIndex()
        for ident,stamp in (("old",699),("boundary",700),("recent",999),("now",1000),("future",1001)):
            index.add_to_temporal_bucket(stamp,ident)
        index.add_to_temporal_bucket(999,"recent")
        self.assertEqual(set(index.get_temporal_cluster(1000,300)),{"boundary","recent","now"})
        self.assertEqual(index.get_temporal_cluster(1000,0),["now"])
        self.assertIn("old",index.get_temporal_cluster(1000,301))
        for window in (-1,86401):
            with self.assertRaises(ValueError):
                index.get_temporal_cluster(1000,window)
    def test_duplicate_incident_and_immutable_labels(self):
        labels={"service":"database"}
        self.engine.add_incident("a","fp","failure",labels,900)
        labels["service"]="unrelated"
        self.add("a","other",950)
        self.assertEqual(self.engine.get_stats()["total_incidents"],1)
        self.assertEqual(self.engine.index.get_service_incidents("database"),["a"])
        self.assertEqual(self.engine.index.get_service_incidents("other"),[])
        self.assertEqual(self.query()[0]["correlated_incident_id"],"a")
    def test_dependencies_are_exact_recent_and_advisory(self):
        for ident,service,stamp in (("good","database",900),("prefix","database-unrelated",900),("stale","cache",699),("future","alloy",1001)):
            self.add(ident,service,stamp)
        rows=self.query()
        self.assertEqual([r["correlated_incident_id"] for r in rows],["good"])
        self.assertEqual(rows[0]["authority"],"none")
        self.assertIn("verify",rows[0]["strategy"])
        self.assertFalse(self.engine._is_dependency("unknown",{"service":"database"}))
    def test_same_service_excludes_stale_future_and_self(self):
        for ident,stamp in (("a",900),("old",-86000),("future",1001),("current",950)):
            self.add(ident,"app",stamp)
        self.assertEqual([r["correlated_incident_id"] for r in self.query()],["a"])
    def test_temporal_cluster_is_deduplicated_and_ranked(self):
        for i in range(7):
            self.add(str(i),"app" if i==0 else "other",900+i)
        rows=self.query()
        self.assertEqual(len(rows),5)
        self.assertEqual(len({r["correlated_incident_id"] for r in rows}),5)
        self.assertTrue(all(r["authority"]=="none" for r in rows))
        self.assertEqual(rows,sorted(rows,key=lambda r:r["confidence"],reverse=True))
    def test_graph_deduplication_and_stats(self):
        self.assertEqual(self.engine.get_stats()["avg_correlations_per_incident"],0)
        self.add("a","app",900)
        self.add("b","database",900)
        self.engine.record_correlation("a","b","possible dependency",.75)
        self.engine.record_correlation("b","a","duplicate",.8)
        self.engine.record_correlation("a","a","self",1)
        self.assertEqual(len(self.engine.get_correlation_graph()),1)
        self.assertEqual(len(self.engine.get_correlation_graph("a")),1)
        self.assertEqual(self.engine.get_correlation_graph("missing"),[])
        self.assertEqual(self.engine.get_stats(),{"total_incidents":2,"unique_fingerprints":2,"total_correlations":1,"avg_correlations_per_incident":.5})
    def test_global_wrapper_and_default_time(self):
        self.add("a","app",900)
        self.assertIsNotNone(correlation_engine())
        with patch("resolver.incident_correlation._correlation_engine",self.engine),patch("resolver.incident_correlation.time.time",return_value=1000):
            self.assertEqual(find_correlated_incidents("current","new","failure",{"service":"app"})[0]["correlated_incident_id"],"a")


    def test_recent_same_service_not_hidden_by_old_history(self):
        for i in range(12):
            self.add("old"+str(i),"app",-100000-i)
        self.add("fresh","app",999)
        rows=self.query()
        self.assertEqual([r["correlated_incident_id"] for r in rows],["fresh"])
        self.assertEqual(rows[0]["fingerprint"],"fresh-fp")

    def test_invalid_timestamp_does_not_consume_identity(self):
        with self.assertRaises(ValueError):
            self.add("retry","app",float("nan"))
        self.add("retry","app",999)
        self.assertEqual(self.engine.get_stats()["total_incidents"],1)
        self.engine.index.get_service_incidents("app").clear()
        self.assertEqual(self.query()[0]["correlated_incident_id"],"retry")


    def test_bounded_cache_evicts_oldest_from_every_index(self):
        self.engine=IncidentCorrelation(max_incidents=2,max_edges=2)
        self.add("old","app",700)
        self.add("recent","app",900)
        self.engine.record_correlation("old","recent","related",.8)
        self.add("latest","database",999)
        self.assertEqual(self.engine.get_stats()["total_incidents"],2)
        self.assertNotIn("old",self.engine.incident_ids)
        self.assertNotIn("old",self.engine.index.timestamps)
        self.assertNotIn("old",self.engine.index.fingerprints)
        self.assertNotIn("old",self.engine.index.get_temporal_cluster(1000))
        self.assertEqual(self.engine.index.get_service_incidents("app"),["recent"])
        self.assertNotIn("old-fp",self.engine.incidents_by_fingerprint)
        self.assertEqual(self.engine.get_correlation_graph(),[])
        for i in range(3):
            self.engine.record_correlation("recent","other"+str(i),"related",.8)
        self.assertEqual(len(self.engine.get_correlation_graph()),2)
        self.engine.get_correlation_graph().clear()
        self.assertEqual(len(self.engine.get_correlation_graph()),2)

    def test_concurrent_duplicate_additions_preserve_index(self):
        from concurrent.futures import ThreadPoolExecutor
        self.engine=IncidentCorrelation(max_incidents=20)
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(lambda i:self.add(str(i%40),"app",900+i%40),range(200)))
        self.assertEqual(self.engine.get_stats()["total_incidents"],20)
        self.assertEqual(len(self.engine.index.timestamps),20)
        self.assertEqual(set(self.engine.index.get_service_incidents("app")),self.engine.incident_ids)
        self.assertEqual(set(self.engine.index.get_temporal_cluster(1000)),self.engine.incident_ids)
