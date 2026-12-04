import unittest
from unittest.mock import patch
from resolver.knowledge_bridge import KnowledgeBridge,MemoryEntry

class KnowledgeBridgeBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.b=KnowledgeBridge()
    def add(self,rid="repair",fp="fp",strategy=1,confidence=.8):
        return self.b.record_resolver_repair(rid,fp,"runbook",strategy,confidence,{"health":True})
    def test_identity_conflict_and_idempotency(self):
        entry=self.add()
        self.assertIs(entry,self.add())
        self.assertEqual(len(self.b.events),1)
        self.assertEqual(self.b.fingerprint_index["fp"],["repair"])
        with self.assertRaises(ValueError):
            self.add(fp="other")
        for score in (True,-1,2,float("nan"),float("inf")):
            with self.assertRaises(ValueError):
                self.add("new",confidence=score)
        for args in (("", "fp","runbook",1),("r","","runbook",1),("r","fp","",1),("r","fp","runbook",True)):
            with self.assertRaises(ValueError):
                MemoryEntry(*args)
    def test_feedback_invalidates_predictions_and_recommendations(self):
        self.add()
        self.assertEqual(self.b.batch_get_predictions(["fp"])["fp"]["best_strategy_index"],1)
        self.assertEqual(len(self.b.batch_get_recommendations(["fp"])["fp"]),1)
        self.b.observe_chat_rejection("repair","session","unsafe")
        self.assertEqual(self.b.batch_get_recommendations(["fp"])["fp"],[])
        self.assertIsNone(self.b.get_strategy_prediction_for_fingerprint("fp")["best_strategy_index"])
        self.b.observe_chat_approval("repair","session")
        self.assertEqual(len(self.b.batch_get_recommendations(["fp"])["fp"]),1)
        self.assertEqual(self.b.get_strategy_prediction_for_fingerprint("fp")["authority"],"none")
    def test_batch_limit_and_contradictions(self):
        for i in range(4):
            self.add(str(i),strategy=1+i%2)
        self.assertEqual(len(self.b.batch_get_recommendations(["fp"],1)["fp"]),1)
        self.assertEqual(len(self.b.batch_get_recommendations(["fp"],3)["fp"]),3)
        self.assertTrue(self.b.detect_contradictions_for_fingerprint("fp")["conflicting_strategies"])
    def test_non_destructive_decay_and_expiry(self):
        with patch("resolver.knowledge_bridge.time.time",return_value=1000):
            entry=self.add()
            low=self.add("low",confidence=.1)
        with patch("resolver.knowledge_bridge.time.time",return_value=1000+2*86400):
            first=self.b.age_and_decay_knowledge()
            self.assertEqual(first,self.b.age_and_decay_knowledge())
            self.assertEqual(entry.resolver_confidence,.8)
            self.assertEqual(self.b.compress_knowledge()["after"],2)
            self.assertEqual(self.b.get_knowledge_stats()["total_entries"],2)
        with patch("resolver.knowledge_bridge.time.time",return_value=1000+14*86400):
            self.assertEqual(self.b.compress_knowledge()["removed_expired"],2)
            self.assertEqual(self.b.fingerprint_index,{})
            self.assertEqual(self.b.get_memory_stats()["total_entries"],0)
