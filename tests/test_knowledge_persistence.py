import json
import unittest
from resolver.knowledge_bridge import KnowledgeBridge

class KnowledgePersistenceTests(unittest.TestCase):
    def test_roundtrip(self):
        bridge=KnowledgeBridge()
        entry=bridge.record_resolver_repair("repair","fp","runbook",2,.812345,{"verified":True},serial=7)
        bridge.observe_chat_approval("repair","session","reviewed")
        snapshot=bridge.to_dict()
        snapshot["fingerprint_index"]={"wrong":["repair"]}
        restored=KnowledgeBridge.from_dict(json.loads(json.dumps(snapshot)))
        actual=restored.memory["repair"]
        self.assertEqual(actual.resolver_confidence,.812345)
        self.assertEqual(actual.resolver_serial,7)
        self.assertEqual(actual.chat_note,"reviewed")
        self.assertEqual(actual.created_at,entry.created_at)
        self.assertEqual(restored.events,bridge.events)
        self.assertEqual(restored.fingerprint_index,{"fp":["repair"]})
        self.assertEqual(restored.get_strategy_prediction_for_fingerprint("fp")["authority"],"none")

    def test_export_is_non_destructive(self):
        bridge=KnowledgeBridge()
        entry=bridge.record_resolver_repair("r","fp","runbook",1,.8,{"verified":True})
        entry.created_at=1
        snapshot=bridge.to_dict()
        self.assertIn("r",bridge.memory)
        snapshot["entries"]["r"]["resolver_evidence"]["verified"]=False
        self.assertTrue(entry.resolver_evidence["verified"])
        self.assertEqual(bridge.get_recommendations_for_fingerprint("fp"),[])

    def test_invalid_identity_and_ttl(self):
        bridge=KnowledgeBridge()
        bridge.record_resolver_repair("r","fp","runbook",1,.8,{})
        for key,value in (("repair_id","other"),("ttl_seconds",0),("created_at",float("nan")),("chat_feedback","unknown")):
            snapshot=bridge.to_dict()
            snapshot["entries"]["r"][key]=value
            with self.assertRaises(ValueError):
                KnowledgeBridge.from_dict(snapshot)


    def test_sqlite_restart_and_revision_conflict(self):
        import tempfile
        from pathlib import Path
        from resolver.knowledge_bridge import PersistentKnowledgeBridge,KnowledgeRevisionConflict
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"knowledge.db"
            store=PersistentKnowledgeBridge(path)
            rev,bridge=store.load()
            self.assertEqual(rev,0)
            bridge.record_resolver_repair("r","fp","runbook",1,.8,{"verified":True})
            self.assertEqual(store.save(bridge,rev),1)
            other=PersistentKnowledgeBridge(path)
            rev,restored=other.load()
            self.assertEqual(rev,1)
            self.assertIn("r",restored.memory)
            self.assertEqual(other.mutate(lambda b:b.observe_chat_rejection("r","operator","review")),2)
            with self.assertRaises(KnowledgeRevisionConflict):
                store.save(restored,rev)
            rev,latest=store.load()
            self.assertEqual(rev,2)
            self.assertEqual(latest.memory["r"].chat_feedback,"rejected")
            self.assertEqual(latest.get_recommendations_for_fingerprint("fp"),[])

    def test_sqlite_rejects_oversize_and_invalid_snapshot(self):
        import tempfile
        from pathlib import Path
        from resolver.knowledge_bridge import PersistentKnowledgeBridge
        with tempfile.TemporaryDirectory() as tmp:
            store=PersistentKnowledgeBridge(Path(tmp)/"knowledge.db")
            rev,bridge=store.load()
            bridge.record_resolver_repair("r","fp","runbook",1,.8,{"data":"x"*1000})
            store.MAX_BYTES=100
            with self.assertRaises(ValueError):
                store.save(bridge,rev)
            self.assertEqual(store.load()[0],0)
            store.MAX_BYTES=16000000
            bridge.memory["r"].resolver_confidence=float("nan")
            with self.assertRaises(ValueError):
                store.save(bridge,rev)
            self.assertEqual(store.load()[0],0)
