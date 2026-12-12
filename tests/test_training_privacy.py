import hashlib
import tempfile
import unittest
from pathlib import Path
from resolver.training_privacy import training_export_key,training_private_row

class TrainingPrivacyTests(unittest.TestCase):
    def row(self):
        return {"schema_version":2,"fingerprint_hash":hashlib.sha256(b"local-fingerprint").hexdigest(),"outcome":"verified_repair","attempts":1,"recovery_seconds":125,"created":123456789,"eligible_for_positive_review":True,"secret":"never-export"}
    def test_domain_separation_and_stable_pseudonym(self):
        key=b"a"*32
        row=self.row()
        projected=training_private_row(row,key)
        self.assertEqual(projected["schema_version"],7)
        self.assertEqual(projected["recovery_seconds"],120)
        self.assertEqual(projected,training_private_row(row,key))
        self.assertNotEqual(projected["fingerprint_pseudonym"],training_private_row(row,b"b"*32)["fingerprint_pseudonym"])
        self.assertNotEqual(projected["fingerprint_pseudonym"],row["fingerprint_hash"])
        for field in ("fingerprint_hash","created","secret"):
            self.assertNotIn(field,projected)
        for version,extra in [(3,{"record_type":"rca_operator_review","hypothesis":"cpu_pressure","operator_verdict":"confirmed","outcome":"resolved"}),(4,{"record_type":"curated_episode","label":"verified_repair_candidate","attempts":1,"recovery_seconds":120})]:
            other=training_private_row({"schema_version":version,"fingerprint_hash":row["fingerprint_hash"],**extra},key)
            self.assertEqual(other["fingerprint_pseudonym"],projected["fingerprint_pseudonym"])
    def test_feedback_has_no_identifier(self):
        result=training_private_row({"schema_version":5,"record_type":"ai_operator_feedback","backend":"local","stage":"analysis","verdict":"helpful","episode_outcome":"resolved","causal_attribution":False,"secret":"private"},b"a"*32)
        self.assertNotIn("fingerprint_pseudonym",result)
        self.assertNotIn("secret",result)
    def test_invalid_records_fail_closed(self):
        for changes in ({"schema_version":99},{"fingerprint_hash":"raw"},{"attempts":True},{"recovery_seconds":float("nan")},{"outcome":"private data"}):
            with self.subTest(changes=changes),self.assertRaises(ValueError):
                training_private_row(dict(self.row(),**changes),b"a"*32)
        with self.assertRaises(ValueError):
            training_private_row(self.row(),b"short")
    def test_private_key_file(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"key"
            path.write_bytes(b"a"*32)
            path.chmod(0o600)
            self.assertEqual(training_export_key(path),b"a"*32)
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                training_export_key(path)
            path.chmod(0o600)
            path.write_bytes(b"a"*33)
            with self.assertRaises(ValueError):
                training_export_key(path)
            link=Path(d)/"link"
            link.symlink_to(path)
            with self.assertRaises(OSError):
                training_export_key(link)


    def test_key_epoch_and_manifest(self):
        from resolver.training_privacy import training_key_id,training_export_manifest
        a,b=b"a"*32,b"b"*32
        self.assertNotEqual(training_key_id(a),training_key_id(b))
        self.assertEqual(training_private_row(self.row(),a)["key_id"],training_key_id(a))
        manifest=training_export_manifest(a,1,"f"*64)
        self.assertEqual(manifest["key_id"],training_key_id(a))
        self.assertEqual(manifest["row_schema_version"],7)
        with self.assertRaises(ValueError):
            training_export_manifest(a,-1,"f"*64)

    def test_forward_observation_round_trips_without_authority(self):
        import io,json
        from resolver.training_privacy import training_export_manifest
        from resolver.training_manifest_validator import validate_training_manifest
        key=b"k"*32
        row=dict(self.row(),schema_version=7,record_type="forward_recovery_observation",label="forward_resolved_observed",scenario="dns-redundancy-v2",acknowledged_starts=2,causal_attribution=False,eligible_for_positive_review=False,write_authorization=False,sequence_hash="a"*64)
        projected=training_private_row(row,key)
        self.assertNotIn("sequence_hash",projected)
        self.assertFalse(projected["eligible_for_positive_review"])
        line=(json.dumps(projected)+"\n").encode()
        manifest=training_export_manifest(key,1,hashlib.sha256(line).hexdigest())
        self.assertEqual(validate_training_manifest(io.BytesIO(line+(json.dumps(manifest)+"\n").encode()))["row_count"],1)
        for field in ("causal_attribution","eligible_for_positive_review","write_authorization"):
            with self.assertRaises(ValueError):
                training_private_row(dict(row,**{field:True}),key)
