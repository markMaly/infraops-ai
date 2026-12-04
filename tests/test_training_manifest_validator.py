import hashlib
import io
import json
import unittest
from resolver.training_privacy import training_private_row,training_export_manifest
from resolver.training_manifest_validator import validate_training_manifest

class ManifestValidatorTests(unittest.TestCase):
    def row(self,key=b"a"*32):
        return training_private_row({"schema_version":2,"fingerprint_hash":"f"*64,"outcome":"verified_repair","attempts":1,"recovery_seconds":120,"eligible_for_positive_review":True},key)
    def export(self,rows,key=b"a"*32):
        data=b"".join((json.dumps(row)+"\n").encode() for row in rows)
        return data+(json.dumps(training_export_manifest(key,len(rows),hashlib.sha256(data).hexdigest()))+"\n").encode()
    def test_valid_and_empty(self):
        for rows in ([],[self.row()]):
            result=validate_training_manifest(io.BytesIO(self.export(rows)))
            self.assertEqual(result["row_count"],len(rows))
    def test_corruption_and_truncation(self):
        data=self.export([self.row()])
        for bad in (data.replace(b"verified_repair",b"observed_recovery",1),data.splitlines(keepends=True)[0],data+b"{}\n",data[:-1]):
            with self.assertRaises(ValueError):
                validate_training_manifest(io.BytesIO(bad))
    def test_mixed_epoch_and_sensitive_fields(self):
        for rows in ([self.row(),self.row(b"b"*32)],[dict(self.row(),secret="not allowed")],[dict(self.row(),attempts=True)]):
            with self.assertRaises(ValueError):
                validate_training_manifest(io.BytesIO(self.export(rows)))
    def test_duplicate_fields_and_limits(self):
        data=self.export([self.row()])
        with self.assertRaises(ValueError):
            validate_training_manifest(io.BytesIO(data.replace(b'"schema_version": 7',b'"schema_version": 7, "schema_version": 7',1)))
        with self.assertRaises(ValueError):
            validate_training_manifest(io.BytesIO(data),max_rows=0)
        with self.assertRaises(ValueError):
            validate_training_manifest(io.BytesIO(data),max_bytes=20)
        with self.assertRaises(ValueError):
            validate_training_manifest(io.BytesIO(data),expected_key_id="0"*64)
