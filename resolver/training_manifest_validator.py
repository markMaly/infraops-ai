"""Offline validation of schema 7 exports. Integrity is not authenticity."""
import hashlib
import json
import re
from .training_privacy import training_private_row,training_export_manifest,training_key_id

def validate_training_manifest(stream,expected_key_id=None,*,max_rows=1000000,max_bytes=256*1024*1024):
    if type(max_rows) is not int or max_rows<0 or type(max_bytes) is not int or max_bytes<1:
        raise ValueError("Invalid limits")
    def unique(pairs):
        result={}
        for k,v in pairs:
            if k in result:
                raise ValueError("Duplicate JSON field")
            result[k]=v
        return result
    def reject_constant(value):
        raise ValueError("Nonfinite JSON")
    digest=hashlib.sha256()
    count=total=0
    epoch=expected_key_id
    manifest=None
    dummy=b"\0"*32
    while True:
        line=stream.readline(16385)
        if not line:
            break
        total+=len(line)
        if manifest is not None or not isinstance(line,bytes) or len(line)>16384 or total>max_bytes or not line.endswith(b"\n"):
            raise ValueError("Invalid dataset framing or size")
        row=json.loads(line.decode("utf-8"),object_pairs_hook=unique,parse_constant=reject_constant)
        if not isinstance(row,dict):
            raise ValueError("Invalid dataset record")
        key_id=row.get("key_id")
        if not isinstance(key_id,str) or not re.fullmatch(r"[a-f0-9]{64}",key_id):
            raise ValueError("Invalid key epoch")
        if epoch is None:
            epoch=key_id
        if key_id!=epoch:
            raise ValueError("Mixed key epochs")
        if row.get("record_type")=="training_export_manifest":
            expected=training_export_manifest(dummy,count,digest.hexdigest())
            expected["key_id"]=epoch
            if row!=expected or type(row.get("row_count")) is not int or type(row.get("manifest_version")) is not int or type(row.get("row_schema_version")) is not int or row.get("requires_human_curation") is not True:
                raise ValueError("Manifest mismatch")
            manifest=row
            continue
        version=row.get("source_schema")
        # Reuse the export allowlist, then compare the exact projected fields.
        legacy={**row,"schema_version":version,"fingerprint_hash":"0"*64}
        projected=training_private_row(legacy,dummy)
        projected["key_id"]=epoch
        if version!=5:
            pseudonym=row.get("fingerprint_pseudonym")
            if not isinstance(pseudonym,str) or not re.fullmatch(r"[a-f0-9]{64}",pseudonym):
                raise ValueError("Invalid pseudonym")
            projected["fingerprint_pseudonym"]=pseudonym
        if row!=projected or type(row.get("schema_version")) is not int or row.get("requires_human_curation") is not True:
            raise ValueError("Unexpected or invalid training fields")
        if version in (3,4,5,6,7) and row.get("record_type")!={3:"rca_operator_review",4:"curated_episode",5:"ai_operator_feedback",6:"multi_step_observation",7:"forward_recovery_observation"}[version]:
            raise ValueError("Record type mismatch")
        count+=1
        if count>max_rows:
            raise ValueError("Dataset row limit exceeded")
        digest.update(line)
    if manifest is None:
        raise ValueError("Missing manifest")
    return manifest


def main():
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset")
    parser.add_argument("--expected-key-id")
    args=parser.parse_args()
    with open(args.dataset,"rb") as stream:
        manifest=validate_training_manifest(stream,args.expected_key_id)
    print(json.dumps(manifest,sort_keys=True))

if __name__=="__main__":
    main()
