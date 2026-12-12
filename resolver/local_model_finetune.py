"""F102: fine-tuning preparation extending training_pipeline — no self-rewriting of safety policies."""
from .worker_diagnostics import log_worker_failure
import hashlib
import json
import re
import sqlite3
import time
from contextlib import closing

from .training_pipeline import training_pipeline_snapshot

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def local_model_finetune_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 16:
        raise ValueError("Invalid fine-tune enrollment")
    result, seen = [], set()
    for entry in entries:
        required = {"dataset_id", "split", "export_format", "sanitized"}
        if not isinstance(entry, dict) or not required.issubset(entry) or set(entry) - required - {"outcome_validated"}:
            raise ValueError("Invalid fine-tune dataset")
        dataset_id, split, fmt, sanitized = entry["dataset_id"], entry["split"], entry["export_format"], entry["sanitized"]
        if not isinstance(dataset_id, str) or not _ID.fullmatch(dataset_id) or dataset_id in seen:
            raise ValueError("Invalid dataset_id")
        if split not in ("train", "eval"):
            raise ValueError("Invalid split")
        if fmt not in ("lora", "qlora", "jsonl"):
            raise ValueError("Invalid export_format")
        if sanitized is not True:
            raise ValueError("Dataset must be privacy-sanitized")
        outcome = entry.get("outcome_validated", False)
        if outcome is not True and outcome is not False:
            raise ValueError("Invalid outcome_validated")
        seen.add(dataset_id)
        result.append({
            "dataset_id": dataset_id,
            "split": split,
            "export_format": fmt,
            "sanitized": True,
            "outcome_validated": bool(outcome),
        })
    return result


def prepare_finetune_export(enrollment, examples, provenance):
    specs = local_model_finetune_enrollment(enrollment)
    if not isinstance(examples, list) or len(examples) > 10000:
        raise ValueError("Invalid examples")
    if not isinstance(provenance, dict) or provenance.get("verified") is not True:
        raise ValueError("Verified model provenance required")
    if provenance.get("operator_approved") is not True:
        raise ValueError("Operator approval required before promotion")
    train, eval_rows = [], []
    for example in examples:
        if not isinstance(example, dict) or not {"dataset_id", "success", "payload"}.issubset(example):
            raise ValueError("Invalid example")
        if example["success"] is not True and example["success"] is not False:
            raise ValueError("Invalid success flag")
        if not isinstance(example["payload"], dict):
            raise ValueError("Invalid payload")
        # Strip any attempt to rewrite safety policies.
        payload = {k: v for k, v in example["payload"].items() if k not in ("safety_policy", "rewrite_safety", "policy_override")}
        row = {
            "dataset_id": example["dataset_id"],
            "success": example["success"],
            "payload": payload,
        }
        spec = next((s for s in specs if s["dataset_id"] == example["dataset_id"]), None)
        if not spec:
            continue
        if spec["split"] == "train":
            train.append(row)
        else:
            eval_rows.append(row)
    if not train or not eval_rows:
        raise ValueError("Training/evaluation separation required")
    artifact = {
        "datasets": specs,
        "train_count": len(train),
        "eval_count": len(eval_rows),
        "export_formats": sorted({s["export_format"] for s in specs}),
        "safety_policy_self_rewrite": False,
        "automatic_promotion": False,
        "provenance_verified": True,
        "operator_approved": True,
        "authority": "none",
    }
    digest = hashlib.sha256(json.dumps({"train": len(train), "eval": len(eval_rows), "specs": specs}, sort_keys=True).encode()).hexdigest()
    artifact["artifact_digest"] = digest
    return artifact


def local_model_finetune_collect(database, enrollment, examples, provenance, now=None):
    now = time.time() if now is None else now
    result = prepare_finetune_export(enrollment, examples, provenance)
    pipeline = training_pipeline_snapshot(database)
    result["training_pipeline"] = {"datasets": len(pipeline.get("datasets", [])), "automatic_training": False}
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS local_model_finetune_latest (scope TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("SELECT observed FROM local_model_finetune_latest WHERE scope=?", ("export",)).fetchone()
        if prior and prior[0] >= now:
            return
        db.execute(
            "INSERT OR REPLACE INTO local_model_finetune_latest VALUES (?,?,?)",
            ("export", now, json.dumps(result)),
        )


def local_model_finetune_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='local_model_finetune_latest'").fetchone():
            return {"exports": [], "authority": "none", "safety_policy_self_rewrite": False, "automatic_promotion": False}
        row = db.execute("SELECT observed,result FROM local_model_finetune_latest WHERE scope=? LIMIT 1", ("export",)).fetchone()
    if not row:
        return {"exports": [], "authority": "none", "safety_policy_self_rewrite": False, "automatic_promotion": False}
    stamp, raw = row
    value = json.loads(raw)
    if not -5 <= now - stamp <= 86400:
        value["status"] = "stale"
    value["authority"] = "none"
    value["safety_policy_self_rewrite"] = False
    value["automatic_promotion"] = False
    return {"exports": [value], "observed": stamp, "authority": "none", "safety_policy_self_rewrite": False, "automatic_promotion": False}


def local_model_finetune_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_LOCAL_MODEL_FINETUNE_ENABLED") == "1":
                local_model_finetune_collect(
                    DB,
                    json.loads(os.environ.get("INFRAOPS_LOCAL_MODEL_FINETUNE_ENROLLMENT", "[]")),
                    json.loads(os.environ.get("INFRAOPS_LOCAL_MODEL_FINETUNE_EXAMPLES", "[]")),
                    json.loads(os.environ.get("INFRAOPS_LOCAL_MODEL_FINETUNE_PROVENANCE", "{}")),
                )
        except Exception as exc:
            log_worker_failure('local_model_finetune', exc)
        time.sleep(600)
