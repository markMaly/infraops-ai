"""Offline dataset preparation. Metadata is not an instruction-tuning corpus.

No training process, upload or promotion is started by this module.
"""
import hashlib
import json
import os
import re
import sqlite3
import stat
import time
from contextlib import closing
from pathlib import Path
from .infrastructure.persistence.private_file_security import (
    open_windows_private_file,
    windows_private_acl,
)
from .training_manifest_validator import validate_training_manifest

def prepare_training_dataset(database,path,expected_key_id):
    if not isinstance(expected_key_id,str) or not re.fullmatch(r"[a-f0-9]{64}",expected_key_id):
        raise ValueError("Explicit export key epoch required")
    dataset_path = Path(path)
    path_info = None
    if os.name == "nt":
        path_info = dataset_path.lstat()
        if (not stat.S_ISREG(path_info.st_mode) or path_info.st_nlink != 1
                or getattr(path_info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)):
            raise ValueError("Private bounded dataset required")
        windows_private_acl(dataset_path)
        fd = open_windows_private_file(dataset_path)
    else:
        fd = os.open(dataset_path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        info=os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 256*1024*1024
                or (os.name != "nt" and (info.st_uid != os.geteuid() or info.st_mode & 0o077))):
            raise ValueError("Private bounded dataset required")
        manifest=validate_training_manifest(stream,expected_key_id)
        if not manifest["row_count"]:
            raise ValueError("Empty dataset")
        stream.seek(0)
        digest=hashlib.sha256()
        total=0
        while True:
            chunk=stream.read(65536)
            if not chunk:
                break
            total+=len(chunk)
            if total>256*1024*1024:
                raise ValueError("Dataset size limit")
            digest.update(chunk)
        after=os.fstat(stream.fileno())
        if os.name == "nt":
            path_after = dataset_path.lstat()
            initial_path_identity = (path_info.st_dev, path_info.st_ino, path_info.st_size, path_info.st_mtime_ns)
            final_path_identity = (path_after.st_dev, path_after.st_ino, path_after.st_size, path_after.st_mtime_ns)
            handle_before = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
            handle_after = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
            if initial_path_identity != final_path_identity or handle_before != handle_after:
                raise ValueError("Dataset changed during validation")
        elif (info.st_size,info.st_mtime_ns,info.st_ctime_ns)!=(after.st_size,after.st_mtime_ns,after.st_ctime_ns):
            raise ValueError("Dataset changed during validation")
    identity=digest.hexdigest()
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS training_datasets (digest TEXT PRIMARY KEY,manifest TEXT NOT NULL,state TEXT NOT NULL,created REAL NOT NULL)")
        db.execute("INSERT OR IGNORE INTO training_datasets VALUES (?,?,'curation_required',?)",(identity,json.dumps(manifest,sort_keys=True),time.time()))
    return {"dataset":identity,"rows":manifest["row_count"],"state":"curation_required","automatic_training":False,"authority":"none"}

def training_pipeline_snapshot(database):
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='training_datasets' AND type='table'").fetchone():
            return {"datasets":[],"automatic_training":False,"authority":"none"}
        rows=db.execute("SELECT digest,manifest,state,created FROM training_datasets ORDER BY created DESC LIMIT 50").fetchall()
    return {"datasets":[{"digest":d,"rows":json.loads(m)["row_count"],"state":s,"created":t} for d,m,s,t in rows],"automatic_training":False,"authority":"none"}
