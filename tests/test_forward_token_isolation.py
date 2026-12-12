import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from resolver.production_device_adapters import production_dispatch_token,forward_step_token_authorized
from resolver.forward_recovery import sequence_schema
from resolver.recovery_orchestration import recovery_reservation_schema

class ForwardTokenIsolationTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"agent.sqlite"
        self.db.touch(mode=0o600)
        self.target="service:dns1"
        self.dispatch="a"*64
        self.env={"INFRAOPS_AGENT_STOP_DATABASE":str(self.db),"INFRAOPS_EXECUTOR_FORWARD_RECOVERY":"1","INFRAOPS_REQUIRE_DEVICE_FENCING":"1"}
        with sqlite3.connect(self.db) as db:
            recovery_reservation_schema(db)
            sequence_schema(db)
            db.execute("CREATE TABLE resolver_cases (id TEXT PRIMARY KEY,generation INTEGER,phase TEXT,grafana TEXT,attempts INTEGER,operation TEXT)")
            db.execute("INSERT INTO resolver_cases VALUES ('case',1,'dispatching','firing',1,NULL)")
            db.execute("CREATE TABLE resolver_settings (id INTEGER PRIMARY KEY,data TEXT)")
            db.execute("INSERT INTO resolver_settings VALUES (1,?)",(json.dumps({"auto_mode":"full","emergency_stop":False}),))
            db.execute("CREATE TABLE forward_sequence_bindings (sequence_id TEXT PRIMARY KEY,incident TEXT NOT NULL,generation INTEGER NOT NULL,targets TEXT NOT NULL)")
            db.execute("INSERT INTO recovery_sequences VALUES (?,'contract','claimed',0,1)",("s"*64,))
            db.execute("INSERT INTO recovery_sequence_steps VALUES (?,0,?,?,1)",("s"*64,self.dispatch,"claimed"))
            db.execute("INSERT INTO forward_sequence_bindings VALUES (?,'case',1,?)",("s"*64,json.dumps({"dns1":self.target},sort_keys=True,separators=(",",":"))))
            token=db.execute("INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed) VALUES (?,'case',1,?,'forward_claimed',1)",(self.target,self.dispatch)).lastrowid
            db.execute(
                "INSERT INTO forward_step_tokens(dispatch,target,token,sequence_id,step,logical_step,operation) VALUES (?,?,?,?,0,'dns1','start')",
                (self.dispatch,self.target,token,"s"*64),
            )

    def test_ordinary_write_never_consumes_forward_token(self):
        with patch.dict(os.environ,self.env,clear=False),patch("resolver.production_device_adapters.trusted_agent_database",return_value=True):
            with self.assertRaises(ValueError):
                production_dispatch_token(self.target,self.dispatch)
            with self.assertRaises(ValueError):
                production_dispatch_token(self.target,self.dispatch,forward_only=False)

    def test_forward_only_reads_exact_forward_token(self):
        with patch.dict(os.environ,self.env,clear=False),patch("resolver.production_device_adapters.trusted_agent_database",return_value=True):
            token=production_dispatch_token(self.target,self.dispatch,forward_only=True)
            self.assertEqual(token,1)
            self.assertTrue(forward_step_token_authorized(self.target,self.dispatch))
            self.assertFalse(forward_step_token_authorized("service:dns2",self.dispatch))
            self.assertFalse(forward_step_token_authorized(self.target,"b"*64))

    def test_ordinary_reservation_does_not_authorize_forward(self):
        with sqlite3.connect(self.db) as db:
            db.execute("DELETE FROM forward_step_tokens")
            db.execute("DELETE FROM recovery_reservation_history")
            db.execute("DELETE FROM recovery_sequences")
            db.execute("DELETE FROM forward_sequence_bindings")
            db.execute("INSERT INTO recovery_reservations VALUES (?,'case',1,?,1,'claimed')",(self.target,self.dispatch))
            db.execute("INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed) VALUES (?,'case',1,?,'claimed',1)",(self.target,self.dispatch))
        with patch.dict(os.environ,self.env,clear=False),patch("resolver.production_device_adapters.trusted_agent_database",return_value=True):
            self.assertEqual(production_dispatch_token(self.target,self.dispatch),1)
            with self.assertRaises(ValueError):
                production_dispatch_token(self.target,self.dispatch,forward_only=True)
            self.assertFalse(forward_step_token_authorized(self.target,self.dispatch))
