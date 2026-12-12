import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from resolver.operator_config import operator_config_derive,operator_config_save
from resolver.recovery_scenarios import recovery_scenario

class DNSMigrationTests(unittest.TestCase):
    def setUp(self):
        self.key="a"*64
        self.bindings={self.key:{"scenario":"dns-redundancy-v1","contract_sha256":recovery_scenario("dns-redundancy-v1")["contract_sha256"],"targets":{"dns1":"peer-a","dns2":"peer-b"}}}
    def test_preview_preserves_targets_and_old_contract(self):
        result=operator_config_derive("dns_v2_migration_preview",self.bindings)
        self.assertEqual(result["changed"],[self.key])
        self.assertEqual(result["bindings"][self.key]["targets"],self.bindings[self.key]["targets"])
        self.assertEqual(result["bindings"][self.key]["contract_sha256"],recovery_scenario("dns-redundancy-v2")["contract_sha256"])
        self.assertEqual(self.bindings[self.key]["scenario"],"dns-redundancy-v1")
    def test_migration_blocks_active_cases_and_reservations(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"db"
            with sqlite3.connect(path) as db:
                db.execute("CREATE TABLE resolver_cases(phase TEXT)")
                db.execute("CREATE TABLE resolver_settings(id INTEGER,data TEXT)")
                db.execute("INSERT INTO resolver_settings VALUES (1,?)",(json.dumps({"emergency_stop":True}),))
                db.execute("INSERT INTO resolver_cases VALUES ('dispatching')")
            values={"INFRAOPS_FORWARD_RECOVERY_BINDINGS":self.bindings}
            with self.assertRaisesRegex(ValueError,"Active recovery"):
                operator_config_save(path,values)
            with sqlite3.connect(path) as db:
                db.execute("UPDATE resolver_cases SET phase='resolved'")
                db.execute("CREATE TABLE recovery_reservations(target TEXT)")
                db.execute("INSERT INTO recovery_reservations VALUES ('service:dns1')")
            with self.assertRaisesRegex(ValueError,"reconciliation"):
                operator_config_save(path,values)
            with sqlite3.connect(path) as db:
                db.execute("DELETE FROM recovery_reservations")
                db.execute("UPDATE resolver_settings SET data=?",(json.dumps({"emergency_stop":False}),))
            with self.assertRaisesRegex(ValueError,"Emergency Stop"):
                operator_config_save(path,values)
