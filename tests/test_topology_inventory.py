import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from resolver.topology_inventory import topology_inventory, INVENTORY_MENUS

class InventoryTests(unittest.TestCase):
    def test_only_read_counts_and_unavailable_recorded(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"db"
            rpc=Mock(return_value={"exit_code":0,"timed_out":False,"count":3})
            topology_inventory(path,rpc,["core"])
            self.assertEqual(rpc.call_count,len(INVENTORY_MENUS))
            self.assertTrue(all(c.args[0]["_ui"]=="routeros_read" and c.args[0]["mode"]=="count-only" for c in rpc.call_args_list))
            rpc.side_effect=TimeoutError()
            topology_inventory(path,rpc,["core"])
            with sqlite3.connect(path) as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM topology_inventory WHERE status='unavailable' AND count IS NULL").fetchone()[0],len(INVENTORY_MENUS))
