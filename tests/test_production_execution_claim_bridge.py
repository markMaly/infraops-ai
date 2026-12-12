"""Phase VIII follow-up: production claimed ledger can claim/finalize."""
from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from resolver.execution_admission import claim_execution, finalize_execution


class ProductionExecutionClaimBridgeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "agent.sqlite"
        self.dispatch = "a" * 64
        with sqlite3.connect(self.db) as db:
            db.executescript(
                """
                CREATE TABLE recovery_reservations(
                    target TEXT PRIMARY KEY, incident TEXT NOT NULL, generation INTEGER NOT NULL,
                    dispatch TEXT UNIQUE NOT NULL, created REAL NOT NULL, state TEXT NOT NULL
                );
                CREATE TABLE recovery_reservation_history(
                    seq INTEGER PRIMARY KEY, target TEXT, incident TEXT, generation INTEGER,
                    dispatch TEXT, state TEXT, observed REAL
                );
                CREATE TABLE resolver_cases(
                    id TEXT, generation INTEGER, phase TEXT, grafana TEXT, attempts INTEGER
                );
                INSERT INTO recovery_reservations VALUES
                    ('service:dns1','INC-1',1,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',1000,'claimed');
                INSERT INTO recovery_reservation_history(seq,target,incident,generation,dispatch,state,observed)
                    VALUES (9,'service:dns1','INC-1',1,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','claimed',1000);
                INSERT INTO resolver_cases VALUES ('INC-1',1,'dispatching','firing',1);
                """
            )
        self.env = patch.dict(
            os.environ,
            {"INFRAOPS_STAGING": "1", "INFRAOPS_AGENT_DATABASE_UID": "0"},
            clear=False,
        )
        self.env.start()
        self.addCleanup(self.env.stop)

    def test_claim_from_claimed_history_fence_and_finalize(self):
        with patch("resolver.execution_admission.unified_executor_stop_active", return_value=False), patch(
            "resolver.execution_admission.trusted_agent_database", return_value=True
        ):
            claim = claim_execution(
                self.db,
                dispatch=self.dispatch,
                incident="INC-1",
                generation=1,
                target="service:dns1",
                fence_token=9,
                operation="start",
                before_state={"ActiveState": "failed", "InvocationID": "pre"},
                executor_id="production-executor:1",
            )
            self.assertEqual(claim["status"], "claimed", claim)
            finalized = finalize_execution(
                self.db,
                dispatch=self.dispatch,
                outcome="verified_automatic_repair",
                executor_id=claim["executor_id"],
                fence_token=9,
                detail={
                    "applied": True,
                    "independent_verified": True,
                    "verification": {
                        "dispatch": self.dispatch,
                        "incident": "INC-1",
                        "generation": 1,
                        "resource": "service:dns1",
                        "operation": "start",
                        "executor_id": claim["executor_id"],
                        "fence_token": 9,
                        "observed": 1.0,
                        "observed_state": {"ActiveState": "active"},
                    },
                },
            )
        self.assertEqual(finalized["status"], "ok", finalized)
        with sqlite3.connect(self.db) as db:
            claim_state = db.execute(
                "SELECT state FROM recovery_execution_claims WHERE dispatch=?",
                (self.dispatch,),
            ).fetchone()[0]
            fence = db.execute(
                "SELECT state FROM platform_fences WHERE token=?",
                (9,),
            ).fetchone()[0]
        self.assertEqual(claim_state, "resolved")
        self.assertEqual(fence, "released")


if __name__ == "__main__":
    unittest.main()
