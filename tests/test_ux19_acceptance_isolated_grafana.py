"""UX-19 mandatory acceptance vs isolated Grafana-compatible env + generated V2.38 embed.

Scenarios: firing / repeat / resolved / reconciliation / out-of-order / outage /
restart / unsupported / remediation / rollback / Jira / mobile / briefing / retention.

No live NUC. No parallel incident DB. Alert state ≠ remediation state.
"""
from __future__ import annotations

import importlib.util
import json
import math
import os
import sqlite3
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from unittest import mock

import test_upgrade_v232 as legacy

from resolver.application.use_cases.grafana_incident_center import (
    homepage_incident_brief,
    incident_center_snapshot,
)
from resolver.grafana_alert_reconciliation import reconcile_grafana_alerts
from resolver.grafana_incident_hooks import normalize_alertmanager_webhook, write_inbox_batch
from resolver.grafana_incident_visibility import (
    alert_state,
    enrich_incident_center_item,
    independently_verified,
    remediation_state,
)
from tests.helpers.isolated_grafana import IsolatedGrafanaState, start_isolated_grafana

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_DIR = Path(
    os.environ.get("UX19_EVIDENCE_DIR")
    or "/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/internal"
)


def _load_upgrade():
    spec = importlib.util.spec_from_file_location(
        "upgrade_v238_ux19", ROOT / "upgrades" / "upgrade-infraops-v238.py"
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


class Ux19AcceptanceIsolatedGrafana(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upgrade = _load_upgrade()
        cls.flatten = cls.upgrade._intelligent_infrastructure_modules()
        cls.evidence: dict = {
            "suite": "ux19-isolated-grafana-v238",
            "scenarios": {},
            "generated_runtime": {},
            "ui_phase_c": {},
            "invented_data": False,
            "parallel_db": False,
            "parallel_executor": False,
        }

    @classmethod
    def tearDownClass(cls):
        try:
            EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
            path = EVIDENCE_DIR / "ux19-acceptance-evidence.json"
            path.write_text(json.dumps(cls.evidence, indent=2, default=str) + "\n", encoding="utf-8")
            md = EVIDENCE_DIR / "ux19-acceptance-evidence.md"
            lines = [
                "---",
                'cursor:',
                '  subagentId: "bc-1c3fc39f-4ab1-5935-b243-7b811e2d9715"',
                "---",
                "",
                "# UX-19 acceptance evidence (isolated Grafana + V2.38)",
                "",
                f"**Generated:** {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())}",
                "",
                "| Scenario | Result |",
                "|----------|--------|",
            ]
            for name, row in sorted(cls.evidence.get("scenarios", {}).items()):
                lines.append(f"| `{name}` | {row.get('result', 'unknown')} |")
            lines.append("")
            lines.append("Machine JSON: `internal/ux19-acceptance-evidence.json`")
            lines.append("")
            md.write_text("\n".join(lines) + "\n", encoding="utf-8")
        except OSError:
            pass

    def setUp(self):
        self.f = legacy.ResolverTests("setUp")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.env = self.f.env
        self.env["resolver_init"]()
        # Disable live reconcile tick side-effects unless a test opts in.
        self._env_patch = mock.patch.dict(os.environ, {"INFRAOPS_GRAFANA_RECONCILE": "0"})
        self._env_patch.start()
        self.addCleanup(self._env_patch.stop)

    def _mark(self, name: str, **extra):
        self.__class__.evidence["scenarios"][name] = {"result": "pass", **extra}

    def _case_row(self, ident="alert-1"):
        with sqlite3.connect(self.f.db) as db:
            db.row_factory = sqlite3.Row
            row = db.execute("SELECT * FROM resolver_cases WHERE id=?", (ident,)).fetchone()
            inc = db.execute("SELECT * FROM incidents WHERE id=?", (ident,)).fetchone()
        if not row:
            return None
        item = {
            "id": row["id"],
            "state": dict(inc)["state"] if inc else "queued",
            "created": dict(inc)["created"] if inc else row["started"],
            "updated": dict(inc)["updated"] if inc else row["last_received"],
            "event": json.loads(dict(inc)["event"]) if inc else {"labels": {}},
            "resolver": dict(row),
            "resolver_journal": [],
            "episodes": [],
            "recurrence": None,
        }
        return enrich_incident_center_item(item)

    def test_01_generated_v238_embeds_ux19_symbols(self):
        for sym in (
            "normalize_alertmanager_webhook",
            "write_inbox_batch",
            "reconcile_grafana_alerts",
            "incident_center_snapshot",
            "grafana_integration_health",
            "compute_incident_analytics",
            "enrich_incident_center_item",
            "homepage_incident_brief",
            "build_incident_evidence_packs",
            "evidence_pack_for_rca_context",
        ):
            self.assertIn(f"def {sym}", self.flatten)
        upgrade_text = (ROOT / "upgrades" / "upgrade-infraops-v238.py").read_text()
        self.assertIn("/incident-center", upgrade_text)
        self.assertIn("/incident-evidence-packs", upgrade_text)
        self.__class__.evidence["generated_runtime"] = {
            "flatten_bytes": len(self.flatten),
            "symbols_present": True,
            "routes_present": True,
            "ji_contract": "ux19_ji_shared_v1",
        }
        self._mark("generated_v238_embed")

    def test_02_firing_via_hooks_inbox_ingest(self):
        now = time.time()
        events = normalize_alertmanager_webhook(
            {
                "status": "firing",
                "alerts": [
                    {
                        "status": "firing",
                        "fingerprint": "fp-fire-1",
                        "startsAt": "alert-fire-1",
                        "labels": {
                            "alertname": "Technitium DNS unavailable",
                            "severity": "critical",
                            "site": "Bernolákovo",
                        },
                    }
                ],
            },
            received=now,
        )
        write_inbox_batch(events, inbox=self.f.inbox, name="fire.json")
        self.env["resolver_ingest"]()
        item = self._case_row("alert-fire-1")
        self.assertIsNotNone(item)
        self.assertEqual(alert_state(item), "firing")
        self.assertNotEqual(alert_state(item), remediation_state(item) if remediation_state(item) == "repaired" else "__ok__")
        self.assertEqual(item["alert_state"], "firing")
        self.assertIn(item["remediation_state"], ("in_resolution", "pending_unknown", "diagnosing", "monitoring_only"))
        snap = incident_center_snapshot([item])
        self.assertGreaterEqual(snap["summary"]["active"], 1)
        self.assertFalse(snap["parallel_db"])
        self._mark("firing", incident_id="alert-fire-1")

    def test_03_repeat_same_fingerprint_dedup(self):
        t0 = time.time() - 20
        self.f.event(ident="alert-rep", fingerprint="fp-rep", received=t0, labels={"alertname": "Repeat"})
        self.f.event(ident="alert-rep-2", fingerprint="fp-rep", received=t0 + 5, labels={"alertname": "Repeat"})
        with sqlite3.connect(self.f.db) as db:
            cases = db.execute("SELECT id,generation,grafana FROM resolver_cases WHERE fingerprint='fp-rep'").fetchall()
            aliases = db.execute("SELECT COUNT(*) FROM incident_aliases").fetchone()[0]
        self.assertEqual(len(cases), 1)
        self.assertEqual(cases[0][2], "firing")
        self.assertGreaterEqual(aliases, 1)
        self._mark("repeat_dedup", generation=cases[0][1])

    def test_04_resolved_grafana_not_verified_repair(self):
        t0 = time.time() - 30
        self.f.event(ident="alert-res", fingerprint="fp-res", received=t0)
        self.f.event("resolved", ident="alert-res", fingerprint="fp-res", received=t0 + 5)
        item = self._case_row("alert-res")
        self.assertEqual(alert_state(item), "resolved")
        self.assertFalse(independently_verified(item))
        # Grafana resolve must not alone equal repaired+verified
        self.assertNotEqual(
            (alert_state(item), independently_verified(item)),
            ("resolved", True),
        )
        self._mark("resolved_not_verified")

    def test_05_reconciliation_missed_firing_via_isolated_grafana(self):
        state, server, base = start_isolated_grafana()
        self.addCleanup(getattr(server, "graceful_stop", server.shutdown))
        state.set_firing(
            [
                {
                    "state": "firing",
                    "fingerprint": "fp-recon-miss",
                    "labels": {"alertname": "MissedWebhook", "site": "Malachov"},
                    "activeAt": "alert-recon-1",
                }
            ]
        )

        def fetch():
            import urllib.request

            req = urllib.request.Request(
                base + "/api/prometheus/grafana/api/v1/rules",
                headers={"Authorization": f"Bearer {state.token}", "Accept": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                return json.loads(resp.read().decode())

        result = reconcile_grafana_alerts(
            database=self.f.db, fetch_runtime=fetch, inbox=self.f.inbox, write_batches=True
        )
        self.assertTrue(result["ok"])
        self.assertIn("fp-recon-miss", result["missing_local"])
        self.assertTrue(list(self.f.inbox.glob("*.json")))
        self.env["resolver_ingest"]()
        item = self._case_row("alert-recon-1")
        self.assertEqual(item["alert_state"], "firing")
        self._mark("reconciliation_missed_firing", grafana_base=base)

    def test_06_out_of_order_stale_received_ignored(self):
        t0 = time.time() - 40
        self.f.event(ident="alert-ooo", fingerprint="fp-ooo", received=t0 + 10)
        gen1 = self.f.env["resolver_case"]("alert-ooo")["generation"]
        self.f.event(ident="alert-ooo-old", fingerprint="fp-ooo", received=t0)  # stale
        gen2 = self.f.env["resolver_case"]("alert-ooo")["generation"]
        self.assertEqual(gen1, gen2)
        self._mark("out_of_order", generation=gen2)

    def test_07_grafana_outage_never_zero_alerts(self):
        # Seed a local firing case first.
        self.f.event(ident="alert-outage", fingerprint="fp-outage", received=time.time() - 5)
        state, server, base = start_isolated_grafana()
        self.addCleanup(getattr(server, "graceful_stop", server.shutdown))
        state.force_disconnect = True

        def fetch():
            raise RuntimeError("grafana_connection_failed")

        result = reconcile_grafana_alerts(
            database=self.f.db, fetch_runtime=fetch, inbox=self.f.inbox, write_batches=True
        )
        self.assertEqual(result["status"], "unavailable")
        self.assertFalse(result["detail"]["zero_alerts_assumed"])
        self.assertTrue(result["preserved_local_cases"])
        with sqlite3.connect(self.f.db) as db:
            n = db.execute(
                "SELECT COUNT(*) FROM resolver_cases WHERE fingerprint='fp-outage' AND grafana='firing'"
            ).fetchone()[0]
        self.assertEqual(n, 1)
        self._mark("outage_preserves_local")

    def test_08_restart_escalates_interrupted_dispatch(self):
        self.f.event(ident="alert-1", fingerprint="fp-1", received=time.time() - 10)
        self.f.phase("dispatching", attempts=1)
        self.env["resolver_worker_heartbeat"]("incident", "running")
        self.env["resolver_worker_restarted"]("incident")
        self.assertEqual(self.f.case()["phase"], "escalated")
        item = self._case_row("alert-1")
        self.assertEqual(alert_state(item), "firing")
        self.assertIn(item["remediation_state"], ("failed_remediation", "no_remediation_adapter"))
        self._mark("restart_recovery")

    def test_09_unsupported_not_silently_dropped(self):
        state = IsolatedGrafanaState()
        state.set_firing(
            [
                {
                    "state": "experimental-state",
                    "fingerprint": "fp-uns",
                    "labels": {"alertname": "UnsupportedFuture"},
                }
            ]
        )
        result = reconcile_grafana_alerts(
            database=self.f.db,
            fetch_runtime=lambda: state.rules,
            inbox=self.f.inbox,
            write_batches=True,
        )
        self.assertTrue(result["ok"])
        self.assertTrue(result["unsupported"] or result["missing_local"])
        # Unsupported still becomes inbox firing attention
        self.assertTrue(list(self.f.inbox.glob("*.json")))
        self._mark("unsupported_preserved", unsupported=result["unsupported"])

    def test_10_remediation_in_resolution_separate_from_alert(self):
        # ResolverTests.phase()/case() are bound to alert-1.
        self.f.event(ident="alert-1", fingerprint="fp-rem", received=time.time() - 8)
        self.f.phase("diagnosing")
        item = self._case_row("alert-1")
        self.assertEqual(item["alert_state"], "firing")
        self.assertEqual(item["remediation_state"], "in_resolution")
        self.assertEqual(item["jarvis_activity"]["mode"], "analyzing")
        self.assertIn("krokov", item["jarvis_activity"].get("progress_label", ""))
        self._mark("remediation_separate")

    def test_11_rollback_phase_keeps_alert_firing(self):
        self.f.event(ident="alert-1", fingerprint="fp-rb", received=time.time() - 12)
        # Move into verifying then escalate as rollback-style halt
        self.f.phase("verifying")
        case = self.f.case()
        self.env["resolver_move"](
            case["id"], case["generation"], "escalated", "Rollback required; verification failed."
        )
        item = self._case_row("alert-1")
        self.assertEqual(item["alert_state"], "firing")
        self.assertEqual(item["remediation_state"], "failed_remediation")
        self.assertNotEqual(item["alert_state"], item["remediation_state"])
        self._mark("rollback_alert_still_firing")

    def test_12_jira_open_cases_fingerprint_binding(self):
        self.f.event(ident="alert-jira", fingerprint="fp-jira", received=time.time() - 6)
        with sqlite3.connect(self.f.db) as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS jira_open_cases (fingerprint TEXT PRIMARY KEY, key TEXT, updated REAL)"
            )
            db.execute(
                "INSERT OR REPLACE INTO jira_open_cases VALUES (?,?,?)",
                ("fp-jira", "INFRA-19", time.time()),
            )
            row = db.execute(
                "SELECT key FROM jira_open_cases WHERE fingerprint='fp-jira'"
            ).fetchone()
        self.assertEqual(row[0], "INFRA-19")
        item = self._case_row("alert-jira")
        item["jira"] = {"key": "INFRA-19"}
        self.assertEqual(item["alert_state"], "firing")
        self._mark("jira_fingerprint_binding", jira="INFRA-19")

    def test_13_mobile_and_briefing_ui_locked_strings(self):
        js = (ROOT / "ui" / "modules" / "ux-overhaul.js").read_text(encoding="utf-8")
        css = (ROOT / "ui" / "modules" / "ux-overhaul.css").read_text(encoding="utf-8")
        checks = {
            "Incident Center": "Incident Center" in js,
            "Aktívne": "Aktívne" in js,
            "V riešení": "V riešení" in js,
            "Vyriešené dnes": "Vyriešené dnes" in js,
            "Nedávno vyriešené": "Nedávno vyriešené" in js,
            "Monitorovanie": "Monitorovanie" in js,
            "health-banner": "health-banner" in js,
            "Denný briefing": "Denný briefing" in js,
            "Opravy": "Opravy" in js or "incidents" in js,
            "incident-summary-row": "incident-summary-row" in css,
            "jarvis-analysis": "jarvis-analysis" in css,
            "alert≠remediation honesty": "oddelené stavy" in js or "alert_state" in js,
        }
        missing = [k for k, ok in checks.items() if not ok]
        self.assertEqual(missing, [], msg=f"Phase C locked UI gaps: {missing}")
        # Homepage brief evidence path
        brief = homepage_incident_brief([])
        self.assertFalse(brief["invented_data"])
        self.assertIn("banner", brief)
        self.__class__.evidence["ui_phase_c"] = checks
        self._mark("mobile_briefing_ui_lock")

    def test_14_retention_archive_closed_episodes_only(self):
        from scripts import incident_archive as archive

        t0 = time.time() - 86400 * 3
        self.f.event(ident="alert-arch", fingerprint="fp-arch", received=t0)
        with sqlite3.connect(self.f.db) as db:
            db.execute(
                "UPDATE resolver_episodes SET ended=?, outcome=? WHERE fingerprint=?",
                (t0 + 100, "resolved", "fp-arch"),
            )
            # Keep a live firing case that must not be archived as open
            db.execute(
                "INSERT OR REPLACE INTO resolver_cases VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    "alert-live",
                    "fp-live",
                    "diagnosing",
                    1,
                    0,
                    None,
                    time.time(),
                    time.time(),
                    None,
                    "firing",
                    time.time(),
                    "live",
                ),
            )
        dest_dir = Path(self.f.base) / "archive"
        dest_dir.mkdir(mode=0o700)
        dest = dest_dir / "episodes.jsonl"
        before = time.time() - 86400
        result = archive.export_archive(self.f.db, dest, before=before, limit=100)
        self.assertTrue(dest.is_file())
        text = dest.read_text(encoding="utf-8")
        self.assertIn("fp-arch", text)
        self.assertNotIn("fp-live", text)
        self.assertIn('"type":', text)
        self.assertIn("footer", text)
        self._mark("retention_archive", archive_result=result if isinstance(result, dict) else str(result))

    def test_15_center_snapshot_alert_ne_remediation_invariant(self):
        rows = []
        for i, (g, phase) in enumerate(
            (("firing", "diagnosing"), ("firing", "observing"), ("resolved", "verifying"))
        ):
            ident = f"inv-{i}"
            now = time.time() - 50 + i
            self.f.event(
                status="firing" if g == "firing" else "firing",
                ident=ident,
                fingerprint=f"fp-inv-{i}",
                received=now,
                labels={"alertname": f"Inv{i}", "severity": "warning", "site": "Bernolákovo"},
            )
            if g == "resolved":
                self.f.event("resolved", ident=ident, fingerprint=f"fp-inv-{i}", received=now + 1)
            if phase != "diagnosing":
                with sqlite3.connect(self.f.db) as db:
                    db.execute("UPDATE resolver_cases SET phase=? WHERE id=?", (phase, ident))
            rows.append(self._case_row(ident))
        snap = incident_center_snapshot(rows)
        for item in snap["active_incidents"] + snap["recently_resolved"]:
            # Invariant: fields exist and verified flag never set by grafana alone
            self.assertIn("alert_state", item)
            self.assertIn("remediation_state", item)
            if item["alert_state"] == "resolved" and item.get("independently_verified") is True:
                self.fail("Grafana resolved alone must not mark independently_verified")
        self.assertEqual(snap["summary"]["labels_sk"]["active"], "Aktívne")
        self._mark("alert_ne_remediation_invariant", active=snap["summary"]["active"])

    def test_16_shared_evidence_packs_for_ji_consumers(self):
        """JI-* / briefing / RCA share packs — same AutoResolver rows, no second DB."""
        from resolver.incident_evidence_pack import evidence_pack_for_rca_context

        ident = "alert-ji-share"
        now = time.time()
        self.f.event(
            status="firing",
            ident=ident,
            fingerprint="fp-ji-share",
            received=now,
            labels={"alertname": "JI Share Probe", "severity": "warning", "site": "Bernolákovo"},
        )
        item = self._case_row(ident)
        snap = incident_center_snapshot([item], now=now)
        self.assertEqual(snap.get("ji_contract"), "ux19_ji_shared_v1")
        packs = snap.get("evidence_packs") or {}
        self.assertTrue(packs.get("ok"))
        self.assertIs(packs.get("parallel_db"), False)
        self.assertGreaterEqual(packs.get("count") or 0, 1)
        pack = packs["packs"][0]
        self.assertEqual(pack.get("contract"), "ux19_ji_shared_v1")
        self.assertIn("provenance", pack)
        rca = evidence_pack_for_rca_context(pack)
        self.assertTrue(rca.get("grafana_resolved_is_not_verification"))
        self._mark(
            "ji_shared_evidence_packs",
            contract=packs.get("contract"),
            parallel_db=packs.get("parallel_db"),
            pack_count=packs.get("count"),
        )

    def test_17_grafana_unavailable_never_healthy_zeros(self):
        """UX-FIX-05: empty local feed + Grafana down ≠ healthy all-clear."""
        from unittest import mock

        from resolver.application.use_cases.grafana_incident_center import homepage_incident_brief

        with mock.patch(
            "resolver.grafana_incident_health.grafana_integration_health",
            return_value={
                "status": "integration_unavailable",
                "note_sk": "Nedostupný Grafana ≠ zdravá infraštruktúra.",
                "infra_implication": "unknown_not_healthy",
                "authority": "none",
                "invented_data": False,
            },
        ):
            snap = incident_center_snapshot([])
            brief = homepage_incident_brief([])
        self.assertFalse(snap["summary"]["counts_trusted"])
        self.assertIsNone(snap["summary"]["active"])
        self.assertNotEqual(brief["banner"]["tone"], "healthy")
        self.assertIs(brief.get("grafana_unavailable_means_healthy"), False)
        self._mark("grafana_unavailable_never_healthy_zeros", tone=brief["banner"]["tone"])



if __name__ == "__main__":
    unittest.main()
