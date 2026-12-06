"""F93–F98 foundations: awareness, NL investigation, dashboard, briefing, voice, maintenance calendar."""
import tempfile
import unittest
from pathlib import Path

from resolver.personalized_awareness import personalized_awareness_collect, personalized_awareness_enrollment, personalized_awareness_snapshot, project_awareness
from resolver.nl_investigation import nl_investigation_collect, nl_investigation_enrollment, nl_investigation_snapshot, translate_question
from resolver.personal_dashboard import build_personal_dashboard, personal_dashboard_collect, personal_dashboard_enrollment, personal_dashboard_snapshot
from resolver.infrastructure_briefing import generate_briefing, infrastructure_briefing_collect, infrastructure_briefing_enrollment, infrastructure_briefing_snapshot
from resolver.voice_interface import handle_voice_request, voice_interface_collect, voice_interface_enrollment, voice_interface_snapshot
from resolver.maintenance_calendar import maintenance_calendar_collect, maintenance_calendar_enrollment, maintenance_calendar_snapshot, plan_maintenance_calendar


class PersonalizedAwarenessTests(unittest.TestCase):
    def test_no_implicit_authorization_and_expiration(self):
        enrollment = [
            {"fact_id": "wan1", "kind": "preferred_wan", "value": "starlink", "state": "confirmed"},
            {"fact_id": "gpu1", "kind": "planned_hardware", "value": "nvidia_ai_server", "state": "planned"},
            {"fact_id": "old1", "kind": "limitation", "value": "optical_wan", "state": "confirmed", "expires_at": 1},
        ]
        personalized_awareness_enrollment(enrollment)
        projected = project_awareness(enrollment, now=100)
        self.assertFalse(projected["execution_authorization"])
        self.assertEqual(len(projected["confirmed"]), 1)
        self.assertEqual(len(projected["planned"]), 1)
        self.assertEqual(len(projected["expired"]), 1)
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            personalized_awareness_collect(db, enrollment, 100)
            self.assertFalse(personalized_awareness_snapshot(db, 100)["execution_authorization"])


class NlInvestigationTests(unittest.TestCase):
    def test_requires_evidence_no_invention(self):
        enrollment = [{"workflow_id": "zyxel_wifi_slow", "enabled": True}, {"workflow_id": "qnap_health", "enabled": True}]
        nl_investigation_enrollment(enrollment)
        missing = translate_question("Why is my Zyxel Wi-Fi slow?", enrollment, {})
        self.assertTrue(missing["matched"])
        self.assertIsNone(missing["answer"])
        self.assertFalse(missing["invented_data"])
        self.assertEqual(missing["reason"], "missing_evidence")
        ok = translate_question("Is my QNAP storage healthy?", enrollment, {"qnap_storage": {"status": "observed", "summary": "pools healthy", "confidence": "observed", "observed": 50}})
        self.assertEqual(ok["answer"], "pools healthy")
        self.assertFalse(ok["invented_data"])
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            nl_investigation_collect(db, enrollment, "Is my QNAP storage healthy?", {"qnap_storage": {"status": "ok", "summary": "ok"}}, 10)
            self.assertFalse(nl_investigation_snapshot(db, 10)["invented_data"])


class PersonalDashboardTests(unittest.TestCase):
    def test_prioritizes_critical_and_locales(self):
        profile = personal_dashboard_enrollment([{"locale": "sk", "favorites": ["nuc"], "widgets": ["nuc_control_plane", "malachov", "jira_incidents"]}])
        dash = build_personal_dashboard(profile, {
            "incidents": [{"id": "1", "severity": "critical", "summary": "dns"}],
            "recommendations": [{"id": "r1"}],
            "nuc_control_plane": {"status": "ok"},
        })
        self.assertEqual(dash["locale"], "sk")
        self.assertEqual(dash["supported_locales"], ["en", "sk"])
        self.assertTrue(dash["critical_incidents"])
        self.assertEqual(dash["recommendations"], [])
        self.assertFalse(dash["fake_telemetry"])


class InfrastructureBriefingTests(unittest.TestCase):
    def test_suppresses_repetitive_noise(self):
        enrollment = [{"period": "daily", "topics": ["dns_availability", "wan_failovers"], "notify": "digest"}]
        infrastructure_briefing_enrollment(enrollment)
        result = generate_briefing(
            enrollment,
            [
                {"topic": "dns_availability", "fingerprint": "dns1", "summary": "dns1 flap", "severity": "high"},
                {"topic": "dns_availability", "fingerprint": "dns1", "summary": "dns1 flap again", "severity": "high"},
            ],
            previous_fingerprints=["dns1"],
        )
        self.assertEqual(result["findings"], [])
        self.assertTrue(result["repetitive_noise_suppressed"])
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            infrastructure_briefing_collect(db, enrollment, [{"topic": "wan_failovers", "fingerprint": "wan1", "summary": "failover"}], [], 20)
            self.assertEqual(infrastructure_briefing_snapshot(db, 20)["briefings"][0]["period"], "daily")


class VoiceInterfaceTests(unittest.TestCase):
    def test_rejects_writes_and_security(self):
        with self.assertRaises(ValueError):
            voice_interface_enrollment([{"channel": "api", "authenticated": True, "allow_writes": True, "allow_security_actions": False}])
        with self.assertRaises(ValueError):
            voice_interface_enrollment([{"channel": "api", "authenticated": False, "allow_writes": False, "allow_security_actions": False}])
        enrollment = [{"channel": "api", "authenticated": True, "allow_writes": False, "allow_security_actions": False}]
        result = handle_voice_request(enrollment, "read_only_question", "Is Malachov reachable?", {"answer": "Yes, path up"})
        self.assertFalse(result["allow_writes"])
        self.assertFalse(result["allow_security_actions"])
        self.assertEqual(result["spoken"], "Yes, path up")
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            voice_interface_collect(db, enrollment, "operational_summary", "summary", {"summary": "All clear"}, 30)
            self.assertFalse(voice_interface_snapshot(db, 30)["allow_writes"])


class MaintenanceCalendarTests(unittest.TestCase):
    def test_blocks_simultaneous_dns_maintenance(self):
        enrollment = maintenance_calendar_enrollment([
            {"item_id": "t1", "kind": "technitium", "target": "dns1", "window": "sun", "dns_role": "dns1"},
            {"item_id": "t2", "kind": "technitium", "target": "dns2", "window": "sun", "dns_role": "dns2", "jira_enabled": True},
            {"item_id": "u1", "kind": "ubuntu", "target": "nuc", "window": "mon"},
        ])
        plan = plan_maintenance_calendar(enrollment)
        self.assertFalse(plan["simultaneous_dns_maintenance"])
        self.assertFalse(plan["automatic_apply"])
        self.assertTrue(plan["blocked"])
        self.assertTrue(any(i["item_id"] == "u1" for i in plan["planned"]))
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            maintenance_calendar_collect(db, enrollment, {}, 40)
            snap = maintenance_calendar_snapshot(db, 40)
            self.assertFalse(snap["automatic_apply"])
