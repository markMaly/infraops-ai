"""Integration contracts for the opt-in package composition."""
import json
import tempfile
import unittest
from email.message import Message
from unittest.mock import patch

from resolver.bootstrap import agent_handler
from resolver.bootstrap.wiring import bootstrap_application
from scripts.check_jarvis_runtime import check


class Base:
    command = "GET"
    headers = Message()

    def valid(self):
        return True

    def respond(self, status, body):
        return status, json.loads(body)


class AdvisoryBootstrapTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.env = dict(INFRAOPS_DEPLOYMENT="test", INFRAOPS_JARVIS_READ_ONLY="1",
                        INFRAOPS_EVENT_BUS_DB=directory + "/events.sqlite",
                        INFRAOPS_TWIN_MEMORY_DB=directory + "/memory.sqlite")
        self.handler = agent_handler._wrap_handler(Base)()

    def get(self, app, path, *, admin=True, origin=True):
        self.handler.path = path
        with patch.object(agent_handler, "_CONTAINER", app), patch.object(
            self.handler, "_parity_authorized", return_value=origin
        ), patch("resolver.admin_browser_auth.application_admin_authorized", return_value=admin) as auth:
            result = self.handler.do_GET()
            if origin:
                self.assertEqual(auth.call_args.kwargs["permission"], "settings.admin")
            else:
                auth.assert_not_called()
            return result

    def test_isolated_package(self):
        self.assertFalse(check()["production_go"])

    def test_opt_in_and_default(self):
        app = bootstrap_application(environ={"INFRAOPS_DEPLOYMENT": "test"})
        self.assertIsNone(app.advisory)
        self.assertFalse(app.network_wiring["memory_wired"])
        self.assertEqual(self.get(app, "/v1/jarvis/features")[0], 503)

    def test_invalid_configuration(self):
        for overrides in ({"INFRAOPS_TWIN_MEMORY_DB": self.env["INFRAOPS_EVENT_BUS_DB"]},
                          {"INFRAOPS_TWIN_MEMORY_DB": "relative.db"},
                          {"INFRAOPS_EVENT_BUS_DB": ""},
                          {"INFRAOPS_OPERATING_MODE": "live_authorized"},
                          {"INFRAOPS_DEPENDENCIES": '{"starlink":"not-a-list"}'},
                          {"INFRAOPS_DEPENDENCIES": '{"unknown_device":["starlink"]}'},
                          {"INFRAOPS_DEPENDENCIES": '{"starlink":["technitium_dns"],"technitium_dns":["starlink"]}'}):
            with self.subTest(overrides=overrides), self.assertRaises((ValueError, RuntimeError)):
                bootstrap_application(environ={**self.env, **overrides})

    def test_all_advisory_routes_require_both_checks(self):
        app = bootstrap_application(environ=self.env)
        for path in agent_handler._ADVISORY_GET:
            with self.subTest(path=path):
                self.assertEqual(self.get(app, path, origin=False)[0], 401)
                self.assertEqual(self.get(app, path, admin=False)[0], 403)
                status, body = self.get(app, path)
                self.assertEqual(status, 200, body)
                self.assertFalse(body["physical_writes"])
                self.assertEqual(body["authority"], "none")

    def test_without_credentials_real_admin_gate_refuses(self):
        app = bootstrap_application(environ=self.env)
        with patch.object(agent_handler, "_CONTAINER", app), patch.object(
            self.handler, "_parity_authorized", return_value=True
        ):
            self.handler.path = "/v1/jarvis/features"
            self.assertEqual(self.handler.do_GET()[0], 403)

    def test_catalog_alone_is_not_observation(self):
        app = bootstrap_application(environ=self.env)
        with patch.object(agent_handler, "_CONTAINER", app):
            result = agent_handler.network_http_payload("/v1/network/path-loss")
        self.assertEqual(result["twin_memory"], "wired")
        self.assertEqual(result["path_loss"]["confidence"], "unknown")
        self.assertFalse(result["production_go"])

    def test_prediction_uses_same_durable_memory(self):
        app = bootstrap_application(environ=self.env)
        query = "/api/digital-twin/predictive?surface=live_twin_recurrence_prediction&fingerprint=wan"
        self.assertEqual(self.get(app, query)[1]["status"], "unavailable")
        for index in (1, 2):
            app.advisory.twin.predictive.intelligence.remember_incident(
                incident_id=str(index), fingerprint="wan", status="open",
                evidence_ids=(f"obs-{index}",), now=100.0 * index,
            )
        reopened = bootstrap_application(environ=self.env)
        status, response = self.get(reopened, query)
        self.assertEqual(status, 200)
        self.assertEqual(response["status"], "available", response)
        self.assertEqual(response["forecast"]["occurrence_count"], 2)
        self.assertFalse(response["physical_writes"])
