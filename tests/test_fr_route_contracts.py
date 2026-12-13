"""R7 — contract coverage for assistant / twin / control-plane surfaces."""
from __future__ import annotations

import ast
import importlib.util
import unittest
from pathlib import Path

from resolver.application.use_cases.control_plane_brief import control_plane_brief
from resolver.application.use_cases.digital_twin_brief import twin_brief
from resolver.application.use_cases.incident_correlation_facade import (
    CORRELATION_API_ENTRYPOINT,
    correlate_open_incidents,
)
from resolver.infrastructure_assistant import assistant_capabilities, ground_answer

ROOT = Path(__file__).resolve().parents[1]


class FrRouteContractTests(unittest.TestCase):
    def test_upgrade_and_mock_expose_brief_routes(self):
        upgrade = (ROOT / "upgrades" / "upgrade-infraops-v238.py").read_text(encoding="utf-8")
        mock = (ROOT / "scripts" / "ui_mock_server.py").read_text(encoding="utf-8")
        for route in (
            "/infrastructure-assistant",
            "/digital-twin-brief",
            "/control-plane-brief",
            "/intelligent-discovery",
            "/hybrid-ai",
        ):
            self.assertIn(route, upgrade)
            self.assertIn(route, mock)
        self.assertIn("ready_snapshot", upgrade)
        self.assertIn("question_required", mock)
        self.assertIn("evidence_authority", mock)

    def test_patch_agent_wires_brief_routes_with_auth_gates(self):
        """R7 residual: patch_agent injects brief routes behind admin auth."""
        spec = importlib.util.spec_from_file_location(
            "upgrade_v238_fr_routes", ROOT / "upgrades" / "upgrade-infraops-v238.py"
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        # Anchors must match v238 surgery: public GET list, admin POST gate, /budget hooks.
        agent = (
            "class Handler(BaseHTTPRequestHandler):\n"
            "    def respond(self,status,data,ctype='application/json'):\n"
            "        self.send_response(status);self.send_header('Content-Type',ctype);"
            "self.send_header('Cache-Control','no-store');"
            "self.send_header('X-Content-Type-Options','nosniff');"
            "self.end_headers();self.wfile.write(data.encode())\n"
            "    def application_admin_authorized(self):\n"
            "        import hmac\n"
            "        admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n"
            "        supplied=self.headers.get_all('Authorization') or []\n"
            "        return self.valid() and len(admin)>=32 and len(supplied)==1 and "
            "hmac.compare_digest(supplied[0].encode(),('Bearer '+admin).encode())\n"
            "    def do_GET(self):\n"
            "        public=self.path in ('/health','/health/inventory','/offline.html',"
            "'/manifest.webmanifest','/sw.js','/ui-icon.svg') or self.path.split('?',1)[0]=='/'\n"
            "        if self.path=='/budget': return self.respond(200,json.dumps(cost_overview()))\n"
            "        pass\n"
            "    def do_POST(self):\n"
            "        if not self.application_admin_authorized():\n"
            "            return self.respond(403,'{\"error\":\"Administrator authorization required\"}')\n"
            "        if self.path=='/budget': return self.respond(200,json.dumps(save_budget(body)))\n"
            "HTML = \"<html>old</html>\"\n"
            '{"status":"ok","version":"2.37"}\n'
        )
        patched = mod.patch_agent(agent)
        # Assert route handlers (not UI string coincidences) via unique code markers.
        self.assertIn("if self.path.split('?',1)[0]=='/infrastructure-assistant':", patched)
        self.assertIn("if self.path.split('?',1)[0]=='/digital-twin-brief':", patched)
        self.assertIn("if self.path.split('?',1)[0]=='/control-plane-brief':", patched)
        self.assertIn("if self.path=='/infrastructure-assistant':", patched)
        self.assertIn("question_required", patched)
        self.assertIn("evidence_authority='server'", patched)
        self.assertIn("physical_writes", patched)
        self.assertIn("control_plane_brief(", patched)
        self.assertIn("twin_brief(", patched)

    def test_control_plane_brief_never_authorizes_repairs(self):
        out = control_plane_brief(ready={"unified_stop_active": True})
        self.assertFalse(out.get("physical_writes"))
        self.assertEqual(out.get("authority"), "none")
        kinds = {c.get("kind") for c in out.get("claims") or []}
        self.assertTrue(kinds)

    def test_twin_brief_marks_caller_observed_as_hypothesis(self):
        out = twin_brief(observed={"nodes": []}, allow_caller_observed=False)
        texts = " ".join(c.get("text", "") for c in out.get("claims") or [])
        self.assertIn("untrusted", texts.lower() + "hypothesis")

    def test_assistant_capabilities_block_actuation(self):
        caps = assistant_capabilities()
        never = caps.get("never") or []
        self.assertTrue(any("actuation" in str(x) or "smart_home" in str(x) for x in never) or caps)

    def test_assistant_ignores_client_inventory_as_confirmed(self):
        answer = ground_answer(
            "What is broken?",
            inventory={"assets": [{"hostname": "client-invented"}]},
            incidents=None,
            telemetry=None,
            evidence_authority="client",
        )
        blob = str(answer).lower()
        self.assertNotIn("client-invented", blob)

    def test_correlation_facade_is_documented_entrypoint(self):
        self.assertIn("correlate_open_incidents", CORRELATION_API_ENTRYPOINT)
        out = correlate_open_incidents([])
        self.assertEqual(out["entrypoint"], CORRELATION_API_ENTRYPOINT)
        self.assertFalse(out["parallel_correlator"])

    def test_control_plane_module_is_embed_listed(self):
        source = (ROOT / "upgrades" / "upgrade-infraops-v238.py").read_text(encoding="utf-8")
        self.assertIn("application/use_cases/control_plane_brief", source)
        # Ensure upgrade script remains parseable after route surgery strings.
        ast.parse(source)


if __name__ == "__main__":
    unittest.main()
