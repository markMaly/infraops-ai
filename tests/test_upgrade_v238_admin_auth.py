"""v2.38 must wire session cookie respond() headers and auth routes on staged agents."""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class UpgradeV238Tests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location(
            "upgrade_v238", ROOT / "upgrades" / "upgrade-infraops-v238.py"
        )
        self.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.mod)

    def test_manifest_lists_238(self):
        manifest = json.loads((ROOT / "deploy" / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["latest"], "2.38.1")
        versions = {row["version"] for row in manifest["upgrades"]}
        self.assertIn("2.38", versions)
        self.assertIn("2.38.1", versions)

    def test_patch_extends_status_data_respond_for_cookies(self):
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
            "        pass\n"
            "    def do_POST(self):\n"
            "        if not self.application_admin_authorized():\n"
            "            return self.respond(403,'{\"error\":\"Administrator authorization required\"}')\n"
            "HTML = \"<html>old</html>\"\n"
            '{"status":"ok","version":"2.37"}\n'
        )
        patched = self.mod.patch_agent(agent)
        self.assertIn(
            "def respond(self,status,data,ctype='application/json',headers=None):",
            patched,
        )
        self.assertIn("for item in (headers or []):", patched)
        self.assertIn("/auth/login", patched)
        self.assertIn("headers=headers", patched)
        self.assertIn("clear_csrf_cookie_header", patched)
        self.assertIn('"version":"2.38"', patched)
        self.assertIn("COOKIE_NAME", patched)
        self.assertIn("permission_for_http", patched)
        self.assertIn("path=self.path.split('?',1)[0]", patched)
        self.assertIn("totp_code=", self.mod.AUTH_ROUTE_POST)

    def test_intelligent_embed_includes_worker_helpers(self):
        block = self.mod._intelligent_infrastructure_modules()
        self.assertIn("def log_worker_failure", block)
        self.assertIn("def live_payload_or_skip", block)
        self.assertIn("class RfcSnmpV3Transport", block)
        self.assertIn("class MikrotikRestTransport", block)
        self.assertIn("def hybrid_advisory_execute", block)
        self.assertIn("def capacity_predictions_report", block)
        self.assertIn("def capacity_snapshot", block)
        self.assertIn("def capacity_collect", block)
        self.assertIn("/capacity-predictions", self.mod.V238_INTELLIGENT_GET)
        self.assertNotIn("b\"ISv3\"", block)
        self.assertNotIn("snmpv3_pack_get", block)
        self.assertIn("def discovery_live_collectors", block)
        self.assertIn("def change_impact", block)
        # BUG-FR-043: RouterOS dispatch survives flatten.
        self.assertIn("routeros_topology_dispatch", block)
        # BUG-FR-052: capacity route must not default enabled=True.
        capacity = self.mod.V238_INTELLIGENT_GET.split("/capacity-predictions", 1)[1]
        self.assertIn("enabled=None", capacity)
        self.assertNotIn("enabled=True\n", capacity)
        self.assertNotIn("enabled=True\r", capacity)
        # Flattened package imports become pass — top-level from resolver must be stripped.
        for line in block.splitlines():
            stripped = line.lstrip()
            if stripped.startswith("from resolver.") or stripped.startswith("from ."):
                self.fail(f"unflattened import remains: {stripped}")

    def test_intelligent_routes_gate_on_handler_not_ui_string(self):
        """UI JS contains '/hybrid-ai'; gating on that substring skipped Incident Center."""
        text = (ROOT / "upgrades" / "upgrade-infraops-v238.py").read_text(encoding="utf-8")
        gate_region = text[text.find("# F1/F2/F11"): text.find("# Re-embed JARVIS UI")]
        self.assertIn("if self.path.split('?',1)[0]=='/hybrid-ai':", gate_region)
        self.assertNotIn('if "/hybrid-ai" not in source:', gate_region)

    def test_password_route_mirrors_login_body_gates(self):
        self.assertIn("if self.path=='/auth/password':", self.mod.AUTH_ROUTE_POST)
        self.assertIn("Transfer-Encoding", self.mod.AUTH_ROUTE_POST)
        # Password change must not fall back to load_auth_config().username
        password_section = self.mod.AUTH_ROUTE_POST.split("if self.path=='/auth/password':", 1)[1]
        self.assertIn("session required", password_section)
        self.assertNotIn("load_auth_config().username", password_section)
        login_section = self.mod.AUTH_ROUTE_POST.split("if self.path=='/auth/login':", 1)[1].split(
            "if self.path=='/auth/logout':", 1
        )[0]
        self.assertIn("session.get('session_ttl_seconds')", login_section)
        self.assertNotIn("load_auth_config()", login_section)

    def test_release_generation_works_without_resolver_on_sys_path(self):
        """Security jobs invoke generation with scripts/ on sys.path and no repo root."""
        source = (ROOT / "upgrades" / "upgrade-infraops-v238.py").read_text(encoding="utf-8")
        for line in source.splitlines():
            stripped = line.lstrip()
            if stripped.startswith("from resolver.") or stripped.startswith("import resolver"):
                self.fail(f"upgrade script imports resolver: {stripped}")
        env = os.environ.copy()
        env.pop("PYTHONPATH", None)
        code = """
import importlib.util
import sys
from pathlib import Path
root = Path(%r)
blocked = {"", str(root), str(root / "tests")}
sys.path[:] = [entry for entry in sys.path if entry not in blocked]
sys.path.insert(0, str(root / "scripts"))
path = root / "upgrades" / "upgrade-infraops-v238.py"
spec = importlib.util.spec_from_file_location("upgrade_v238_no_resolver_path", path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
block = mod._intelligent_infrastructure_modules()
assert "DR_EVENT_TYPES = (" in block
assert "backup.artifact_verified" in block
assert "class SqliteEventBus" in block
from release_agent_artifact import generate_release_agent_v238, generate_release_agent_v2381
agent = generate_release_agent_v238()["agent"]
agent_v2381 = generate_release_agent_v2381()["agent"]
assert b"DR_EVENT_TYPES = (" in agent
assert b'"version":"2.38.1"' in agent_v2381 or b'"version": "2.38.1"' in agent_v2381
print("generation_without_resolver_ok")
""" % str(ROOT)
        completed = subprocess.run(
            [sys.executable, "-B", "-c", code],
            cwd=tempfile.gettempdir(),
            env=env,
            text=True,
            capture_output=True,
            timeout=180,
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("generation_without_resolver_ok", completed.stdout)


if __name__ == "__main__":
    unittest.main()
