"""v2.38 must wire session cookie respond() headers and auth routes on staged agents."""
from __future__ import annotations

import importlib.util
import json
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
        self.assertEqual(manifest["latest"], "2.38")
        versions = {row["version"] for row in manifest["upgrades"]}
        self.assertIn("2.38", versions)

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


if __name__ == "__main__":
    unittest.main()
