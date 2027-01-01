import unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
class UiTransportTests(unittest.TestCase):
    def test_api_transport_contract(self):
        ui=(ROOT/'ui/index.html').read_text(encoding='utf-8')
        request=ui.split('async function requestUncached(path,body,token){',1)[1].split('finally{clearTimeout(timeout);}',1)[0]
        self.assertIn('JARVIS_AI_SNAPSHOT_PATHS', ui)
        self.assertIn('/hybrid-ai', ui)
        self.assertIn('/daily-briefing', ui)
        self.assertIn("url.origin!==location.origin",request)
        self.assertIn("redirect:'error'",request)
        self.assertIn("credentials:'same-origin'",request)
        self.assertIn("X-Jarvis-CSRF",request)
        self.assertIn("/auth/session",request)
        self.assertNotIn("if(publicPath)token=''",request)
        self.assertIn("Outcome unknown; refresh status before retrying.",request)
        self.assertLess(request.index("r.status===401"),request.index("await r.json()"))
    def test_navigation_offline_contract(self):
        sw=(ROOT/'ui/sw.js').read_text(encoding='utf-8')
        root=sw.split("if (url.pathname === '/' || url.pathname === '/index.html')",1)[1].split("if (!ALLOW_EXACT",1)[0]
        self.assertIn("req.mode !== 'navigate'",root)
        self.assertIn("cache.match('/offline.html')",root)
        self.assertIn("isPublicShellResponse",root)
        self.assertNotIn("cache.put",root)
