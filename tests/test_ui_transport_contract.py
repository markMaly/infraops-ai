import unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
class UiTransportTests(unittest.TestCase):
    def test_api_transport_contract(self):
        ui=(ROOT/'ui/src/api/client.ts').read_text(encoding='utf-8')
        app=(ROOT/'ui/src/app/App.tsx').read_text(encoding='utf-8')
        self.assertIn('/hybrid-ai', app + ui)
        self.assertIn("url.origin !== location.origin", ui)
        self.assertIn('redirect: "error"', ui)
        self.assertIn('credentials: "same-origin"', ui)
        self.assertIn("X-Jarvis-CSRF", ui)
        self.assertIn("/auth/session", ui)
        self.assertNotIn("if(publicPath)token=''", ui)
        self.assertLess(ui.index("response.status === 401"), ui.index("JSON.parse"))
    def test_navigation_offline_contract(self):
        sw=(ROOT/'ui/sw.js').read_text(encoding='utf-8')
        root=sw.split("if (url.pathname === '/' || url.pathname === '/index.html')",1)[1].split("if (!ALLOW_EXACT",1)[0]
        self.assertIn("req.mode !== 'navigate'",root)
        self.assertIn("cache.match('/offline.html')",root)
        self.assertIn("isPublicShellResponse",root)
        self.assertNotIn("cache.put",root)
