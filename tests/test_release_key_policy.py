import base64
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import trusted_release_provenance as provenance


class PinTests(unittest.TestCase):
    @patch.object(provenance.time, "time", return_value=100)
    def test_inactive_or_shared_pins_fail_closed(self, clock):
        key = base64.b64encode(bytes(range(32))).decode()
        rule = dict(not_before=90, expires_at=101, revoked=False)
        data = dict(kind="provenance_trust_roots_v1", forbid_env_only_trust_roots=True,
                    provenance_keys=[key], key_policy={key: rule})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "roots.json"
            path.write_text(json.dumps(data))
            self.assertEqual(provenance.load_pinned_trust_roots(path)["provenance"], {key})
            for change in (dict(acceptance_keys=[key]), dict(key_policy={}), *(
                dict(key_policy={key: dict(rule, **override)}) for override in (
                    dict(expires_at=100), dict(not_before=101), dict(revoked=True),
                    dict(revoked=0), dict(expires_at=None)))):
                with self.subTest(change=change), self.assertRaises(ValueError):
                    path.write_text(json.dumps({**data, **change}))
                    provenance.load_pinned_trust_roots(path)
