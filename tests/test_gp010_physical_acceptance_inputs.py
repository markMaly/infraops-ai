import unittest
from unittest.mock import patch

from resolver.mikrotik_physical_acceptance import mikrotik_physical_write_accepted


class PhysicalAcceptanceInputTests(unittest.TestCase):
    def test_invalid_inputs_never_open_acceptance_file(self):
        valid = "a" * 64
        path = "/etc/infraops/test-acceptance.json"
        cases = [
            ("invalid", path, 1000),
            ("A" * 64, path, 1000),
            (valid, "relative.json", 1000),
            (valid, "", 1000),
            (valid, path, True),
            (valid, path, -1),
            (valid, path, float("nan")),
            (valid, path, float("inf")),
            (valid, path, "1000"),
        ]
        for contract, filename, now in cases:
            with self.subTest(contract=contract, filename=filename, now=now):
                with patch("resolver.mikrotik_physical_acceptance.os.open") as opener:
                    self.assertFalse(mikrotik_physical_write_accepted(contract, filename, now))
                    opener.assert_not_called()
