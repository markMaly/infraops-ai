import pathlib
import unittest


class StagingRuntimeGuardTests(unittest.TestCase):
    def test_agent_entrypoint_does_not_patch_safety_gates(self):
        root = pathlib.Path(__file__).resolve().parents[1]
        text = (root / "staging" / "agent_entrypoint.py").read_text(encoding="utf-8")
        self.assertNotIn("mock.patch(", text)
        self.assertNotIn("from unittest.mock", text)
        self.assertNotIn("import unittest.mock", text)
        self.assertIn("runtime_safety_mock_detected", text)
        self.assertIn("pending_admission", text)
        self.assertIn("admitted", text)

    def test_authority_requires_enrollment_contract(self):
        import inspect
        from resolver import recovery_authority

        source = inspect.getsource(recovery_authority.require_write_authority)
        self.assertIn("approved_operation_contract", source)
        self.assertIn("read_only_not_writable", inspect.getsource(recovery_authority))


if __name__ == "__main__":
    unittest.main()
