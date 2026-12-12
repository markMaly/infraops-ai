"""§17: auto_deploy must enforce unified software-install gates before mutate."""
from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]


class AutoDeployGateEnforcementTests(unittest.TestCase):
    def test_expired_or_mismatched_authorization_blocked_by_unified_gates(self):
        from scripts import deployment_gates as gates

        gate = gates.evaluate_software_install_gates(
            signature_ok=True,
            authorization={
                "authorized": False,
                "reason": "authorization_expired",
                "scope": "software_install_only",
                "physical_writes": False,
            },
            preflight_decision="GO",
            readiness_decision=None,
        )
        self.assertEqual(gate["decision"], "NO_GO")
        self.assertIn("release_authorization", gate["failed"])

        gate2 = gates.evaluate_software_install_gates(
            signature_ok=True,
            authorization={
                "authorized": False,
                "reason": "commit_mismatch",
                "scope": "software_install_only",
                "physical_writes": False,
                "candidate": "b" * 40,
                "authorized_commit": "a" * 40,
            },
            preflight_decision="GO",
            readiness_decision=None,
        )
        self.assertEqual(gate2["decision"], "NO_GO")

    def test_auto_deploy_source_shares_apply_authorized_plan(self):
        source = (ROOT / "scripts" / "auto_deploy.py").read_text(encoding="utf-8")
        self.assertIn("apply_authorized_plan", source)
        self.assertIn("verify_signers_file", source)
        self.assertIn("verify_candidate_authorized", source)
        self.assertIn("deploy_readiness_checklist", source)
        self.assertIn("resolve_production_config_path", source)
        self.assertIn("/root/infraops-production.config.json", source)
        deploy_src = (ROOT / "scripts" / "deploy.py").read_text(encoding="utf-8")
        self.assertIn("evaluate_software_install_gates", deploy_src)
        self.assertIn("ApplyLock", deploy_src)

    def test_auto_deploy_gate_failure_skips_prepare(self):
        deploy_spec = importlib.util.spec_from_file_location(
            "deploy", ROOT / "scripts" / "deploy.py"
        )
        deploy = importlib.util.module_from_spec(deploy_spec)
        sys.modules["deploy"] = deploy
        deploy_spec.loader.exec_module(deploy)

        auto_spec = importlib.util.spec_from_file_location(
            "auto_deploy_under_test", ROOT / "scripts" / "auto_deploy.py"
        )
        auto = importlib.util.module_from_spec(auto_spec)
        auto_spec.loader.exec_module(auto)

        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            repo = base / "repo"
            repo.mkdir()
            signers = base / "signers"
            authorization = base / "auth.json"
            config_path = base / "config.json"
            state = base / "state.json"
            signers.write_text("ok\n", encoding="utf-8")
            signers.chmod(0o600)
            authorization.write_text("{}", encoding="utf-8")
            authorization.chmod(0o600)
            config_path.write_text("{}", encoding="utf-8")
            state.write_text("{}", encoding="utf-8")
            argv = [
                "auto_deploy",
                "--repo",
                str(repo),
                "--config",
                str(config_path),
                "--signers",
                str(signers),
                "--authorization",
                str(authorization),
            ]
            prepare = mock.Mock()
            lock_file = mock.Mock()
            lock_file.fileno.return_value = 3
            lock_cm = mock.MagicMock()
            lock_cm.__enter__.return_value = lock_file
            lock_cm.__exit__.return_value = False
            gates_mod = mock.Mock(
                verify_signers_file=mock.Mock(return_value=signers),
                evaluate_software_install_gates=mock.Mock(
                    return_value={"decision": "NO_GO", "failed": ["release_authorization"]}
                ),
            )
            auth_mod = mock.Mock(
                verify_candidate_authorized=mock.Mock(
                    return_value={
                        "authorized": False,
                        "reason": "authorization_expired",
                        "scope": "software_install_only",
                        "physical_writes": False,
                    }
                )
            )
            with mock.patch.object(auto.os, "geteuid", return_value=0), mock.patch.object(
                auto.sys, "argv", argv
            ), mock.patch.object(auto, "root_owned"), mock.patch.object(
                auto.deploy,
                "load_config",
                return_value={
                    "state_path": str(state),
                    "backup_root": str(base / "backups"),
                    "agent_path": str(base / "app.py"),
                    "executor_path": str(base / "exec.py"),
                    "command_cwd": str(base),
                },
            ), mock.patch.object(auto.deploy, "private_file"), mock.patch.object(
                auto.deploy, "validate_database_paths", return_value=[]
            ), mock.patch.object(
                auto.deploy, "validate_executor_ledgers", return_value=[]
            ), mock.patch.object(auto, "open_poll_lock", return_value=lock_cm), mock.patch.object(
                auto.fcntl, "flock"
            ), mock.patch.object(
                auto.deploy, "signed_git", side_effect=[b"", (b"a" * 40)]
            ), mock.patch.object(auto.deploy, "require_no_pending"), mock.patch.object(
                auto, "verify_signed_revision"
            ), mock.patch.object(auto.deploy, "prepare", prepare), mock.patch.dict(
                sys.modules,
                {"release_authorization": auth_mod, "deployment_gates": gates_mod},
            ):
                with self.assertRaises(SystemExit) as ctx:
                    try:
                        auto.main()
                    except PermissionError as exc:
                        # Unified preflight admits before software gates; either
                        # preflight_failed:* or software_install_gates_blocked aborts.
                        msg = str(exc)
                        self.assertTrue(
                            "release_authorization_required" in msg
                            or "software_install_gates_blocked" in msg
                            or "preflight_failed" in msg
                            or "preflight_not_admitted" in msg,
                            msg,
                        )
                        raise SystemExit(1) from exc
                self.assertEqual(ctx.exception.code, 1)
            prepare.assert_not_called()


if __name__ == "__main__":
    unittest.main()
