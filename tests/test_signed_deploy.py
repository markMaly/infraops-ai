import importlib.util
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("signed_deploy",ROOT/"scripts/deploy.py")
deploy=importlib.util.module_from_spec(spec)
spec.loader.exec_module(deploy)
spec=importlib.util.spec_from_file_location("auto_deploy_test",ROOT/"scripts/auto_deploy.py")
auto=importlib.util.module_from_spec(spec)
with patch.dict(sys.modules,{"deploy":deploy}):
    spec.loader.exec_module(auto)

class SignedDeployTests(unittest.TestCase):
    def test_inherited_git_overrides_not_passed(self):
        with patch.dict(deploy.os.environ,{"GIT_CONFIG_COUNT":"1","GIT_CONFIG_KEY_0":"gpg.ssh.program","GIT_CONFIG_VALUE_0":"/evil","GIT_DIR":"/evil","PATH":"/evil"}),patch.object(deploy,"run") as run:
            deploy.signed_git("/repo","verify-commit","a"*40)
        argv=run.call_args.args[0]
        env=run.call_args.kwargs["env"]
        self.assertEqual(argv[0],"/usr/bin/git")
        self.assertIn("gpg.ssh.program=/usr/bin/ssh-keygen",argv)
        self.assertNotIn("/evil",str(env))
        self.assertEqual(env["GIT_CONFIG_GLOBAL"],"/dev/null")
        self.assertEqual(env["GIT_ALLOW_PROTOCOL"],"https:ssh")
    def test_signature_failure_propagates_and_invalid_ref_rejected(self):
        with patch.object(deploy,"signed_git",side_effect=RuntimeError("signature rejected")) as git:
            with self.assertRaises(ValueError):
                auto.verify_signed_revision("/repo","/signers","--help")
            git.assert_not_called()
            with self.assertRaises(RuntimeError):
                auto.verify_signed_revision("/repo","/signers","a"*40)
            self.assertIn("gpg.minTrustLevel=fully",git.call_args.args)
