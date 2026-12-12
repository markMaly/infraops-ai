import unittest
from unittest.mock import patch

from scripts import deploy


class ComposeAgentIdentityTests(unittest.TestCase):
    def test_regular_agent_filter_excludes_webhook_and_oneoff(self):
        agent = "a" * 64
        def docker(argv, **kwargs):
            if argv[1] == "ps":
                self.assertIn("label=com.docker.compose.oneoff=False", argv)
                return b"aaaaaaaaaaaa\n"
            return agent.encode()
        with patch.object(deploy, "run", side_effect=docker):
            self.assertEqual(deploy.resolve_compose_container("infraops-ai", "agent"), agent)

    def test_multiple_regular_agents_still_fail_closed(self):
        def docker(argv, **kwargs):
            if argv[1] == "ps":
                return b"aaaa\nbbbb\n"
            return (argv[-1][0] * 64).encode()
        with patch.object(deploy, "run", side_effect=docker):
            with self.assertRaisesRegex(RuntimeError, "compose_container_ambiguous"):
                deploy.resolve_compose_container("infraops-ai", "agent")

    def test_missing_regular_agent_fails_closed(self):
        with patch.object(deploy, "run", return_value=b""):
            with self.assertRaisesRegex(RuntimeError, "compose_container_missing"):
                deploy.resolve_compose_container("infraops-ai", "agent")
