import os
import unittest
from unittest.mock import Mock,patch
import test_upgrade_v232 as legacy

class EarlyJiraTests(unittest.TestCase):
    def setUp(self):
        self.fixture=legacy.ResolverTests("test_firing_analysis_then_planning_models_are_separate")
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.env=self.fixture.env
        self.client=Mock()
        self.client.search.return_value=[]
        self.client.create_incident.return_value="OPS-1"
        self.env["resolver_jira_client"]=lambda:self.client
        p=patch.dict(os.environ,{"INFRAOPS_JIRA_ENABLED":"1","INFRAOPS_JIRA_WRITE_ENABLED":"1","INFRAOPS_JIRA_OPEN_ON_FIRING":"1","INFRAOPS_JIRA_ISSUE_TYPE_ID":"10001","INFRAOPS_JIRA_AUTO_CLOSE":"0"})
        p.start()
        self.addCleanup(p.stop)
    def test_open_then_complete_same_ticket(self):
        self.fixture.event()
        self.env["resolver_jira_open"]()
        self.env["resolver_jira_open"]()
        self.client.create_incident.assert_called_once()
        self.fixture.phase("escalated")
        self.env["resolver_jira_publish"]()
        self.client.create_incident.assert_called_once()
        self.assertEqual(self.client.append_episode.call_args.args[0],"OPS-1")
    def test_ambiguous_open_never_creates_second_ticket(self):
        self.fixture.event()
        self.client.create_incident.side_effect=TimeoutError
        self.env["resolver_jira_open"]()
        self.env["resolver_jira_open"]()
        self.fixture.phase("escalated")
        self.env["resolver_jira_publish"]()
        self.client.create_incident.assert_called_once()
        self.client.append_episode.assert_not_called()
    def test_disabled_early_open(self):
        self.fixture.event()
        with patch.dict(os.environ,{"INFRAOPS_JIRA_OPEN_ON_FIRING":"0"}):
            self.env["resolver_jira_open"]()
        self.client.create_incident.assert_not_called()
