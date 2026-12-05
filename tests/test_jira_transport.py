import io
import json
import unittest
from unittest.mock import Mock
from resolver.jira_sync import JiraHistory,JiraNoRedirect

class JiraTransportTests(unittest.TestCase):
    def setUp(self):
        self.client=JiraHistory("https://example.atlassian.net","OPS","user","token")
        self.client.opener=Mock()
    def response(self,value):
        self.client.opener.open.return_value=io.BytesIO(json.dumps(value).encode())
    def test_search_is_scoped_and_hashed(self):
        self.response({"issues":[{"key":"OPS-1","fields":{"status":{"statusCategory":{"key":"done"}}}}]})
        self.assertEqual(self.client.search("private label"),[{"key":"OPS-1","done":True}])
        req=self.client.opener.open.call_args.args[0]
        self.assertEqual(req.get_method(),"POST")
        body=json.loads(req.data)
        self.assertIn('project = "OPS"',body["jql"])
        self.assertNotIn("private label",body["jql"])
        self.assertEqual(body["maxResults"],50)
    def test_create_and_comment(self):
        self.response({"key":"OPS-2"})
        self.assertEqual(self.client.create_incident("fp","10001","episode-test"),"OPS-2")
        body=json.loads(self.client.opener.open.call_args.args[0].data)
        self.assertEqual(body["fields"]["project"]["key"],"OPS")
        self.assertIn("episode-test",body["fields"]["labels"])
        self.response({})
        self.client.append_episode("OPS-2","episode-test","resolved",1)
        self.assertTrue(self.client.opener.open.call_args.args[0].full_url.endswith("/OPS-2/comment"))
    def test_scope_and_invalid_fields(self):
        for key in ("OTHER-1","OPS-1/../2",None):
            with self.subTest(key=key),self.assertRaises(ValueError):
                self.client.append_episode(key,"marker","resolved",1)
        with self.assertRaises(ValueError):
            self.client.create_incident("fp","invalid","marker")
        with self.assertRaises(ValueError):
            self.client.append_episode("OPS-1","marker","unknown",1)
        self.client.opener.open.assert_not_called()
        with self.assertRaises(ValueError):
            JiraHistory("https://example.atlassian.net","bad project","user","token")
    def test_read_resolution_only_when_done(self):
        self.response({"fields":{"status":{"statusCategory":{"key":"new"}}}})
        self.assertIsNone(self.client.read_resolution("OPS-1"))
        self.client.opener.open.side_effect=[io.BytesIO(json.dumps({"fields":{"status":{"statusCategory":{"key":"done"}},"description":self.client.document("repair")}}).encode()),io.BytesIO(json.dumps({"comments":[{"body":self.client.document("verified")}]}).encode())]
        self.assertEqual(self.client.read_resolution("OPS-1"),{"key":"OPS-1","description":"repair","comments":["verified"]})
    def test_close_verified_and_unverified(self):
        for category,expected in (("done","closed"),("new","unverified")):
            with self.subTest(category=category):
                self.client._read=Mock(side_effect=[{"fields":{"status":{"statusCategory":{"key":"new"}}}},{"transitions":[{"id":"31","to":{"statusCategory":{"key":"done"}}}]},{"fields":{"status":{"statusCategory":{"key":category}}}}])
                self.client._write=Mock()
                self.assertEqual(self.client.close_verified_incident("OPS-1","31"),expected)
                self.client._write.assert_called_once_with("/rest/api/3/issue/OPS-1/transitions",{"transition":{"id":"31"}})
    def test_response_limits_and_redirect(self):
        for action in (lambda:self.client.search("fp"),lambda:self.client._read("/test"),lambda:self.client._write("/test",{})):
            self.client.opener.open.return_value=io.BytesIO(b"x"*1048577)
            with self.assertRaises(ValueError):
                action()
        self.assertIsNone(JiraNoRedirect().redirect_request(None,None,302,"",{},"https://other"))

    def test_incomplete_or_corrupt_search_fails_closed(self):
        for body in ({}, {"issues":[],"nextPageToken":"next"}, {"issues":[],"isLast":False},
                     {"issues":[{"key":"OTHER-1"}]}, {"issues":[{"key":"invalid"}]},
                     {"issues":[{"key":"OPS-1"},{"key":"OPS-1"}]}):
            with self.subTest(body=body):
                self.response(body)
                with self.assertRaises(ValueError):
                    self.client.search("fp")
