import unittest
from resolver.jira_sync import JiraHistory

class JiraHistoryTests(unittest.TestCase):
    def test_label_stable_and_safe(self):
        value=JiraHistory.fingerprint_label('x" OR project=OTHER')
        self.assertRegex(value,r"^infraops-[a-f0-9]{32}$")
        self.assertEqual(value,JiraHistory.fingerprint_label('x" OR project=OTHER'))

    def test_reject_untrusted_origin(self):
        for origin in ("http://test.atlassian.net","https://atlassian.net.evil.org","https://test.atlassian.net/path"):
            with self.assertRaises(ValueError):
                JiraHistory(origin,"OPS","test","secret")

    def test_document_extraction_bounded(self):
        doc={"type":"doc","content":[{"type":"paragraph","content":[{"type":"text","text":"abcdefghij"}]}]}
        self.assertEqual(JiraHistory.text_from_document(doc,4),"abcd")
        self.assertEqual(JiraHistory.text_from_document(None),"")

    def test_close_rejects_non_done_transition(self):
        client=JiraHistory("https://example.atlassian.net","OPS","test","secret")
        client._read=lambda path: {"transitions":[{"id":"31","to":{"statusCategory":{"key":"indeterminate"}}}]} if path.endswith("/transitions") else {"fields":{"status":{"statusCategory":{"key":"new"}}}}
        client._write=lambda *args: self.fail("Unexpected write")
        self.assertEqual(client.close_verified_incident("OPS-1","31"),"transition_unavailable")

    def test_close_already_done_is_noop(self):
        client=JiraHistory("https://example.atlassian.net","OPS","test","secret")
        client._read=lambda path: {"fields":{"status":{"statusCategory":{"key":"done"}}}}
        client._write=lambda *args: self.fail("Unexpected write")
        self.assertEqual(client.close_verified_incident("OPS-1","31"),"already_done")
