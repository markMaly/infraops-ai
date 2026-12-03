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
