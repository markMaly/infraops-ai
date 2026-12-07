import unittest
from scripts import m610_source_security as security


class SecurityTests(unittest.TestCase):
    def test_redacted_token(self):
        token=b"ghp_"+b"A"*36
        findings=security.scan("example.txt",b"header\n"+token)
        self.assertEqual(findings,[{"path":"example.txt","line":2,"category":"github_token"}])
        self.assertNotIn(token.decode(),str(findings))

    def test_private_key(self):
        marker=b"-----BEGIN "+b"OPENSSH PRIVATE KEY-----"
        self.assertEqual(security.scan("key",marker)[0]["category"],"private_key")

    def test_clean(self):
        self.assertEqual(security.scan("code.py",b"token = os.getenv('TOKEN')"),[])

    def test_review(self):
        data=b"token = "+b"ghp_"+b"A"*36
        def run(repo,*args):
            if args[0]=="ls-tree":
                return f"100644 blob {'a'*40} {len(data)}\tfile.py\0".encode()
            return data
        result=security.review(".",run)
        self.assertEqual(result["status"],"FAIL")
        self.assertFalse(result["release_authorized"])

    def test_oversized_is_incomplete(self):
        def run(repo,*args):
            return f"100644 blob {'a'*40} {security.MAX_FILE+1}\tlarge.bin\0".encode()
        result=security.review(".",run)
        self.assertEqual(result["status"],"FAIL")
        self.assertEqual(result["incomplete"][0]["reason"],"size_limit")
