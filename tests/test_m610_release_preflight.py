import subprocess
import unittest
from scripts import m610_release_preflight as preflight


class ReleasePreflightTests(unittest.TestCase):
    sha="a"*40

    def fake_git(self, *, dirty=False, tracked=None, invalid=None, head=None):
        paths=list(preflight.REQUIRED if tracked is None else tracked)
        def run(repo,*args):
            if args[0]=="rev-parse":
                return ((head or self.sha) if args[1]=="HEAD" else self.sha).encode()+b"\n"
            if args[0]=="status":
                return b" M changed.py\n" if dirty else b""
            if args[0]=="ls-tree":
                if args[1]=="-r":
                    return ("\0".join(paths)+"\0").encode()
                return b"100644 blob "+self.sha.encode()+b"\t"+args[-1].encode()+b"\n"
            if args[0]=="show":
                path=args[1].split(":",1)[1]
                if path==invalid:
                    return b"def invalid("
                return b"{}" if path.endswith(".json") else b"# valid\n"
            raise AssertionError(args)
        return run

    def test_clean_source_never_authorizes_release(self):
        result=preflight.review(".",self.sha,self.fake_git())
        self.assertEqual(result["gates"]["source_preflight"],"PASS")
        self.assertFalse(result["release_authorized"])
        self.assertEqual(result["decision"],"NO_GO")

    def test_dirty_and_wrong_checkout(self):
        result=preflight.review(".",self.sha,self.fake_git(dirty=True,head="b"*40))
        self.assertEqual(result["gates"]["source_preflight"],"FAIL")
        self.assertIn("dirty_checkout",result["errors"])
        self.assertIn("checkout_revision_mismatch",result["errors"])

    def test_missing_and_tracked_bytecode(self):
        paths=list(preflight.REQUIRED[1:])+["scripts/__pycache__/bad.pyc"]
        result=preflight.review(".",self.sha,self.fake_git(tracked=paths))
        self.assertIn("tracked_bytecode",result["errors"])
        self.assertIn("missing:"+preflight.REQUIRED[0],result["errors"])

    def test_invalid_python(self):
        path="scripts/deploy.py"
        result=preflight.review(".",self.sha,self.fake_git(invalid=path))
        self.assertIn("invalid:"+path,result["errors"])

    def test_invalid_sha_and_unavailable_repo(self):
        with self.assertRaises(ValueError):
            preflight.review(".","main")
        def broken(*args):
            raise subprocess.CalledProcessError(1,"git")
        self.assertEqual(preflight.review(".",self.sha,broken)["gates"]["source_preflight"],"FAIL")
