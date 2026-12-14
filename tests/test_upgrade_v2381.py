"""Coverage for upgrades/upgrade-infraops-v2381.py (statement + branch)."""
from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load():
    path = ROOT / "upgrades" / "upgrade-infraops-v2381.py"
    spec = importlib.util.spec_from_file_location("upgrade_v2381_cov", path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


_AGENT_MIN = '''\
META = {"version":"2.38","installed_version": "2.38"}
LABELS = {'version': '2.38'}

def _connect(database=None):
    return _db_path()

def operator_config_save(database, data):
    return _connect(database)

def _connect(database: str):
    # BUG-FR-017
    return globals().get("sqlite_connect")(database)

def ensure_hybrid_ai_schema(database):
    return _connect(database)

def _connect(database):
    _BUSY_TIMEOUT_MS = 1
    return database

def ensure_grafana_sync_schema(database):
    return _connect(database)

class Handler:
    pass

if __name__ == '__main__':
    start_observed_worker("monitoring", lambda: None)
    ThreadingHTTPServer(('127.0.0.1',8090),Handler).serve_forever()
'''


class OnceHelpers(unittest.TestCase):
    def test_once_ok_and_errors(self):
        mod = _load()
        self.assertEqual(mod.once("a-b-a", "-b-", "-B-"), "a-B-a")
        with self.assertRaises(ValueError):
            mod.once("xx", "missing", "y")
        with self.assertRaises(ValueError):
            mod.once("a-a", "a", "b")

    def test_once_if_present(self):
        mod = _load()
        self.assertEqual(mod.once_if_present("hello", "nope", "x"), "hello")
        self.assertEqual(mod.once_if_present("a-b-a", "-b-", "-B-"), "a-B-a")
        with self.assertRaises(ValueError):
            mod.once_if_present("a-a", "a", "b")


class ImportTimeHttp(unittest.TestCase):
    def test_indents_col0_httpd_and_reconcile(self):
        mod = _load()
        src = (
            "from http.server import ThreadingHTTPServer\n"
            "class Handler: pass\n"
            "if __name__ == '__main__':\n"
            "ThreadingHTTPServer(('127.0.0.1',8090),Handler).serve_forever()\n"
        )
        out = mod._fix_import_time_http(src)
        self.assertIn("    ThreadingHTTPServer(", out)
        src3 = (
            "def _infraops_startup_claim_reconciliation():\n"
            "    return None\n"
            "if __name__ == '__main__':\n"
            "    x=1\n"
            "_infraops_startup_claim_reconciliation()\n"
            "    ThreadingHTTPServer(('127.0.0.1',8090),Handler).serve_forever()\n"
        )
        out3 = mod._fix_import_time_http(src3)
        self.assertIn("    _infraops_startup_claim_reconciliation()", out3)
        # Already nested under a compound statement — no rewrite of indented peers.
        src4 = (
            "if True:\n"
            "    HTTPServer(('127.0.0.1',1),H).serve_forever()\n"
        )
        self.assertEqual(mod._fix_import_time_http(src4), src4)

    def test_rejects_still_toplevel_serve_forever_attr(self):
        mod = _load()
        bad = "httpd = object()\nhttpd.serve_forever()\n"
        with self.assertRaises(ValueError) as ctx:
            mod._fix_import_time_http(bad)
        self.assertIn("v2381_import_time_http_still_toplevel_serve_forever", str(ctx.exception))

class SocketAcl(unittest.TestCase):
    def test_replace_old_and_already_patched(self):
        mod = _load()
        old = "prefix\n" + mod._SOCK_BIND_OLD + "\nsuffix\n"
        out = mod._fix_socket_acl_race(old)
        self.assertIn("os.umask(0o077)", out)
        again = mod._fix_socket_acl_race(out)
        self.assertIn("os.umask(0o077)", again)
        with self.assertRaises(ValueError):
            mod._fix_socket_acl_race("no socket bind here\n")


class ConnectQualify(unittest.TestCase):
    def test_renames_three_connects_and_call_sites(self):
        mod = _load()
        src = '''
def _connect(database=None):
    return _db_path()

def operator_config_save(database, data):
    return _connect(database)

def _connect(database: str):
    # BUG-FR-017
    return globals().get("sqlite_connect")(database)

def ensure_hybrid_ai_schema(database):
    return _connect(database)

def _connect(database):
    _BUSY_TIMEOUT_MS = 1
    return database

def ensure_grafana_sync_schema(database):
    return _connect(database)
'''
        out = mod._qualify_connect_collisions(src)
        self.assertIn("def _operator_config_connect(", out)
        self.assertIn("def _hybrid_ai_connect(", out)
        self.assertIn("def _grafana_sync_connect(", out)
        self.assertNotIn("def _connect(", out)
        self.assertIn("_operator_config_connect(database)", out)
        self.assertIn("_hybrid_ai_connect(database)", out)
        self.assertIn("_grafana_sync_connect(database)", out)
        self.assertEqual(
            mod._qualify_connect_collisions("def foo():\n    return 1\n"),
            "def foo():\n    return 1\n",
        )


class VersionAndStartup(unittest.TestCase):
    def test_bump_version(self):
        mod = _load()
        src = '{"version":"2.38","installed_version": "2.38"}\n\'version\': \'2.38\'\n'
        out = mod._bump_version(src)
        self.assertIn('"version":"2.38.1"', out)
        self.assertIn('"installed_version":"2.38.1"', out)
        self.assertIn("'version': '2.38.1'", out)

    def test_inject_startup_paths(self):
        mod = _load()
        src = (
            "class Handler: pass\n"
            "if __name__ == '__main__':\n"
            "    start_observed_worker('a', a)\n"
            "    ThreadingHTTPServer(('127.0.0.1',8090),Handler).serve_forever()\n"
        )
        out = mod._inject_infraops_main_startup(src)
        self.assertIn("def infraops_main_startup():", out)
        self.assertIn("infraops_main_startup()", out)
        self.assertEqual(mod._inject_infraops_main_startup(out), out)
        src2 = (
            "class Handler: pass\n"
            'if __name__ == "__main__":\n'
            "    go()\n"
            "    HTTPServer(('127.0.0.1',8090),Handler).serve_forever()\n"
        )
        out2 = mod._inject_infraops_main_startup(src2)
        self.assertIn("def infraops_main_startup():", out2)
        src3 = (
            "class Handler: pass\n"
            "if __name__ == '__main__':\n"
            "    ThreadingHTTPServer(('127.0.0.1',8090),Handler).serve_forever()\n"
        )
        out3 = mod._inject_infraops_main_startup(src3)
        self.assertIn("    return None\n", out3)
        src4 = (
            "class Handler: pass\n"
            "if __name__ == '__main__':\n"
            "    prep()\n"
            "    maybe()\n"
            "    obj.serve_forever()\n"
        )
        out4 = mod._inject_infraops_main_startup(src4)
        self.assertIn("infraops_main_startup()", out4)
        with self.assertRaises(ValueError):
            mod._inject_infraops_main_startup("class H: pass\n")
        with self.assertRaises(ValueError):
            mod._inject_infraops_main_startup(
                "class H: pass\n"
                "if __name__ == '__main__':\n"
                "    only_prep()\n"
            )
        # Same-line ThreadingHTTPServer + serve_forever classified as serve.
        src5 = (
            "class Handler: pass\n"
            "if __name__ == '__main__':\n"
            "    prep()\n"
            "    ThreadingHTTPServer(('127.0.0.1',8090),Handler).serve_forever()\n"
        )
        out5 = mod._inject_infraops_main_startup(src5)
        self.assertIn("infraops_main_startup()", out5)
        self.assertIn("ThreadingHTTPServer(", out5)
        # serve_forever-only line with empty prior body classification.
        src6 = (
            "class Handler: pass\n"
            "if __name__ == '__main__':\n"
            "    httpd.serve_forever()\n"
        )
        out6 = mod._inject_infraops_main_startup(src6)
        self.assertIn("infraops_main_startup()", out6)


class PatchAgentExecutorMain(unittest.TestCase):
    def test_patch_agent_full_and_idempotent(self):
        mod = _load()
        out = mod.patch_agent(_AGENT_MIN)
        self.assertIn("2.38.1", out)
        self.assertIn("def infraops_main_startup():", out)
        self.assertIn("_operator_config_connect", out)
        out2 = mod.patch_agent(out)
        self.assertIn("infraops_main_startup", out2)
        self.assertIn("2.38.1", out2)

    def test_patch_executor_and_cli_main(self):
        mod = _load()
        # _SOCK_BIND_OLD already carries executor-level indentation.
        executor = 'v={"version":"2.38"}\ndef _listen():\n' + mod._SOCK_BIND_OLD + "\n"
        out = mod.patch_executor(executor)
        self.assertIn("os.umask(0o077)", out)
        self.assertIn("2.38.1", out)
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agent_path = base / "app.py"
            exec_path = base / "executor.py"
            agent_path.write_text(_AGENT_MIN, encoding="utf-8")
            exec_path.write_text(executor, encoding="utf-8")
            out_dir = base / "out"
            mod.main([str(agent_path), str(exec_path), str(out_dir)])
            self.assertTrue((out_dir / "app.py").is_file())
            self.assertTrue((out_dir / "executor.py").is_file())
            self.assertIn("2.38.1", (out_dir / "app.py").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
