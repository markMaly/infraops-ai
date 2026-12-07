import ast
import io
import json
import unittest
from email.message import Message
from unittest.mock import Mock
import test_upgrade_v226 as v226
import test_upgrade_v230 as v230

class RemoteHttpSecurityTests(unittest.TestCase):
    def test_machine_route_validates_before_ingest(self):
        agent,executor=v230.sources_v230()
        for version in ('231','232'):
            upgrade=v226.load_upgrade(version)
            agent=upgrade.patch_agent(agent)
            executor=upgrade.patch_executor(executor)
        agent=v226.load_upgrade('233').patch_agent(agent)
        import tempfile
        from pathlib import Path
        import sys
        from unittest import mock
        with tempfile.TemporaryDirectory() as d:
            base=Path(d)
            (base/'app.py').write_text(agent,encoding='utf-8')
            (base/'executor.py').write_text(executor,encoding='utf-8')
            with mock.patch.object(sys,'argv',['upgrade',str(base/'app.py'),str(base/'executor.py'),str(base/'v234')]):
                v226.load_upgrade('234').main()
            staged=v226.load_upgrade('235').patch_agent((base/'v234/app.py').read_text(encoding='utf-8'))
        tree=ast.parse(staged)
        handler=next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='Handler')
        method=next(n for n in handler.body if isinstance(n,ast.FunctionDef) and n.name=='remote_observation_post')
        module=ast.Module(body=[method],type_ignores=[])
        ingest=Mock(return_value={'agent_id':'remote','applied':True,'status':'accepted'})
        import os
        ns={'json':json,'os':os,'DB':'unused','env_flag':lambda _:True,'env_json':lambda *_:[], 'remote_site_ingest_request':ingest}
        exec(compile(ast.fix_missing_locations(module),'http_guard','exec'),ns)
        def request(origin=None,duplicate=False,encoding=None):
            h=Mock()
            h.valid.return_value=True
            h.headers=Message()
            if origin is not None: h.headers['Origin']=origin
            h.headers['Content-Type']='application/json'
            h.headers['Content-Length']='2'
            if duplicate: h.headers['Content-Length']='2'
            if encoding: h.headers['Transfer-Encoding']=encoding
            h.rfile=io.BytesIO(b'{}')
            h.respond.side_effect=lambda status,*args:status
            return ns['remote_observation_post'](h)
        self.assertEqual(request(origin='https://infraops.krekynator.com'),403)
        self.assertEqual(request(duplicate=True),400)
        self.assertEqual(request(encoding='chunked'),400)
        ingest.assert_not_called()
        self.assertEqual(request(),200)
        ingest.assert_called_once()
