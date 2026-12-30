"""Registry holds must be reflected in generated and deployment readiness."""
import ast
import importlib.util
import io
import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from scripts import production_runtime_profile as profile

ROOT = Path(__file__).resolve().parents[1]


class ModelReadinessAcceptanceTests(unittest.TestCase):
	def test_generated_ready_does_not_infer_acceptance_from_secret(self):
		from scripts.release_agent_artifact import generate_release_agent_v238

		tree = ast.parse(generate_release_agent_v238()['agent'])
		route = next(node for node in ast.walk(tree) if isinstance(node, ast.If) and ast.unparse(node.test) == "self.path.split('?', 1)[0] == '/ready'")
		wrapper = ast.parse('def serve(self):\n    pass\n')
		wrapper.body[0].body = [route]
		ast.fix_missing_locations(wrapper)
		with tempfile.TemporaryDirectory() as folder:
			database = Path(folder) / 'agent.sqlite'
			with closing(sqlite3.connect(database)) as db, db:
				db.execute('CREATE TABLE resolver_settings (id INTEGER PRIMARY KEY, data TEXT NOT NULL)')
				db.execute('INSERT INTO resolver_settings VALUES (1,?)', (json.dumps({'ai_mode':'cloud_only', 'auto_mode':'safe'}),))
			secret = SimpleNamespace(is_file=lambda: True, stat=lambda: SimpleNamespace(st_size=8))
			def path(value):
				return secret if value == '/run/secrets/openai' else Path(value)
			namespace = {'os':os, 'Path':path, 'sqlite3':sqlite3, 'closing':closing, 'json':json,
						 'unified_executor_stop_active':lambda:False, 'trusted_agent_database':lambda _:True}
			exec(compile(wrapper, '<generated-ready>', 'exec'), namespace)
			response = SimpleNamespace(path='/ready', wfile=io.BytesIO(), application_admin_authorized=lambda:True,
									   send_response=lambda _:None, send_header=lambda *_:None, end_headers=lambda:None)
			with patch.dict(os.environ, {'INFRAOPS_AGENT_STOP_DATABASE':str(database)}, clear=True):
				namespace['serve'](response)
			body = json.loads(response.wfile.getvalue())
			self.assertTrue(body['openai_secret_present'])
			self.assertEqual(body['ai_mode'], 'cloud_only')
			self.assertFalse(body['effective_runtime']['cloud_only_ai_ready'])
			self.assertFalse(body['safety']['CLOUD_ONLY_AI_READY'])
			self.assertEqual(body['effective_runtime']['ai_inference_blocker'], 'deployment_bound_model_acceptance_unavailable')

	def test_profile_verification_fails_with_secret_and_valid_settings(self):
		with tempfile.TemporaryDirectory() as folder:
			base = Path(folder)
			config = base / 'config.json'
			config.write_text(json.dumps({'schema':1, 'operating_mode':'shadow', 'ai':{'mode':'cloud_only'}}), encoding='utf-8')
			secret = base / 'secret'
			secret.write_text('fixture', encoding='utf-8')
			database = base / 'agent.sqlite'
			with closing(sqlite3.connect(database)) as db, db:
				db.execute('CREATE TABLE resolver_settings (id INTEGER PRIMARY KEY, data TEXT NOT NULL)')
				db.execute('INSERT INTO resolver_settings VALUES (1,?)', (json.dumps({'ai_mode':'cloud_only', 'auto_mode':'safe', 'emergency_stop':False}),))
			with patch.object(profile, 'OPENAI_SECRET_PATH', secret):
				result = profile.verify_authorized_production_profile(production_config_path=config, database_paths=[database], env={'INFRAOPS_OPERATING_MODE':'shadow'})
			self.assertEqual(result['status'], 'FAIL')
			self.assertEqual(result['failures'], ['deployment_bound_model_acceptance_unavailable'])
			self.assertTrue(result['effective']['openai_secret_present'])
			self.assertFalse(result['acceptance']['CLOUD_ONLY_AI_READY'])

	def test_deploy_cannot_promote_docker_secret_to_ai_acceptance(self):
		spec = importlib.util.spec_from_file_location('readiness_deploy', ROOT / 'scripts' / 'deploy.py')
		deploy = importlib.util.module_from_spec(spec)
		spec.loader.exec_module(deploy)
		with tempfile.TemporaryDirectory() as folder:
			base = Path(folder)
			envfile = base / 'agent.env'
			envfile.write_text('INFRAOPS_OPERATING_MODE=shadow\n', encoding='utf-8')
			config = base / 'config.json'
			config.write_text('{}', encoding='utf-8')
			report = {'status':'FAIL', 'failures':['openai_secret_missing', 'deployment_bound_model_acceptance_unavailable'],
					  'acceptance':{'CLOUD_ONLY_AI_READY':False, 'SHADOW_MODE_ENFORCED':True}}
			ready = {'openai_secret_present':True, 'ai_mode':'cloud_only', 'shadow_mode_enforced':True,
					 'production_writes_authorized':False, 'physical_writes_blocked':True,
					 'effective_runtime':{'cloud_only_ai_ready':False}, 'safety':{'CLOUD_ONLY_AI_READY':False}}
			identity = {'agent':{'kind':'docker', 'container_id':'fixture'}}
			real_is_file, real_stat = Path.is_file, Path.stat
			def is_file(path):
				return True if 'root' in path.parts and path.name == 'openai' else real_is_file(path)
			def stat(path, *args, **kwargs):
				return SimpleNamespace(st_size=1) if 'root' in path.parts and path.name == 'openai' else real_stat(path, *args, **kwargs)
			with patch.dict('sys.modules', {'production_runtime_profile':profile}), \
				 patch.object(profile, 'load_production_config', return_value={'deploy':{'agent_env_file':str(envfile)}}), \
				 patch.object(profile, 'verify_authorized_production_profile', return_value=report), \
				 patch.object(deploy, 'validate_database_paths', return_value=[]), \
				 patch.object(deploy, '_fetch_ready_payload', return_value=ready), \
				 patch.object(deploy, 'validate_process_identity', return_value=identity), \
				 patch.object(deploy, '_docker_host_pid', return_value=(123, None)), \
				 patch.object(deploy, '_docker_container_env', return_value={'INFRAOPS_OPERATING_MODE':'shadow', 'INFRAOPS_ALLOW_PHYSICAL_WRITES':'0', 'INFRAOPS_AGENT_STOP_DATABASE':'/data/history.db'}), \
				 patch.object(Path, 'is_file', is_file), patch.object(Path, 'stat', stat):
				with self.assertRaisesRegex(RuntimeError, 'deployment_bound_model_acceptance_unavailable.*ready_cloud_ai_not_ready'):
					deploy.verify_production_runtime_profile({}, production_config_path=config)
			self.assertFalse(report['acceptance']['CLOUD_ONLY_AI_READY'])


if __name__ == '__main__':
	unittest.main()
