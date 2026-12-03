import ast
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

import test_upgrade_v226 as v226
import test_upgrade_v230 as v230


UPGRADE = v226.load_upgrade('231')
HTML = UPGRADE.UI_PATH.read_text(encoding='utf-8')


class StagingTests(unittest.TestCase):
	@classmethod
	def setUpClass(cls):
		cls.agent, cls.executor = v230.sources_v230()

	def test_upgrade_compiles_and_preserves_executor(self):
		result = UPGRADE.patch_agent(self.agent)
		compile(result, 'app.py', 'exec')
		self.assertIn('"version":"2.31"', result)
		self.assertIn('Respond in English', result)
		self.assertIn('Format answers in English', result)
		self.assertEqual(UPGRADE.patch_executor(self.executor), self.executor)
		tree = ast.parse(result)
		node = next(n for n in tree.body if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'HTML' for t in n.targets))
		self.assertEqual(ast.literal_eval(node.value), HTML)

	def test_refresh_is_idempotent(self):
		result = UPGRADE.patch_agent(self.agent)
		self.assertEqual(UPGRADE.patch_agent(result), result)

	def test_handler_security_is_unchanged_except_version(self):
		result = UPGRADE.patch_agent(self.agent)
		old = self.agent[self.agent.index('class Handler('):]
		new = result[result.index('class Handler('):]
		self.assertEqual(old.replace('"version":"2.30"', '"version":"2.31"'), new)

	def test_wrong_version_and_missing_executor_prerequisite_rejected(self):
		with self.assertRaises(ValueError):
			UPGRADE.patch_agent(self.agent.replace('"version":"2.30"', '"version":"2.29"'))
		with self.assertRaises(ValueError):
			UPGRADE.patch_executor('x = 1\n')

	def test_missing_or_duplicate_html_rejected(self):
		with self.assertRaises(ValueError):
			UPGRADE.patch_agent(self.agent + '\nHTML = "duplicate"\n')
		with self.assertRaises(ValueError):
			UPGRADE.patch_agent(self.agent.replace('HTML=', 'OTHER_HTML=').replace('HTML =', 'OTHER_HTML ='))

	def test_main_private_output_and_no_overwrite(self):
		with tempfile.TemporaryDirectory() as temp:
			base = Path(temp)
			(base / 'app.py').write_text(self.agent, encoding='utf-8')
			(base / 'executor.py').write_text(self.executor, encoding='utf-8')
			with mock.patch.object(sys, 'argv', ['upgrade', str(base / 'app.py'), str(base / 'executor.py'), str(base / 'out')]):
				UPGRADE.main()
				compile((base / 'out' / 'app.py').read_text(encoding='utf-8'), 'app.py', 'exec')
				with self.assertRaises(FileExistsError):
					UPGRADE.main()


class UIContractTests(unittest.TestCase):
	def test_accessibility_and_personalization(self):
		for value in ('lang="en"', 'Skip to content', 'aria-live="polite"', ':focus-visible', 'prefers-reduced-motion', 'infraops.workspace.v1', 'localStorage.setItem', 'storageAvailable=false', 'System theme', 'Light theme', 'Dark theme'):
			self.assertIn(value, HTML)

	def test_no_html_injection_or_external_scripts(self):
		for value in ('.innerHTML', 'insertAdjacentHTML', 'eval(', '<script src=', 'document.write('):
			self.assertNotIn(value, HTML)
		self.assertIn('n.textContent=String(text)', HTML)

	def test_guided_actions_only_prepare_a_draft(self):
		handler = HTML.split("document.getElementById('guide-form').addEventListener('submit'", 1)[1].split("document.getElementById('theme')", 1)[0]
		self.assertIn("draft=document.getElementById('guide-preview').value", handler)
		self.assertNotIn('request(', handler)
		self.assertIn('Nothing is sent or executed until you choose Send', HTML)

	def test_explicit_review_and_unverified_outcome(self):
		for value in ('Exact request — review before approval', 'approve.disabled=true', '!checked.checked||!confirm(', "item.status==='manual_review'", 'Outcome is unverified', 'Full operation record'):
			self.assertIn(value, HTML)

	def test_existing_endpoint_contracts_and_limits(self):
		for value in ('/sessions', '/history?session=', '/chat', '/device-operations', '/device-decision', '/approvals', '/decision', '/incidents', '/knowledge', '/budget', '/policy', 'input.maxLength=4000', "title.maxLength=100", 'text.maxLength=500'):
			self.assertIn(value, HTML)
		for field in ('monthly', 'daily', 'incident', 'calls', 'attempts', 'interval', 'steps', 'reasoning_mode', 'eur_per_usd', 'prior_month_usd', 'prior_today_usd'):
			self.assertIn("['" + field + "',", HTML)


if __name__ == '__main__':
	unittest.main()
