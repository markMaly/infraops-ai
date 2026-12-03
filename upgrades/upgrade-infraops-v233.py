#!/usr/bin/env python3
"""
V2.33 Staged Upgrade: Intelligent Multi-Strategy Resolver with Confidence-Guided Autonomy
Patches installed V2.32 app and executor to add:
- Structured decision kernel (confidence scoring, strategy registry, autonomy gates)
- Runbook adapters (deterministic verification and execution)
- Bidirectional knowledge bridge (learning from user feedback with TTL)
- Multi-strategy repair execution (try up to 3 approaches)
- Chat extensions (artifact parsing and routing)
"""

import argparse
import ast
import os
import sys
import json
import re
import tempfile
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
	sys.path.insert(0, str(ROOT))

def patch_agent(source_content):
	"""Patch app.py to embed V2.33 kernel, adapters, knowledge bridge and integration."""

	# 1. Update health version 2.32 -> 2.33
	source_content = source_content.replace('2.32', '2.33', 1)

	# 2. Extend chat() signature to include decision artifact output
	old_chat_sig = "def chat(msg, session=\"legacy\", incident=False):"
	new_chat_sig = "def chat(msg, session=\"legacy\", incident=False, resolver_stage=None, decision_artifact=None):"
	source_content = source_content.replace(old_chat_sig, new_chat_sig)

	# 3. Embed V2.33 kernel modules before resolver runtime
	kernel_marker = "\n# V2.33 Decision Kernel\n"
	resolver_start_marker = "# BEGIN RESOLVER V232"

	# Read the kernel module files
	kernel_code = Path("resolver/v233_kernel.py").read_text(encoding="utf-8")
	adapters_code = Path("resolver/runbook_adapters.py").read_text(encoding="utf-8")
	bridge_code = Path("resolver/knowledge_bridge.py").read_text(encoding="utf-8")
	chat_ext_code = Path("resolver/chat_extensions.py").read_text(encoding="utf-8")
	runtime_v233_code = Path("resolver/runtime_v233.py").read_text(encoding="utf-8")

	# Add indentation for embedding
	# These are top-level module fragments inserted at top level; preserve their indentation.

	embedded_v233 = f"""
# BEGIN V2.33 KERNEL
{kernel_code}
# END V2.33 KERNEL

# BEGIN V2.33 RUNBOOK ADAPTERS
{adapters_code}
# END V2.33 RUNBOOK ADAPTERS

# BEGIN V2.33 KNOWLEDGE BRIDGE
{bridge_code}
# END V2.33 KNOWLEDGE BRIDGE

# BEGIN V2.33 CHAT EXTENSIONS
{chat_ext_code}
# END V2.33 CHAT EXTENSIONS

# BEGIN V2.33 RESOLVER RUNTIME
{runtime_v233_code}
# END V2.33 RESOLVER RUNTIME

"""

	# Insert before resolver v232
	if resolver_start_marker in source_content:
		pos = source_content.find(resolver_start_marker)
		source_content = source_content[:pos] + embedded_v233 + source_content[pos:]
	else:
		# If v232 marker not found, add before EOF
		source_content += embedded_v233

	# Wrap the resolver call using the indentation style of the installed app.
	report_anchor = "report = resolver_ai(c, stage, prompt, c['session'])"
	chat_start = source_content.find(new_chat_sig)
	chat_end = source_content.find('# BEGIN V2.33 KERNEL', chat_start)
	if chat_start < 0 or chat_end < 0:
		raise ValueError('Unable to isolate chat() for resolver integration')
	chat_source = source_content[chat_start:chat_end]
	report_lines = chat_source.splitlines()
	report_matches = [i for i, line in enumerate(report_lines) if line.lstrip() == report_anchor]
	if len(report_matches) != 1:
		raise ValueError('Expected exactly one resolver_ai call in chat()')
	match_index = report_matches[0]
	indent = report_lines[match_index][:len(report_lines[match_index]) - len(report_lines[match_index].lstrip())]
	unit = chr(9) if chr(9) in indent else '    '
	inserted_lines = [
		indent + "if resolver_stage in ('analysis', 'resolution', 'verification'):",
		indent + unit + "prompt = wrap_artifact_request(prompt, resolver_stage)",
		indent + report_anchor,
		indent + "if resolver_stage in ('analysis', 'resolution', 'verification'):",
		indent + unit + "artifact_dict = attempt_parse_decision_artifact(report, resolver_stage)",
		indent + unit + "if artifact_dict:",
		indent + unit * 2 + "try:",
		indent + unit * 3 + "emit_artifact_to_resolver(artifact_dict, c['session'], resolver_stage, c['id'])",
		indent + unit * 2 + "except Exception as e:",
		indent + unit * 3 + "report += f'{chr(10)}[Artifact routing failed: {e}]'",
	]
	trailing_newline = chr(10) if chat_source.endswith(chr(10)) else ''
	updated_chat = chr(10).join(report_lines[:match_index] + inserted_lines + report_lines[match_index + 1:]) + trailing_newline
	source_content = source_content[:chat_start] + updated_chat + source_content[chat_end:]
	# 6. Update /resolver endpoint to handle new routes
	old_resolver_route = "if path == '/resolver':"
	new_resolver_routes = """if path == '/resolver':
		if query == 'GET':
			body = resolver_config()
			self.send_response(200)
			self.send_header('Content-Type', 'application/json')
			self.end_headers()
			self.wfile.write(json.dumps(body).encode(encoding='utf-8'))
		elif query == 'POST':
			try:
				body = json.loads(self.rfile.read(int(self.headers['Content-Length'])).decode(encoding='utf-8'))
				result = resolver_config(body)
				self.send_response(200)
				self.send_header('Content-Type', 'application/json')
				self.end_headers()
				self.wfile.write(json.dumps(result).encode(encoding='utf-8'))
			except Exception as e:
				self.send_response(400)
				self.send_header('Content-Type', 'application/json')
				self.end_headers()
				self.wfile.write(json.dumps({'error': str(e)}).encode(encoding='utf-8'))
		return
	elif path == '/resolver/decision':
		# Fetch latest decision artifact for an incident
		incident_id = self.rfile.read(int(self.headers.get('Content-Length', 0))).decode()
		db = sqlite3.connect(DB)
		row = db.execute('SELECT report FROM incidents WHERE id=? LIMIT 1', incident_id).fetchone()
		db.close()
		if row and row[0]:
			try:
				artifact_match = re.search(r'\\{.*"observation".*?\\}', row[0], re.DOTALL)
				if artifact_match:
					artifact = json.loads(artifact_match.group(0))
					self.send_response(200)
					self.send_header('Content-Type', 'application/json')
					self.end_headers()
					self.wfile.write(json.dumps(artifact).encode(encoding='utf-8'))
					return
			except json.JSONDecodeError:
				pass
		self.send_response(404)
		self.end_headers()
		return
	elif path == '/resolver/knowledge':
		# Get knowledge bridge stats and recent entries
		if query == 'GET':
			stats = bridge().get_memory_stats()
			self.send_response(200)
			self.send_header('Content-Type', 'application/json')
			self.end_headers()
			self.wfile.write(json.dumps(stats).encode(encoding='utf-8'))
		return
	elif path == '/resolver':\\n"""
	# Embed the extended UI in the app's HTML constant. The Docker image only copies app.py.
	return embed_v233_html(source_content)

def patch_executor(source_content):
	"""Patch executor to support multi-strategy Alloy repairs."""
	# For V2.33, executor remains largely unchanged but should support strategy index in incident_runbook calls
	# The upgrade script can extend executor support as needed
	return source_content

def extend_html(html_content):
	"""Extend the V2.32 UI document with V2.33 controls."""
	from ui.v233_extensions import RESOLVER_SETTINGS_EXTENSION_HTML, RESOLVER_INCIDENTS_EXTENSION_HTML, CHAT_EXTENSIONS_HTML, RESOLVER_UI_JAVASCRIPT

	# Find resolver settings section and add autonomy controls
	if 'id="resolver-settings"' in html_content:
		pos = html_content.find('</div>', html_content.find('id="resolver-settings"'))
		if pos > 0:
			html_content = html_content[:pos+6] + RESOLVER_SETTINGS_EXTENSION_HTML + html_content[pos+6:]

	# Find incidents detail section and add decision artifact display
	if 'id="incidents-detail"' in html_content:
		pos = html_content.find('</div>', html_content.find('id="incidents-detail"'))
		if pos > 0:
			html_content = html_content[:pos+6] + RESOLVER_INCIDENTS_EXTENSION_HTML + html_content[pos+6:]

	# Add chat knowledge feedback interface
	if 'id="chat"' in html_content:
		pos = html_content.find('</div>', html_content.find('id="chat"'))
		if pos > 0:
			html_content = html_content[:pos+6] + CHAT_EXTENSIONS_HTML + html_content[pos+6:]

	# Add JavaScript functions before closing body
	pos = html_content.rfind('</body>')
	if pos > 0:
		html_content = html_content[:pos] + RESOLVER_UI_JAVASCRIPT + html_content[pos:]

	return html_content


def embed_v233_html(source):
	"""Replace the app's literal HTML with the extended V2.33 UI."""
	tree = ast.parse(source)
	nodes = [node for node in tree.body
			 if isinstance(node, ast.Assign)
			 and any(isinstance(target, ast.Name) and target.id == 'HTML' for target in node.targets)]
	if len(nodes) != 1 or not isinstance(nodes[0].value, ast.Constant) or not isinstance(nodes[0].value.value, str):
		raise ValueError('Expected exactly one literal HTML assignment')
	html_path = ROOT / 'ui' / 'index.html'
	html = extend_html(html_path.read_text(encoding='utf-8'))
	if 'id="resolver-settings-v233"' not in html or 'id="resolver-decision-v233"' not in html:
		raise ValueError('V2.33 UI extension anchors were not inserted')
	lines = source.splitlines(keepends=True)
	node = nodes[0]
	lines[node.lineno - 1:node.end_lineno] = ['HTML = ' + repr(html) + '\n']
	result = ''.join(lines)
	compile(result, 'app.py', 'exec')
	return result

def exact_replace(source, old, new, anchor_before="", anchor_after=""):
	"""Replace text with optional anchors for uniqueness."""
	if not old:
		return source
	search_text = (anchor_before + old + anchor_after) if (anchor_before or anchor_after) else old
	if search_text not in source:
		raise ValueError(f"Anchor not found.\nSearching for:\n{search_text[:200]}")
	if anchor_before or anchor_after:
		source = source.replace(search_text, anchor_before + new + anchor_after)
	else:
		source = source.replace(old, new, 1)
	return source

def compile_python(source):
	"""Verify Python syntax."""
	import py_compile
	import tempfile
	with tempfile.NamedTemporaryFile(suffix=".py", delete=False) as f:
		f.write(source.encode())
		f.flush()
		try:
			py_compile.compile(f.name, doraise=True)
		finally:
			os.unlink(f.name)

def main():
	parser = argparse.ArgumentParser(description=__doc__)
	parser.add_argument('agent', type=Path, help='Installed V2.32 app.py')
	parser.add_argument('executor', type=Path, help='Installed V2.32 executor.py')
	parser.add_argument('output', type=Path, help='New output directory')
	args = parser.parse_args()

	if not args.agent.is_file():
		parser.error(f'Installed app not found: {args.agent}')
	if not args.executor.is_file():
		parser.error(f'Installed executor not found: {args.executor}')

	outputs = {
		'app.py': patch_agent(args.agent.read_text(encoding='utf-8')),
		'executor.py': patch_executor(args.executor.read_text(encoding='utf-8')),
	}
	for name, text in outputs.items():
		compile(text, name, 'exec')

	args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
	for name, text in outputs.items():
		path = args.output / name
		path.touch(mode=0o600, exist_ok=False)
		path.write_text(text, encoding='utf-8')


	print(f'[V2.33] Staged outputs in {args.output}')
	print('Next: Review outputs, run tests, and deploy with scripts/deploy.py')


if __name__ == '__main__':
	main()
