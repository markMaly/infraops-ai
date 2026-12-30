#!/usr/bin/env python3
"""Stage durable incident diagnosis, runbook repair and independent verification."""

import argparse
import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNTIME_DEPENDENCIES = (
	('domain', 'contracts', 'provider_inference.py'),
	('architecture', 'ai_providers.py'),
	('infrastructure', 'transports', 'provider_http.py'),
	('local_ai_benchmark.py',),
	('continuous_learning.py',),
	('model_registry.py',),
	('cloud_prompt_privacy.py',),
)


def embedded_runtime():
	blocks = []
	for parts in RUNTIME_DEPENDENCIES:
		path = ROOT.joinpath('resolver', *parts)
		source = path.read_text(encoding='utf-8')
		tree = ast.parse(source)
		removed = {node.lineno for node in tree.body if isinstance(node, ast.ImportFrom)
				   and (node.level or node.module == '__future__') and node.lineno == node.end_lineno}
		if any(isinstance(node, ast.ImportFrom) and (node.level or node.module == '__future__')
			   and node.lineno not in removed for node in ast.walk(tree)):
			raise ValueError('Unsupported embedded import: ' + str(path))
		blocks.append('\n'.join(line for number, line in enumerate(source.splitlines(), 1) if number not in removed))
	blocks.append((ROOT / 'resolver' / 'runtime.py').read_text(encoding='utf-8'))
	return '\n'.join(blocks).expandtabs(4)


def replace(source, old, new):
	if source.count(old) != 1:
		raise ValueError('Unexpected installed anchor: ' + old[:80])
	return source.replace(old, new, 1)


def patch_agent(source):
	if source.count('"version":"2.32"') == 1:
		start = source.index('# BEGIN RESOLVER V232\n')
		end = source.index('# END RESOLVER V232\n', start) + len('# END RESOLVER V232\n')
		runtime = embedded_runtime()
		source = source[:start] + '# BEGIN RESOLVER V232\n' + runtime + '\n# END RESOLVER V232\n' + source[end:]
		return embed_html(source)
	source = replace(source, '"version":"2.31"', '"version":"2.32"')
	source = replace(source, 'def chat(msg, session="legacy", incident=False):',
					 'def chat(msg, session="legacy", incident=False, resolver_stage=None):')
	source = replace(source, '    seen_reads={}\n',
					 "    if resolver_stage is not None:\n        if resolver_stage not in ('analysis','resolution','verification'): raise ValueError('Invalid resolver stage')\n        if not incident: raise ValueError('Resolver stages require read-only incident mode')\n        selected_model=resolver_settings()[resolver_stage+'_model']\n    seen_reads={}\n")
	source = replace(source, 'if mode==1 and step>=3 and selected_model==MODEL:',
					 'if resolver_stage is None and mode==1 and step>=3 and selected_model==MODEL:')
	marker = 'class Handler('
	runtime = embedded_runtime()
	source = replace(source, marker, '# BEGIN RESOLVER V232\n' + runtime + '\n# END RESOLVER V232\n\n' + marker)
	source = replace(source, "        if self.path=='/budget': return self.respond(200,json.dumps(cost_overview()))",
					 "        if self.path=='/resolver': return self.respond(200,json.dumps(resolver_config()))\n        if self.path=='/budget': return self.respond(200,json.dumps(cost_overview()))")
	source = replace(source, "self.path not in ('/chat','/decision','/device-decision','/policy','/budget','/knowledge')",
					 "self.path not in ('/chat','/decision','/device-decision','/policy','/budget','/knowledge','/resolver')")
	source = replace(source, "            if self.path=='/budget': return self.respond(200,json.dumps(save_budget(body)))",
					 "            if self.path=='/resolver': return self.respond(200,json.dumps(resolver_config(body)))\n            if self.path=='/budget': return self.respond(200,json.dumps(save_budget(body)))")
	return embed_html(source)


def embed_html(source):
	tree = ast.parse(source)
	nodes = [n for n in tree.body if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'HTML' for t in n.targets)]
	if len(nodes) != 1:
		raise ValueError('Expected one HTML assignment')
	lines = source.splitlines(keepends=True)
	node = nodes[0]
	lines[node.lineno-1:node.end_lineno] = ['HTML = ' + repr((ROOT / 'ui' / 'index.html').read_text(encoding='utf-8')) + '\n']
	result = ''.join(lines)
	compile(result, 'app.py', 'exec')
	return result


def patch_executor(source):
	if 'def ubuntu_context(' not in source or 'def managed_command_run(' not in source:
		raise ValueError('V2.30+ executor required')
	compile(source, 'executor.py', 'exec')
	return source


def main():
	parser = argparse.ArgumentParser(description=__doc__)
	parser.add_argument('agent', type=Path)
	parser.add_argument('executor', type=Path)
	parser.add_argument('output', type=Path)
	args = parser.parse_args()
	outputs = {'app.py': patch_agent(args.agent.read_text(encoding='utf-8')),
			   'executor.py': patch_executor(args.executor.read_text(encoding='utf-8'))}
	args.output.mkdir(mode=0o700)
	for name, text in outputs.items():
		path = args.output / name
		path.touch(mode=0o600, exist_ok=False)
		path.write_text(text, encoding='utf-8')
	print('V2.32 staged:', args.output)


if __name__ == '__main__':
	main()
