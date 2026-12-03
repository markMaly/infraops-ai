#!/usr/bin/env python3
"""Stage the English personalized UI on installed V2.30 or refresh V2.31."""

import argparse
import ast
from pathlib import Path


UI_PATH = Path(__file__).resolve().parents[1] / 'ui' / 'index.html'


def patch_agent(source):
	tree = ast.parse(source)
	assignments = [node for node in tree.body if isinstance(node, ast.Assign)
				   and any(isinstance(target, ast.Name) and target.id == 'HTML' for target in node.targets)]
	if len(assignments) != 1 or not isinstance(assignments[0].value, ast.Constant) or not isinstance(assignments[0].value.value, str):
		raise ValueError('Expected exactly one literal HTML assignment')
	old, new = '"version":"2.30"', '"version":"2.31"'
	if source.count(old) == 1 and new not in source:
		source = source.replace(old, new, 1)
	elif source.count(new) != 1 or old in source:
		raise ValueError('Installed V2.30 or V2.31 agent required')
	for old_language, new_language, expected in [('Respond in Slovak', 'Respond in English', 2),
												 ('Format answers in Slovak', 'Format answers in English', 1)]:
		if source.count(old_language) == expected and new_language not in source:
			source = source.replace(old_language, new_language)
		elif old_language in source or source.count(new_language) != expected:
			raise ValueError('Unexpected assistant language instructions')
	node = assignments[0]
	lines = source.splitlines(keepends=True)
	html = UI_PATH.read_text(encoding='utf-8')
	if '<html lang="en"' not in html or '</html>' not in html:
		raise ValueError('Invalid English UI asset')
	lines[node.lineno - 1:node.end_lineno] = ['HTML = ' + repr(html) + '\n']
	result = ''.join(lines)
	compile(result, 'app.py', 'exec')
	return result


def patch_executor(source):
	if 'def ubuntu_context(' not in source or 'def managed_command_run(' not in source:
		raise ValueError('Installed V2.30 executor required')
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
	for name, source in outputs.items():
		path = args.output / name
		path.touch(mode=0o600, exist_ok=False)
		path.write_text(source, encoding='utf-8')
	print(f'V2.31 staged: {args.output}')


if __name__ == '__main__':
	main()
