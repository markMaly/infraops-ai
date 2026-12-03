#!/usr/bin/env python3
"""Stage Ubuntu SSH and local command operations from installed V2.29 sources."""

import argparse
from pathlib import Path


AGENT = '''
for name, description, properties in (
	('ubuntu_read',
	 'Run one named operator-enrolled Ubuntu read command over configured SSH or local executor transport. Local means the executor namespace, not automatically the physical host. Output stays in private local files.',
	 {'device': {'type': 'string'}, 'operation': {'type': 'string'}}),
	('propose_ubuntu_command',
	 'Propose any noninteractive Ubuntu command/script permitted by the enrolled SSH account or local executor user. Supports diagnostics, packages, services, files, users, permissions, networking, storage and maintenance through arbitrary commands. Always manual Operations approval. Local execution can modify the executor itself; not a sandbox. No automatic sudo, verification, rollback or retries. Never include secrets.',
	 {'device': {'type': 'string'}, 'command': {'type': 'string'}}),
):
	add_tool(name, description, properties)
	NEW_TOOLS[name] = managed_device_tool(name)


'''.expandtabs(4)

EXECUTOR = r'''
import signal as ubuntu_signal
import sys as ubuntu_sys


def ubuntu_local_identity():
	if ubuntu_sys.platform != 'linux':
		raise ValueError('Local Ubuntu commands require a Linux executor runtime')
	release = dict(line.split('=', 1) for line in Path('/etc/os-release').read_text(encoding='utf-8').splitlines()
				   if '=' in line and not line.startswith('#'))
	if release.get('ID', '').strip().strip('"\'') != 'ubuntu':
		raise ValueError('Local executor runtime is not Ubuntu')
	machine = Path('/etc/machine-id').read_text(encoding='ascii').strip().lower()
	if not re.fullmatch(r'[0-9a-f]{32}', machine):
		raise ValueError('Local machine-id is unavailable or invalid')
	return {'transport': 'local', 'os_id': 'ubuntu', 'euid': os.geteuid(),
			'machine_id_sha256': hc3_hashlib.sha256(machine.encode('ascii')).hexdigest()}


def ubuntu_context(device, write=False):
	config = managed_config(device, ('ubuntu',))
	if write:
		managed_permission(config, 'ubuntu_command')
	elif config.get('allow_ubuntu_read') is not True:
		raise ValueError('Ubuntu reads are not enrolled')
	transport = config.get('transport')
	if transport == 'ssh':
		alias = config.get('ssh_alias', '')
		if not isinstance(alias, str) or not DEVICE_ID.fullmatch(alias):
			raise ValueError('Invalid enrolled Ubuntu SSH alias')
		identity = {'transport': 'ssh', 'ssh_alias': alias}
	elif transport == 'local':
		if config.get('allow_local_execution') is not True:
			raise ValueError('Local Ubuntu execution requires explicit enrollment')
		expected = config.get('expected_machine_id_sha256')
		if not isinstance(expected, str) or not re.fullmatch(r'[0-9a-f]{64}', expected):
			raise ValueError('Enroll the exact local machine-id SHA-256 digest')
		identity = ubuntu_local_identity()
		if identity['machine_id_sha256'] != expected:
			raise ValueError('Local executor identity differs from enrollment')
	else:
		raise ValueError('Ubuntu transport must be explicitly ssh or local')
	return config, identity


def ubuntu_run(config, command):
	ssh_command_value(command)
	if config['transport'] == 'ssh':
		result = managed_ssh_run(config, command)
	elif config['transport'] == 'local':
		result = managed_command_run(['/bin/bash', '--noprofile', '--norc', '-c', command],
									 'ubuntu-local-output', local=True)
	else:
		raise ValueError('Unsupported Ubuntu transport')
	result['transport'] = config['transport']
	return result


def ubuntu_read_dispatch(q):
	if not isinstance(q, dict) or set(q) != {'_ui', 'device', 'operation'} or not isinstance(q['operation'], str):
		raise ValueError('Invalid Ubuntu read request')
	config, _ = ubuntu_context(q['device'])
	commands = config.get('ubuntu_read_commands', {})
	command = commands.get(q['operation']) if isinstance(commands, dict) else None
	ssh_command_value(command)
	result = ubuntu_run(config, command)
	record({'kind': 'ubuntu_read', 'device': q['device'], 'operation': q['operation'], 'results': result})
	return result


def ubuntu_command_propose(q):
	if not isinstance(q, dict) or set(q) != {'_ui', 'device', 'command'}:
		raise ValueError('Invalid Ubuntu command proposal')
	ssh_command_value(q['command'])
	with LOCK:
		config, identity = ubuntu_context(q['device'], write=True)
		entry = {'id': secrets.token_hex(12), 'kind': 'ubuntu_command',
				 'request': {'selector': q['device'], 'operation': 'Ubuntu ' + config['transport'] + ' command',
							 'device': q['device'], 'transport': config['transport'], 'command': q['command']},
				 'created': time.time(), 'enrollment': config, 'before': identity, 'status': 'pending',
				 'warning': 'Review exact target/transport/command and privileges. Local commands can modify the executor. No sandbox, automatic rollback or state verification.'}
		save(entry)
		record(dict(entry))
		return entry


def ubuntu_command_decide(entry, action, source='manual'):
	if source != 'manual' or action not in ('approve', 'reject'):
		raise ValueError('Manual approve or reject required')
	with LOCK:
		if entry['status'] != 'pending':
			raise ValueError('Ubuntu command is not pending; never replay an uncertain write')
		if action == 'reject':
			entry['status'] = 'rejected'
		elif time.time() - entry['created'] > 600:
			entry['status'] = 'expired'
		else:
			try:
				request = entry['request']
				ssh_command_value(request['command'])
				config, identity = ubuntu_context(request['device'], write=True)
				if config != entry['enrollment'] or identity != entry['before']:
					entry['status'] = 'conflict'
				else:
					entry['status'] = 'executing'
					save(entry)
					record(dict(entry))
					entry['results'] = ubuntu_run(config, request['command'])
					entry['status'] = 'manual_review'
			except Exception:
				entry['status'] = 'manual_review' if entry['status'] == 'executing' else 'conflict_or_unavailable'
		save(entry)
		record(dict(entry))
		return entry


'''.expandtabs(4)

STOP = '''
	stopped = False

	def stop():
		nonlocal stopped
		if local:
			if not stopped:
				try:
					os.killpg(process.pid, ubuntu_signal.SIGKILL)
				except ProcessLookupError:
					pass
				stopped = True
		else:
			process.kill()
'''.expandtabs(4)


def replace(source, old, new):
	if source.count(old) != 1:
		raise ValueError(f'Expected exactly one occurrence of {old!r}')
	return source.replace(old, new, 1)


def patch_command_runner(source):
	start = source.index('def managed_ssh_run(config, command):')
	end = source.index('def ssh_read_dispatch(q):', start)
	original = source[start:end]
	folder = "    folder = BASE / 'ssh-output'"
	header = original[:original.index(folder)]
	runner = replace(original, header, 'def managed_command_run(argv, output_folder, local=False):\n')
	runner = replace(runner, folder, '    folder = BASE / output_folder')
	marker = '        process = subprocess.Popen(\n'
	argv_start = runner.index(marker) + len(marker)
	argv_end = runner.index('            stdin=subprocess.DEVNULL', argv_start)
	ssh_argv = runner[argv_start:argv_end].strip().removesuffix(',')
	runner = replace(runner, runner[argv_start:argv_end], '            argv,\n')
	options = (
		"        options = {'start_new_session': True, 'cwd': '/', 'env': {"
		"'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'HOME': '/', 'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8'}} if local else {}\n"
	)
	runner = replace(runner, marker, options + marker)
	runner = replace(runner, 'stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,',
					 'stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **options,')
	if runner.count('process.kill()') != 3:
		raise ValueError('Unexpected command cleanup structure')
	runner = runner.replace('process.kill()', 'stop()')
	runner = replace(runner, '    process = None\n', '    process = None\n' + STOP)
	runner = replace(runner, '    finally:\n', '    finally:\n        if process is not None and local:\n            stop()\n')
	runner = replace(runner, 'args=(name, getattr(process, name)))', 'args=(name, getattr(process, name)), daemon=local)')
	runner = replace(runner, '            worker.join()',
					 '            worker.join(timeout=2 if local else None)\n'
					 "            if worker.is_alive():\n                errors.append('incomplete')")
	wrapper = header + '    return managed_command_run(\n        ' + ssh_argv + ", 'ssh-output')\n\n\n"
	return replace(source, original, runner + wrapper)


def patch_agent(source):
	anchor = 'def api(items, incident=False, final_only=False, session="legacy", selected_model=None, knowledge_context=""):'
	source = replace(source, anchor, AGENT + anchor)
	anchor = "    if knowledge_context: payload['input']="
	policy = (
		'Ubuntu V2.30: ubuntu_read runs only named operator-enrolled read commands. '
		'propose_ubuntu_command supports arbitrary noninteractive commands/scripts over the explicitly '
		'enrolled SSH or local transport, including services, packages, files, accounts, permissions, '
		'networking, storage and maintenance within account permissions. Always manual Operations approval. '
		'Use registered_devices for aliases; never infer enrollment from discovery. '
		'Local means the executor runtime/container, not automatically the physical host. It requires '
		'separate local opt-in, Ubuntu OS and machine-id checks, and runs with executor privileges. '
		'This is not a sandbox: local commands can change executor code, enrollment and audit. '
		'No automatic sudo grant; do not include passwords/secrets in commands. '
		'Review exact target, transport, command, destructive effects and recovery access. '
		'No interactive stdin/TTY, automatic rollback, retry or state verification. '
		'Output stays in private local files. Exit zero and manual_review never establish verified success. '
		'Local timeouts clean up the command process group, but detached daemons/services or completed '
		'writes may survive. Long-running/interactive jobs require an operator workflow.'
	)
	source = replace(source, anchor, "    payload['instructions'] += " + repr('\n' + policy) + '\n' + anchor)
	return replace(source, '"version":"2.29"', '"version":"2.30"')


def patch_executor(source):
	if 'def ubuntu_context(' in source:
		raise ValueError('V2.30 executor is already staged')
	if 'def technitium_rest_call(' not in source:
		raise ValueError('V2.29 executor required')
	source = patch_command_runner(source)
	anchor = "def decide(ident,action,source='manual'):"
	source = replace(source, anchor, EXECUTOR + anchor)
	anchor = "        if e.get('kind') == 'technitium_request':"
	source = replace(source, anchor,
					 "        if e.get('kind') == 'ubuntu_command':\n"
					 "            return ubuntu_command_decide(e, action, source)\n" + anchor)
	anchor = "    if op == 'technitium_api_read':"
	return replace(source, anchor,
				   "    if op == 'ubuntu_read':\n"
				   "        return ubuntu_read_dispatch(q)\n"
				   "    if op == 'propose_ubuntu_command':\n"
				   "        return ubuntu_command_propose(q)\n" + anchor)


def main():
	parser = argparse.ArgumentParser(description=__doc__)
	parser.add_argument('agent', type=Path)
	parser.add_argument('executor', type=Path)
	parser.add_argument('output', type=Path)
	args = parser.parse_args()
	outputs = {'app.py': patch_agent(args.agent.read_text(encoding='utf-8')),
			   'executor.py': patch_executor(args.executor.read_text(encoding='utf-8'))}
	for name, source in outputs.items():
		compile(source, name, 'exec')
	args.output.mkdir(mode=0o700)
	for name, source in outputs.items():
		path = args.output / name
		path.touch(mode=0o600, exist_ok=False)
		path.write_text(source, encoding='utf-8')
	print(f'V2.30 staged: {args.output}')


if __name__ == '__main__':
	main()
