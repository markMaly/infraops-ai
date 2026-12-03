#!/usr/bin/env python3
"""Stage generic RouterOS reads and manually approved CLI commands from V2.25."""

import argparse
from pathlib import Path


AGENT = '''
def routeros_read(q):
	return device_rpc(dict(q, _ui='routeros_read'))


def propose_routeros_command(q):
	return device_rpc(dict(q, _ui='propose_routeros_command'))


add_tool('routeros_read',
		 'Read any enrolled RouterOS menu using print. Use an absolute slash-separated menu, e.g. /ip/firewall/filter. Full output stays in private local files, not model context; count-only returns a numeric count. Existing diagnostics provide interpreted output. Requires allow_routeros_read enrollment.',
		 {'device': {'type': 'string'}, 'path': {'type': 'string'},
		  'mode': {'type': 'string', 'enum': ['detail', 'terse', 'stats', 'count-only']}})
NEW_TOOLS['routeros_read'] = routeros_read

add_tool('propose_routeros_command',
		 'Propose ANY noninteractive RouterOS CLI command or script on an explicitly write-enrolled device: add, set, remove, enable, disable, move, reset, import, export, backup, restore, reboot, package management and other device-supported operations. Always requires manual Operations approval. Destructive operations can lose connectivity. No automatic verification or rollback; output is stored locally to avoid exposing secrets. Never include credentials in a proposal.',
		 {'device': {'type': 'string'}, 'command': {'type': 'string'}})
NEW_TOOLS['propose_routeros_command'] = propose_routeros_command


'''.expandtabs(4)

EXECUTOR = r'''
ROUTEROS_PRINT_MODES = {'detail', 'terse', 'stats', 'count-only'}


def routeros_cli_config(device, write=False):
	config = routeros_proposal_config(device)
	if write:
		changes = config.get('allow_changes', [])
		if not isinstance(changes, list) or 'routeros_command' not in changes:
			raise ValueError('Generic RouterOS commands are not enrolled')
	elif config.get('allow_routeros_read') is not True:
		raise ValueError('Generic RouterOS reads are not enrolled')
	return config


def routeros_cli_identity(config):
	before = routeros_snapshot(config, {'operation': 'routeros_command'})
	if before['identity'] != config.get('expected_identity'):
		raise ValueError('Live RouterOS identity differs from enrollment')
	return before


def routeros_validate_command(command):
	if (not isinstance(command, str) or not command.strip()
			or len(command.encode('utf-8')) > 16384
			or any(ord(c) < 32 and c not in '\n\r\t' for c in command)
			or '\x7f' in command):
		raise ValueError('Invalid RouterOS command; maximum 16384 UTF-8 bytes')
	return command


def routeros_cli_run(config, command):
	# Keep arbitrary device output out of RPC responses, model context and audit entries.
	folder = BASE / 'routeros-output'
	folder.mkdir(mode=0o700, exist_ok=True)
	info = folder.lstat()
	import stat
	if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
		raise ValueError('RouterOS output directory must be private and executor-owned')
	alias = config.get('ssh_alias', '')
	if not isinstance(alias, str) or not DEVICE_ID.fullmatch(alias):
		raise ValueError('Invalid enrolled SSH alias')
	token = secrets.token_hex(16)
	paths = {stream: folder / (token + '.' + stream) for stream in ('stdout', 'stderr')}
	files = {}
	try:
		for stream, path in paths.items():
			fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
			files[stream] = os.fdopen(fd, 'wb')
		try:
			result = subprocess.run(
				['/usr/bin/ssh', '-F', str(BASE / 'ssh-v222.conf'), '-o', 'BatchMode=yes',
				 '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=5', '-o',
				 'ClearAllForwardings=yes', '-o', 'RequestTTY=no', '--', alias, command],
				stdin=subprocess.DEVNULL, stdout=files['stdout'], stderr=files['stderr'], timeout=60,
			)
			code, timed_out = result.returncode, False
		except subprocess.TimeoutExpired:
			code, timed_out = None, True
	finally:
		for file in files.values():
			file.close()
	return {'exit_code': code, 'timed_out': timed_out,
			'output': {stream: {'path': str(path), 'bytes': path.stat().st_size}
					   for stream, path in paths.items()},
			'verified': False}


def routeros_read_dispatch(q):
	if set(q) != {'_ui', 'device', 'path', 'mode'}:
		raise ValueError('Invalid RouterOS read request')
	path, mode = q['path'], q['mode']
	# Slash-delimited command paths prevent a menu argument from becoming a CLI verb.
	if (not isinstance(path, str) or len(path) > 256
			or not re.fullmatch(r'(?:/[a-z][a-z0-9-]*)+', path)
			or not isinstance(mode, str) or mode not in ROUTEROS_PRINT_MODES):
		raise ValueError('Use an absolute slash-separated menu and supported print mode')
	config = routeros_cli_config(q['device'])
	before = routeros_cli_identity(config)
	check = ':if ([/system identity get name] != "' + before['identity'] + '") do={ :error "identity changed" }; '
	result = routeros_cli_run(config, check + path + '/print ' + mode + ' without-paging')
	result.update(device=q['device'], path=path, mode=mode, live_read=True)
	if mode == 'count-only' and result['exit_code'] == 0 and not result['timed_out']:
		output = Path(result['output']['stdout']['path'])
		if output.stat().st_size <= 64:
			count = output.read_text().strip()
			if re.fullmatch(r'[0-9]+', count):
				result['count'] = int(count)
	record({'kind': 'routeros_read', 'device': q['device'], 'path': path, 'mode': mode, 'results': result})
	return result


def routeros_command_propose(q):
	if set(q) != {'_ui', 'device', 'command'}:
		raise ValueError('Invalid RouterOS command proposal')
	command = routeros_validate_command(q['command'])
	config = routeros_cli_config(q['device'], write=True)
	with LOCK:
		before = routeros_cli_identity(config)
		entry = {'id': secrets.token_hex(12), 'kind': 'routeros_command',
				 'request': {'selector': q['device'], 'operation': 'RouterOS CLI command', 'command': command},
				 'created': time.time(), 'before': before, 'enrollment': config, 'status': 'pending',
				 'warning': 'Arbitrary command: review the exact command. No automatic rollback or verification. Output is local only.'}
		save(entry)
		record(dict(entry))
		return entry


def routeros_command_decide(entry, action, source='manual'):
	if source != 'manual' or action not in ('approve', 'reject'):
		raise ValueError('Manual approve or reject required')
	with LOCK:
		if entry['status'] != 'pending':
			raise ValueError('RouterOS command is not pending; never replay an uncertain write')
		if action == 'reject':
			entry['status'] = 'rejected'
		elif time.time() - entry['created'] > 600:
			entry['status'] = 'expired'
		else:
			try:
				request = entry['request']
				command = routeros_validate_command(request['command'])
				config = routeros_cli_config(request['selector'], write=True)
				if config != entry['enrollment'] or routeros_cli_identity(config) != entry['before']:
					entry['status'] = 'conflict'
				else:
					check = ':if ([/system identity get name] != "' + entry['before']['identity'] + '") do={ :error "identity changed" }; '
					entry['status'] = 'executing'
					save(entry)
					record(dict(entry))
					entry['results'] = routeros_cli_run(config, check + command)
					# Even exit code zero does not prove a configuration change succeeded.
					entry['status'] = 'manual_review'
			except Exception:
				entry['status'] = 'manual_review' if entry['status'] == 'executing' else 'conflict_or_unavailable'
		save(entry)
		record(dict(entry))
		return entry


'''


EXECUTOR = EXECUTOR.expandtabs(4)


def replace(source, old, new):
	if source.count(old) != 1:
		raise ValueError(f'Expected exactly one occurrence of {old!r}')
	return source.replace(old, new, 1)


def patch_agent(source):
	anchor = 'def api(items, incident=False, final_only=False, session="legacy", selected_model=None, knowledge_context=""):'
	source = replace(source, anchor, AGENT + anchor)
	anchor = "    if knowledge_context: payload['input']="
	policy = (
		'RouterOS V2.26: older restrictions still apply to older typed tools, not to the new generic tools. '
		'Use registered_devices for enrolled aliases. routeros_read prints any slash-separated RouterOS menu '
		'on a read-enrolled device; full output stays in private executor files because it may contain secrets. '
		'Use existing diagnostics for model-readable evidence or count-only for a numeric count. '
		'For explicit user requests, propose_routeros_command supports any noninteractive CLI command or script '
		'the device and enrolled SSH account permit, including all read/write and maintenance commands. '
		'It always needs manual Operations approval and routeros_command write enrollment, regardless of automatic policy. '
		'Never put credentials or secrets into commands or ask to load secret-bearing output into chat. '
		'Review destructive effects and management connectivity before proposing. No automatic rollback or verification. '
		'manual_review means the outcome is unverified even when exit_code is zero; do not claim verified success '
		'or retry uncertain commands. Verify with separate safe diagnostics. Commands requiring a terminal or '
		'interactive confirmation are not supported. Device packages, RouterOS version and permissions govern availability.'
	)
	source = replace(source, anchor, "    payload['instructions'] += " + repr('\n' + policy) + '\n' + anchor)
	return replace(source, '"version":"2.25"', '"version":"2.26"')


def patch_executor(source):
	if 'def routeros_cli_run(' in source:
		raise ValueError('V2.26 RouterOS executor is already staged')
	if 'def routeros_snapshot(config, request):' not in source or 'ROUTEROS_BRIDGE_FIELDS = ' not in source:
		raise ValueError('V2.25 RouterOS executor required')
	anchor = "def decide(ident,action,source='manual'):"
	source = replace(source, anchor, EXECUTOR + anchor)
	anchor = "        if e.get('kind') == 'routeros_change':"
	source = replace(source, anchor,
					 "        if e.get('kind') == 'routeros_command':\n"
					 "            return routeros_command_decide(e, action, source)\n" + anchor)
	anchor = "    if op == 'propose_routeros_change':"
	return replace(source, anchor,
				   "    if op == 'routeros_read':\n"
				   "        return routeros_read_dispatch(q)\n"
				   "    if op == 'propose_routeros_command':\n"
				   "        return routeros_command_propose(q)\n" + anchor)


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
	print(f'V2.26 staged: {args.output}')


if __name__ == '__main__':
	main()
