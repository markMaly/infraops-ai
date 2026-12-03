#!/usr/bin/env python3
"""Stage QNAP HTTPS/SSH and Raspberry Pi SSH access from installed V2.27 sources."""

import argparse
from pathlib import Path


AGENT = '''
def managed_device_tool(operation):
	def call(q):
		return device_rpc(dict(q, _ui=operation))
	return call


for name, description, properties in (
	('ssh_read', 'Run one named operator-enrolled read command on a QNAP or SSH host such as Raspberry Pi. No command interpolation. Full output remains in private local executor files.',
	 {'device': {'type': 'string'}, 'operation': {'type': 'string'}}),
	('propose_ssh_command', 'Propose any noninteractive SSH command/script on an explicitly enrolled Raspberry Pi, QNAP or other SSH host. Always manual Operations approval. Review destructive effects and sudo privileges. No automatic verification, rollback or retries. Never include secrets.',
	 {'device': {'type': 'string'}, 'command': {'type': 'string'}}),
	('qnap_read', 'GET an exact operator-enrolled QNAP HTTPS API target including query. Authentication is added privately by executor. Full responses remain in private local files.',
	 {'device': {'type': 'string'}, 'path': {'type': 'string'}}),
	('propose_qnap_request', 'Propose any QNAP HTTPS API request permitted by firmware/account. All unrestricted requests including GET require manual Operations approval. Private headers/query parameters supply sessions; never include secrets in path/body. Body encoding none requires empty body/content_type; otherwise json, text or base64. No automatic verification or rollback.',
	 {'device': {'type': 'string'},
	  'method': {'type': 'string', 'enum': ['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE']},
	  'path': {'type': 'string'}, 'body': {'type': 'string'},
	  'encoding': {'type': 'string', 'enum': ['none', 'json', 'text', 'base64']},
	  'content_type': {'type': 'string'}}),
):
	add_tool(name, description, properties)
	NEW_TOOLS[name] = managed_device_tool(name)


'''.expandtabs(4)

EXECUTOR = r'''
import threading as managed_threading

SSH_OUTPUT_LIMIT = 2000000


def managed_config(device, types):
	configs = enrolled_devices()
	config = configs.get(device) if isinstance(device, str) else None
	if not isinstance(config, dict) or config.get('type') not in types:
		raise ValueError('Device type is not enrolled for this operation')
	return config


def managed_permission(config, operation):
	allowed = config.get('allow_changes', [])
	if not isinstance(allowed, list) or operation not in allowed:
		raise ValueError('Generic operation is not enrolled')


def ssh_command_value(command):
	if (not isinstance(command, str) or not command.strip()
			or len(command.encode('utf-8')) > 16384
			or any(ord(c) < 32 and c not in '\n\r\t' for c in command) or '\x7f' in command):
		raise ValueError('Invalid SSH command; maximum 16384 UTF-8 bytes')
	return command


def managed_ssh_context(device, write=False):
	config = managed_config(device, ('ssh', 'raspberry_pi', 'qnap'))
	alias = config.get('ssh_alias', '')
	if not isinstance(alias, str) or not DEVICE_ID.fullmatch(alias):
		raise ValueError('Invalid enrolled SSH alias')
	if write:
		managed_permission(config, 'ssh_command')
	elif config.get('allow_ssh_read') is not True:
		raise ValueError('Generic SSH reads are not enrolled')
	return config


def managed_ssh_run(config, command):
	ssh_command_value(command)
	alias = config.get('ssh_alias', '')
	if not isinstance(alias, str) or not DEVICE_ID.fullmatch(alias):
		raise ValueError('Invalid enrolled SSH alias')
	folder = BASE / 'ssh-output'
	folder.mkdir(mode=0o700, exist_ok=True)
	hc3_private_path(folder, directory=True)
	token = secrets.token_hex(16)
	paths = {name: folder / (token + '.' + name) for name in ('stdout', 'stderr')}
	files, sizes, errors, workers = {}, {}, [], []
	process = None

	def collect(name, stream):
		sizes[name] = 0
		try:
			with stream:
				while True:
					chunk = stream.read(65536)
					if not chunk:
						break
					remaining = max(0, SSH_OUTPUT_LIMIT - sizes[name])
					files[name].write(chunk[:remaining])
					sizes[name] += len(chunk)
		except Exception:
			errors.append(name)
			process.kill()

	try:
		for name, path in paths.items():
			fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
			files[name] = os.fdopen(fd, 'wb')
		process = subprocess.Popen(
			['/usr/bin/ssh', '-F', str(BASE / 'ssh-v222.conf'), '-o', 'BatchMode=yes',
			 '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=5', '-o',
			 'ClearAllForwardings=yes', '-o', 'RequestTTY=no', '--', alias, command],
			stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
		)
		for name in paths:
			worker = managed_threading.Thread(target=collect, args=(name, getattr(process, name)))
			workers.append(worker)
			worker.start()
		try:
			code, timed_out = process.wait(timeout=60), False
		except subprocess.TimeoutExpired:
			process.kill()
			process.wait()
			code, timed_out = None, True
	finally:
		if process is not None and process.poll() is None:
			process.kill()
			process.wait()
		for worker in workers:
			worker.join()
		for file in files.values():
			file.close()
	return {'exit_code': code, 'timed_out': timed_out, 'capture_error': bool(errors), 'verified': False,
			'output': {name: {'path': str(path), 'bytes': path.stat().st_size,
							  'truncated': sizes[name] > SSH_OUTPUT_LIMIT} for name, path in paths.items()}}


def ssh_read_dispatch(q):
	if not isinstance(q, dict) or set(q) != {'_ui', 'device', 'operation'} or not isinstance(q['operation'], str):
		raise ValueError('Invalid SSH read request')
	config = managed_ssh_context(q['device'])
	commands = config.get('ssh_read_commands', {})
	command = commands.get(q['operation']) if isinstance(commands, dict) else None
	ssh_command_value(command)
	result = managed_ssh_run(config, command)
	record({'kind': 'ssh_read', 'device': q['device'], 'operation': q['operation'], 'results': result})
	return result


def qnap_target(path):
	return hc3_target(path, prefix='/')


def qnap_context(device, write=False):
	config = managed_config(device, ('qnap',))
	if write:
		managed_permission(config, 'qnap_request')
	elif config.get('allow_qnap_read') is not True:
		raise ValueError('Generic QNAP reads are not enrolled')
	origin = config.get('url')
	if (not isinstance(origin, str) or '\\' in origin
			or any(ord(c) < 33 or ord(c) > 126 for c in origin)):
		raise ValueError('Invalid QNAP HTTPS origin')
	parts = hc3_url.urlsplit(origin)
	if (parts.scheme != 'https' or not parts.hostname or parts.username is not None
			or parts.query or parts.fragment or '?' in origin or '#' in origin
			or parts.path not in ('', '/') or parts.netloc.endswith(':') or parts.port == 0):
		raise ValueError('QNAP requires an enrolled HTTPS origin')
	name = config.get('credentials', '')
	if not isinstance(name, str) or not DEVICE_ID.fullmatch(name):
		raise ValueError('Invalid QNAP credential file name')
	path = BASE / name
	hc3_private_path(path)
	with path.open('rb') as file:
		raw = file.read(65537)
	if len(raw) > 65536:
		raise ValueError('QNAP credential file is too large')
	secret = json.loads(raw)
	headers, query = secret.get('headers', {}), secret.get('query', {})
	if not isinstance(headers, dict) or not isinstance(query, dict) or not (headers or query):
		raise ValueError('QNAP authentication requires private headers or query parameters')
	for key, value in headers.items():
		if (not isinstance(key, str) or not re.fullmatch(r'[A-Za-z0-9-]{1,80}', key)
				or key.lower() in {'host', 'content-length', 'transfer-encoding', 'connection', 'content-type'}
				or key.lower().startswith('proxy-') or not isinstance(value, str)
				or any(ord(c) < 32 or ord(c) > 126 for c in value)):
			raise ValueError('Invalid private QNAP header')
	for key, value in query.items():
		if not isinstance(key, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,80}', key) or not isinstance(value, str):
			raise ValueError('Invalid private QNAP query parameter')
	return config, headers, query, hc3_hashlib.sha256(raw).hexdigest()


def qnap_request_url(config, query, path):
	qnap_target(path)
	public_keys = {key.lower() for key, _ in hc3_url.parse_qsl(hc3_url.urlsplit(path).query, keep_blank_values=True)}
	if public_keys & {key.lower() for key in query}:
		raise ValueError('Private QNAP query parameters cannot be supplied in a proposal')
	url = config['url'].rstrip('/') + path
	if query:
		url += ('&' if '?' in path else '?') + hc3_url.urlencode(query)
	return url


def qnap_rest_call(config, headers, query, q):
	url = qnap_request_url(config, query, q['path'])
	return hc3_rest_call(config, headers, q, target_validator=qnap_target,
						 request_url=url, output_folder='qnap-output')


def qnap_read_dispatch(q):
	if not isinstance(q, dict) or set(q) != {'_ui', 'device', 'path'}:
		raise ValueError('Invalid QNAP read request')
	path = qnap_target(q['path'])
	config, headers, query, _ = qnap_context(q['device'])
	targets = config.get('qnap_read_targets', [])
	if not isinstance(targets, list) or path not in targets:
		raise ValueError('Exact QNAP read target is not enrolled')
	request = dict(q, method='GET', body='', encoding='none', content_type='')
	result = qnap_rest_call(config, headers, query, request)
	record({'kind': 'qnap_read', 'device': q['device'], 'path': path, 'results': result})
	return result


def managed_proposal_context(q, kind):
	if kind == 'managed_ssh_command':
		if not isinstance(q, dict) or set(q) != {'_ui', 'device', 'command'}:
			raise ValueError('Invalid SSH command proposal')
		ssh_command_value(q['command'])
		return managed_ssh_context(q['device'], write=True), None
	if kind != 'qnap_request':
		raise ValueError('Unknown managed proposal kind')
	hc3_request_data(q, target_validator=qnap_target)
	config, _, query, fingerprint = qnap_context(q['device'], write=True)
	qnap_request_url(config, query, q['path'])
	return config, fingerprint


def managed_propose(q, kind):
	with LOCK:
		config, fingerprint = managed_proposal_context(q, kind)
		request = {key: value for key, value in q.items() if key != '_ui'}
		request.update(selector=q['device'], operation='SSH command' if kind == 'managed_ssh_command' else 'QNAP ' + q['method'] + ' ' + q['path'])
		entry = {'id': secrets.token_hex(12), 'kind': kind, 'request': request,
				 'created': time.time(), 'enrollment': config, 'credentials_sha256': fingerprint,
				 'status': 'pending', 'warning': 'Review the exact request. No automatic verification or rollback. Output stays local.'}
		save(entry)
		record(dict(entry))
		return entry


def managed_decide(entry, action, source='manual'):
	if source != 'manual' or action not in ('approve', 'reject'):
		raise ValueError('Manual approve or reject required')
	with LOCK:
		if entry['status'] != 'pending':
			raise ValueError('Request is not pending; never replay an uncertain write')
		if action == 'reject':
			entry['status'] = 'rejected'
		elif time.time() - entry['created'] > 600:
			entry['status'] = 'expired'
		else:
			try:
				kind, stored = entry['kind'], entry['request']
				keys = ('device', 'command') if kind == 'managed_ssh_command' else ('device', 'method', 'path', 'body', 'encoding', 'content_type')
				q = {key: stored[key] for key in keys}
				q['_ui'] = 'propose_ssh_command' if kind == 'managed_ssh_command' else 'propose_qnap_request'
				config, fingerprint = managed_proposal_context(q, kind)
				if config != entry['enrollment'] or fingerprint != entry['credentials_sha256']:
					entry['status'] = 'conflict'
				else:
					# Recheck the credentials used for sending before marking execution.
					if kind == 'qnap_request':
						current, headers, query, current_fingerprint = qnap_context(q['device'], write=True)
						if current != config or current_fingerprint != fingerprint:
							raise ValueError('QNAP authentication changed')
					entry['status'] = 'executing'
					save(entry)
					record(dict(entry))
					entry['results'] = (managed_ssh_run(config, q['command']) if kind == 'managed_ssh_command'
										else qnap_rest_call(config, headers, query, q))
					entry['status'] = 'manual_review'
			except Exception:
				entry['status'] = 'manual_review' if entry['status'] == 'executing' else 'conflict_or_unavailable'
		save(entry)
		record(dict(entry))
		return entry


'''.expandtabs(4)


def replace(source, old, new):
	if source.count(old) != 1:
		raise ValueError(f'Expected exactly one occurrence of {old!r}')
	return source.replace(old, new, 1)


def patch_agent(source):
	anchor = 'def api(items, incident=False, final_only=False, session="legacy", selected_model=None, knowledge_context=""):'
	source = replace(source, anchor, AGENT + anchor)
	anchor = "    if knowledge_context: payload['input']="
	policy = (
		'V2.28: enrolled QNAP supports SSH and generic HTTPS API requests; Raspberry Pi and other enrolled '
		'SSH hosts support arbitrary noninteractive commands through propose_ssh_command. '
		'Use registered_devices for aliases. ssh_read executes only a named operator-enrolled command, '
		'never interpolate user text into it. qnap_read GET targets must be exactly operator-enrolled. '
		'All unrestricted commands and API requests, including unknown GET targets, require manual Operations '
		'approval through propose_ssh_command or propose_qnap_request; automatic policy cannot approve them. '
		'QNAP credentials/session headers/query parameters stay private on the executor. Do not invent a login '
		'endpoint or include secrets in proposals. Firmware/account permissions govern API availability; '
		'HTTP 200 may contain a QNAP authentication/application error. Session renewal/MFA is operator-managed. '
		'Outputs stay in private local files, not model context. No generic rollback, automatic retry or state '
		'verification. manual_review is not verified success, even for exit zero or HTTP 2xx. '
		'Check destructive effects and management connectivity, and independently verify outcomes.'
	)
	source = replace(source, anchor, "    payload['instructions'] += " + repr('\n' + policy) + '\n' + anchor)
	return replace(source, '"version":"2.27"', '"version":"2.28"')


def patch_executor(source):
	if 'def managed_ssh_run(' in source:
		raise ValueError('V2.28 executor is already staged')
	if 'def hc3_rest_call(config, headers, request):' not in source:
		raise ValueError('V2.27 executor required')
	source = replace(source, 'def hc3_target(path):', "def hc3_target(path, prefix='/api/'):")
	source = replace(source, "not parts.path.startswith('/api/')", 'not parts.path.startswith(prefix)')
	source = replace(source, 'def hc3_request_data(q):', 'def hc3_request_data(q, target_validator=hc3_target):')
	source = replace(source, "    hc3_target(q['path'])", "    target_validator(q['path'])")
	source = replace(source, 'def hc3_rest_call(config, headers, request):',
					 "def hc3_rest_call(config, headers, request, target_validator=hc3_target, request_url=None, output_folder='hc3-output'):")
	source = replace(source, '    data = hc3_request_data(request)', '    data = hc3_request_data(request, target_validator=target_validator)')
	source = replace(source, "hc3_http.Request(config['url'].rstrip('/') + request['path'],", "hc3_http.Request(request_url if request_url is not None else config['url'].rstrip('/') + request['path'],")
	source = replace(source, "    folder = BASE / 'hc3-output'", '    folder = BASE / output_folder')
	anchor = "def decide(ident,action,source='manual'):"
	source = replace(source, anchor, EXECUTOR + anchor)
	anchor = "        if e.get('kind') == 'hc3_request':"
	source = replace(source, anchor,
					 "        if e.get('kind') in ('managed_ssh_command', 'qnap_request'):\n"
					 "            return managed_decide(e, action, source)\n" + anchor)
	anchor = "    if op == 'hc3_read':"
	return replace(source, anchor,
				   "    if op == 'ssh_read':\n"
				   "        return ssh_read_dispatch(q)\n"
				   "    if op == 'qnap_read':\n"
				   "        return qnap_read_dispatch(q)\n"
				   "    if op == 'propose_ssh_command':\n"
				   "        return managed_propose(q, 'managed_ssh_command')\n"
				   "    if op == 'propose_qnap_request':\n"
				   "        return managed_propose(q, 'qnap_request')\n" + anchor)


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
	print(f'V2.28 staged: {args.output}')


if __name__ == '__main__':
	main()
