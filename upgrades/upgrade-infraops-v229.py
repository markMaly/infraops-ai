#!/usr/bin/env python3
"""Stage generic Technitium DNS HTTP API access from installed V2.28 sources."""

import argparse
from pathlib import Path


AGENT = '''
for name, description, properties in (
	('technitium_api_read',
	 'GET an exact operator-enrolled safe Technitium API target, including query. Private Bearer token is added by executor. Response bodies stay in private local files; returns transport/API status metadata only. Use existing technitium_read, technitium_records and technitium_probe for model-readable DNS evidence.',
	 {'device': {'type': 'string'}, 'path': {'type': 'string'}}),
	('propose_technitium_request',
	 'Propose any Technitium /api/ request permitted by server version/token permissions. Always manual Operations approval, including unrestricted GET. One enrolled server only; no automatic replication, rollback or DNS-state verification. Never include tokens/passwords in path/body. Body encoding none requires empty body/content_type; otherwise json, text or base64.',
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
TECHNITIUM_AUTH_FIELDS = {'token', 'authtoken', 'authorization', 'password', 'passwd', 'newpassword'}


def technitium_context(device, write=False):
	config = managed_config(device, ('technitium',))
	if write:
		managed_permission(config, 'technitium_request')
	elif config.get('allow_technitium_read') is not True:
		raise ValueError('Generic Technitium reads are not enrolled')
	origin = config.get('url')
	if (not isinstance(origin, str) or '\\' in origin
			or any(ord(c) < 33 or ord(c) > 126 for c in origin)):
		raise ValueError('Invalid Technitium HTTPS origin')
	parts = hc3_url.urlsplit(origin)
	if (parts.scheme != 'https' or not parts.hostname or parts.username is not None
			or parts.query or parts.fragment or '?' in origin or '#' in origin
			or parts.path not in ('', '/') or parts.netloc.endswith(':') or parts.port == 0):
		raise ValueError('Technitium requires an enrolled HTTPS origin')
	name = config.get('credentials', '')
	if not isinstance(name, str) or not DEVICE_ID.fullmatch(name):
		raise ValueError('Invalid Technitium credential file name')
	path = BASE / name
	hc3_private_path(path)
	with path.open('rb') as file:
		raw = file.read(65537)
	if len(raw) > 65536:
		raise ValueError('Technitium credential file is too large')
	secret = json.loads(raw)
	token = secret.get('token') if isinstance(secret, dict) else None
	if not isinstance(token, str) or not re.fullmatch(r'[!-~]{1,8192}', token):
		raise ValueError('Invalid Technitium API token')
	headers = {'Authorization': 'Bearer ' + token, 'Accept': 'application/json'}
	return config, headers, hc3_hashlib.sha256(raw).hexdigest()


def technitium_no_public_auth(keys):
	if any(key.strip().lower().replace('-', '').replace('_', '') in TECHNITIUM_AUTH_FIELDS for key in keys):
		raise ValueError('Technitium authentication belongs in the private credential file, not request parameters')


def technitium_validate(q):
	data = hc3_request_data(q)
	technitium_no_public_auth(key for key, _ in hc3_url.parse_qsl(hc3_url.urlsplit(q['path']).query, keep_blank_values=True))
	if data is not None:
		mime = q['content_type'].split(';', 1)[0].strip().lower()
		if mime == 'application/x-www-form-urlencoded':
			technitium_no_public_auth(key for key, _ in hc3_url.parse_qsl(data.decode('utf-8'), keep_blank_values=True))
		elif q['encoding'] == 'json' or mime == 'application/json' or mime.endswith('+json'):
			body = json.loads(data)
			if isinstance(body, dict):
				technitium_no_public_auth(body)
	return data


def technitium_rest_call(config, headers, q):
	technitium_validate(q)
	result = hc3_rest_call(config, headers, q, output_folder='technitium-output')
	api_status = 'unavailable'
	if not result['transport_error'] and not result['truncated']:
		try:
			with Path(result['output']['path']).open('rb') as file:
				raw = file.read(HC3_RESPONSE_LIMIT + 1)
			body = json.loads(raw) if len(raw) <= HC3_RESPONSE_LIMIT else None
			status = body.get('status') if isinstance(body, dict) else None
			if isinstance(status, str) and status in {'ok', 'error', 'invalid-token', 'invalid-credentials', 'access-denied'}:
				api_status = status
			elif status is not None:
				api_status = 'unknown'
		except (ValueError, OSError):
			pass
	result['api_status'] = api_status
	result['api_ok'] = True if api_status == 'ok' else (None if api_status in ('unavailable', 'unknown') else False)
	return result


def technitium_api_read_dispatch(q):
	if not isinstance(q, dict) or set(q) != {'_ui', 'device', 'path'}:
		raise ValueError('Invalid Technitium read request')
	path = hc3_target(q['path'])
	request = dict(q, method='GET', body='', encoding='none', content_type='')
	technitium_validate(request)
	config, headers, _ = technitium_context(q['device'])
	targets = config.get('technitium_read_targets', [])
	if not isinstance(targets, list) or path not in targets:
		raise ValueError('Exact Technitium read target is not enrolled; use a manual API proposal')
	result = technitium_rest_call(config, headers, request)
	record({'kind': 'technitium_api_read', 'device': q['device'], 'path': path, 'results': result})
	return result


def technitium_request_propose(q):
	technitium_validate(q)
	with LOCK:
		config, _, fingerprint = technitium_context(q['device'], write=True)
		request = {key: value for key, value in q.items() if key != '_ui'}
		request.update(selector=q['device'], operation='Technitium ' + q['method'] + ' ' + q['path'])
		entry = {'id': secrets.token_hex(12), 'kind': 'technitium_request', 'request': request,
				 'created': time.time(), 'enrollment': config, 'credentials_sha256': fingerprint,
				 'status': 'pending', 'warning': 'One DNS server only. Review endpoint, zone role and replication effects. No generic rollback or DNS-state verification.'}
		save(entry)
		record(dict(entry))
		return entry


def technitium_request_decide(entry, action, source='manual'):
	if source != 'manual' or action not in ('approve', 'reject'):
		raise ValueError('Manual approve or reject required')
	with LOCK:
		if entry['status'] != 'pending':
			raise ValueError('Technitium request is not pending; never replay an uncertain write')
		if action == 'reject':
			entry['status'] = 'rejected'
		elif time.time() - entry['created'] > 600:
			entry['status'] = 'expired'
		else:
			try:
				stored = entry['request']
				q = {key: stored[key] for key in ('device', 'method', 'path', 'body', 'encoding', 'content_type')}
				q['_ui'] = 'propose_technitium_request'
				technitium_validate(q)
				config, headers, fingerprint = technitium_context(q['device'], write=True)
				if config != entry['enrollment'] or fingerprint != entry['credentials_sha256']:
					entry['status'] = 'conflict'
				else:
					entry['status'] = 'executing'
					save(entry)
					record(dict(entry))
					entry['results'] = technitium_rest_call(config, headers, q)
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
		'Technitium V2.29: older DNS restrictions continue to apply to older typed tools. '
		'Prefer propose_dns_edit for its supported A/AAAA/CNAME changes: DNS1 Primary writes and DNS2 '
		'Secondary verification remain its policy. Generic API access is separately enrolled. '
		'Use registered_devices for Technitium aliases. technitium_api_read performs GET only for exact '
		'operator-enrolled safe URLs; many Technitium writes also use GET, so other GETs need approval. '
		'For explicit user requests, propose_technitium_request supports all /api/ endpoints permitted '
		'by server version and token permissions, using GET/HEAD/OPTIONS/POST/PUT/PATCH/DELETE. '
		'Always manual Operations approval, one enrolled server only; never infer enrollment from discovery. '
		'Review zone role, protected names and replication/availability effects before proposing. '
		'No generic automatic replication, rollback or DNS-state verification. Tokens are injected privately '
		'as Bearer authentication; never put tokens/passwords in parameters, URLs or bodies. '
		'Response bodies remain local. api_status and api_ok describe only the API envelope, not DNS health. '
		'HTTP 2xx or api_status=ok is not verified DNS success; manual_review requires independent checks '
		'of intended state, propagation and affected resolvers. Never retry uncertain writes automatically.'
	)
	source = replace(source, anchor, "    payload['instructions'] += " + repr('\n' + policy) + '\n' + anchor)
	return replace(source, '"version":"2.28"', '"version":"2.29"')


def patch_executor(source):
	if 'def technitium_rest_call(' in source:
		raise ValueError('V2.29 executor is already staged')
	if 'def managed_ssh_run(' not in source or "output_folder='hc3-output'" not in source:
		raise ValueError('V2.28 executor required')
	anchor = "def decide(ident,action,source='manual'):"
	source = replace(source, anchor, EXECUTOR + anchor)
	anchor = "        if e.get('kind') in ('managed_ssh_command', 'qnap_request'):"
	source = replace(source, anchor,
					 "        if e.get('kind') == 'technitium_request':\n"
					 "            return technitium_request_decide(e, action, source)\n" + anchor)
	anchor = "    if op == 'ssh_read':"
	return replace(source, anchor,
				   "    if op == 'technitium_api_read':\n"
				   "        return technitium_api_read_dispatch(q)\n"
				   "    if op == 'propose_technitium_request':\n"
				   "        return technitium_request_propose(q)\n" + anchor)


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
	print(f'V2.29 staged: {args.output}')


if __name__ == '__main__':
	main()
