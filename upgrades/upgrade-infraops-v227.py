#!/usr/bin/env python3
"""Stage generic Fibaro HC3 REST operations from installed InfraOps V2.26 sources."""

import argparse
from pathlib import Path


AGENT = '''
def hc3_read(q):
	return device_rpc(dict(q, _ui='hc3_read'))


def propose_hc3_request(q):
	return device_rpc(dict(q, _ui='propose_hc3_request'))


add_tool('hc3_read',
		 'GET an exact operator-enrolled HC3 read target, including its query string, e.g. /api/rooms. Uses private credentials and HTTPS. Response bodies stay in private executor files; returns metadata only. Use fibaro_devices for model-readable device summaries.',
		 {'device': {'type': 'string'}, 'path': {'type': 'string'}})
NEW_TOOLS['hc3_read'] = hc3_read

add_tool('propose_hc3_request',
		 'Propose any HC3 REST API operation on an enrolled controller. Always requires manual Operations approval, including unrestricted GET. Firmware and account permissions determine supported endpoints. Body encoding: none (empty body/content_type), json, text or base64 (binary). Never put secrets in path/body; credentials and private headers belong in the executor credential file. Response bodies remain local. No automatic rollback or physical-state verification.',
		 {'device': {'type': 'string'},
		  'method': {'type': 'string', 'enum': ['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE']},
		  'path': {'type': 'string'}, 'body': {'type': 'string'},
		  'encoding': {'type': 'string', 'enum': ['none', 'json', 'text', 'base64']},
		  'content_type': {'type': 'string'}})
NEW_TOOLS['propose_hc3_request'] = propose_hc3_request


'''.expandtabs(4)

EXECUTOR = r'''
import base64 as hc3_base64
import hashlib as hc3_hashlib
import stat as hc3_stat
import urllib.error as hc3_error
import urllib.parse as hc3_url
import urllib.request as hc3_http

HC3_METHODS = {'GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'}
HC3_RESPONSE_LIMIT = 2000000


class HC3NoRedirect(hc3_http.HTTPRedirectHandler):
	def redirect_request(self, req, fp, code, msg, headers, newurl):
		return None


def hc3_private_path(path, directory=False):
	info = path.lstat()
	expected = hc3_stat.S_ISDIR if directory else hc3_stat.S_ISREG
	if not expected(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
		raise ValueError('HC3 files must be private, executor-owned and not symlinks')


def hc3_target(path):
	if (not isinstance(path, str) or not 1 <= len(path) <= 2048
			or any(ord(c) < 33 or ord(c) > 126 for c in path) or '\\' in path):
		raise ValueError('Invalid HC3 API request target')
	parts = hc3_url.urlsplit(path)
	if parts.scheme or parts.netloc or parts.fragment or '#' in path or not parts.path.startswith('/api/'):
		raise ValueError('HC3 target must be an origin-relative /api/ path')
	decoded = parts.path
	for _ in range(4):
		if '%' not in decoded:
			break
		if re.search(r'%(?![0-9a-fA-F]{2})', decoded):
			raise ValueError('Invalid HC3 path encoding')
		decoded = hc3_url.unquote(decoded, errors='strict')
	if ('%' in decoded or '\\' in decoded or '//' in decoded
			or any(c in decoded for c in '?#')
			or any(ord(c) < 32 or ord(c) == 127 for c in decoded)
			or any(segment in ('.', '..') for segment in decoded.split('/'))):
		raise ValueError('HC3 path traversal or ambiguous encoding is forbidden')
	return path


def hc3_context(device, write=False):
	configs = enrolled_devices()
	config = configs.get(device) if isinstance(device, str) else None
	if not isinstance(config, dict) or config.get('type') != 'fibaro':
		raise ValueError('HC3 controller is not enrolled')
	if write:
		changes = config.get('allow_changes', [])
		if not isinstance(changes, list) or 'hc3_request' not in changes:
			raise ValueError('Generic HC3 requests are not enrolled')
	elif config.get('allow_hc3_read') is not True:
		raise ValueError('Generic HC3 reads are not enrolled')
	origin = config.get('url')
	if (not isinstance(origin, str) or '\\' in origin
			or any(ord(c) < 33 or ord(c) > 126 for c in origin)):
		raise ValueError('Invalid HC3 HTTPS origin')
	parts = hc3_url.urlsplit(origin)
	if (parts.scheme != 'https' or not parts.hostname or parts.username is not None
			or parts.query or parts.fragment or '?' in origin or '#' in origin
			or parts.path not in ('', '/') or not parts.port and parts.netloc.endswith(':')):
		raise ValueError('HC3 requires an enrolled HTTPS origin')
	name = config.get('credentials', '')
	if not isinstance(name, str) or not DEVICE_ID.fullmatch(name) or name in ('.', '..'):
		raise ValueError('Invalid HC3 credential file name')
	path = BASE / name
	hc3_private_path(path)
	with path.open('rb') as file:
		raw = file.read(65537)
	if len(raw) > 65536:
		raise ValueError('HC3 credential file is too large')
	secret = json.loads(raw)
	username, password = secret.get('username'), secret.get('password')
	if (not isinstance(username, str) or not username or ':' in username
			or not isinstance(password, str) or not password):
		raise ValueError('Invalid HC3 credentials')
	headers = {'Authorization': 'Basic ' + hc3_base64.b64encode((username + ':' + password).encode()).decode(),
			   'Accept': 'application/json'}
	extra = secret.get('headers', {})
	if not isinstance(extra, dict):
		raise ValueError('Invalid private HC3 headers')
	for key, value in extra.items():
		if (not isinstance(key, str) or not re.fullmatch(r'[A-Za-z0-9-]{1,80}', key)
				or key.lower() in {'authorization', 'host', 'content-length', 'transfer-encoding', 'connection'}
				or key.lower().startswith('proxy-') or not isinstance(value, str)
				or any(ord(c) < 32 or ord(c) > 126 for c in value)):
			raise ValueError('Invalid private HC3 header')
		headers[key] = value
	return config, headers, hc3_hashlib.sha256(raw).hexdigest()


def hc3_request_data(q):
	required = {'_ui', 'device', 'method', 'path', 'body', 'encoding', 'content_type'}
	if not isinstance(q, dict) or set(q) != required:
		raise ValueError('Invalid HC3 REST request')
	if not all(isinstance(q[k], str) for k in required):
		raise ValueError('HC3 request fields must be strings')
	if len(json.dumps(q).encode('utf-8')) > 24576:
		raise ValueError('HC3 request exceeds 24576 serialized bytes')
	hc3_target(q['path'])
	if q['method'] not in HC3_METHODS:
		raise ValueError('Unsupported HC3 HTTP method')
	body, encoding, content_type = q['body'], q['encoding'], q['content_type']
	if encoding == 'none':
		if body or content_type:
			raise ValueError('Body and content_type must be empty for encoding none')
		return None
	if not content_type or len(content_type) > 200 or any(ord(c) < 32 or ord(c) > 126 for c in content_type):
		raise ValueError('Invalid HC3 content type')
	if encoding == 'json':
		def invalid_constant(value):
			raise ValueError('Non-finite JSON values are forbidden')
		json.loads(body, parse_constant=invalid_constant)
		return body.encode('utf-8')
	if encoding == 'text':
		return body.encode('utf-8')
	if encoding == 'base64':
		return hc3_base64.b64decode(body, validate=True)
	raise ValueError('Unsupported HC3 body encoding')


def hc3_rest_call(config, headers, request):
	data = hc3_request_data(request)
	headers = dict(headers)
	if request['content_type']:
		headers['Content-Type'] = request['content_type']
	req = hc3_http.Request(config['url'].rstrip('/') + request['path'],
						   data=data, method=request['method'], headers=headers)
	# Never use environment proxies or follow a redirect with HC3 credentials.
	opener = hc3_http.build_opener(hc3_http.ProxyHandler({}), HC3NoRedirect())
	folder = BASE / 'hc3-output'
	folder.mkdir(mode=0o700, exist_ok=True)
	hc3_private_path(folder, directory=True)
	path = folder / (secrets.token_hex(16) + '.body')
	fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
	status, truncated, transport_error, size = None, False, False, 0
	with os.fdopen(fd, 'wb') as file:
		try:
			try:
				response = opener.open(req, timeout=15)
			except hc3_error.HTTPError as error:
				response = error
			with response:
				status = response.code
				while size <= HC3_RESPONSE_LIMIT:
					chunk = response.read(min(65536, HC3_RESPONSE_LIMIT + 1 - size))
					if not chunk:
						break
					remaining = HC3_RESPONSE_LIMIT - size
					file.write(chunk[:remaining])
					size += len(chunk)
				truncated = size > HC3_RESPONSE_LIMIT
		except (hc3_error.URLError, OSError, TimeoutError):
			transport_error = True
	return {'http_status': status, 'http_ok': status is not None and 200 <= status < 300,
			'transport_error': transport_error, 'truncated': truncated,
			'output': {'path': str(path), 'bytes': path.stat().st_size}, 'verified': False}


def hc3_read_dispatch(q):
	if not isinstance(q, dict) or set(q) != {'_ui', 'device', 'path'}:
		raise ValueError('Invalid HC3 read request')
	path = hc3_target(q['path'])
	config, headers, _ = hc3_context(q['device'])
	targets = config.get('hc3_read_targets', [])
	if not isinstance(targets, list) or path not in targets:
		raise ValueError('Exact HC3 read target is not enrolled; use a manual REST proposal')
	request = dict(q, method='GET', body='', encoding='none', content_type='')
	result = hc3_rest_call(config, headers, request)
	record({'kind': 'hc3_read', 'device': q['device'], 'path': path, 'results': result})
	return result


def hc3_request_propose(q):
	hc3_request_data(q)
	with LOCK:
		config, _, fingerprint = hc3_context(q['device'], write=True)
		request = {key: value for key, value in q.items() if key != '_ui'}
		request.update(selector=q['device'], operation='HC3 ' + q['method'] + ' ' + q['path'])
		entry = {'id': secrets.token_hex(12), 'kind': 'hc3_request', 'request': request,
				 'created': time.time(), 'enrollment': config, 'credentials_sha256': fingerprint,
				 'status': 'pending', 'warning': 'Review method, full path and body. No automatic rollback or physical-state verification.'}
		save(entry)
		record(dict(entry))
		return entry


def hc3_request_decide(entry, action, source='manual'):
	if source != 'manual' or action not in ('approve', 'reject'):
		raise ValueError('Manual approve or reject required')
	with LOCK:
		if entry['status'] != 'pending':
			raise ValueError('HC3 request is not pending; never replay an uncertain write')
		if action == 'reject':
			entry['status'] = 'rejected'
		elif time.time() - entry['created'] > 600:
			entry['status'] = 'expired'
		else:
			try:
				stored = entry['request']
				q = {key: stored[key] for key in ('device', 'method', 'path', 'body', 'encoding', 'content_type')}
				q['_ui'] = 'propose_hc3_request'
				hc3_request_data(q)
				config, headers, fingerprint = hc3_context(q['device'], write=True)
				if config != entry['enrollment'] or fingerprint != entry['credentials_sha256']:
					entry['status'] = 'conflict'
				else:
					entry['status'] = 'executing'
					save(entry)
					record(dict(entry))
					entry['results'] = hc3_rest_call(config, headers, q)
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
		'HC3 V2.27: use registered_devices for enrolled Fibaro controller aliases. '
		'hc3_read performs GET only for exact operator-enrolled safe targets, including their query string. '
		'GET is not inherently safe: other targets require propose_hc3_request and manual Operations approval. '
		'propose_hc3_request supports all HC3 REST endpoints and GET/HEAD/OPTIONS/POST/PUT/PATCH/DELETE '
		'within request-size, firmware and account-permission limits. Only use it for explicit user requests. '
		'Existing Fibaro binary-switch tools keep their original restrictions; generic REST is separately enrolled. '
		'Review device, method, entire path and body. Credentials and private headers are executor-managed; '
		'never include secrets in proposals. Bodies support none/json/text/base64; content_type must be empty for none. '
		'Full response bodies stay in private local executor files, not model context. '
		'manual_review means the result is unverified, even for HTTP 2xx. Verify device state independently; '
		'never automatically retry an uncertain request. No automatic rollback or physical-state verification.'
	)
	source = replace(source, anchor, "    payload['instructions'] += " + repr('\n' + policy) + '\n' + anchor)
	return replace(source, '"version":"2.26"', '"version":"2.27"')


def patch_executor(source):
	if 'def hc3_rest_call(' in source:
		raise ValueError('V2.27 HC3 executor is already staged')
	if 'def routeros_cli_run(' not in source or 'def fibaro_call(' not in source:
		raise ValueError('V2.26 executor with enrolled Fibaro support required')
	anchor = "def decide(ident,action,source='manual'):"
	source = replace(source, anchor, EXECUTOR + anchor)
	anchor = "        if e.get('kind') == 'routeros_command':"
	source = replace(source, anchor,
					 "        if e.get('kind') == 'hc3_request':\n"
					 "            return hc3_request_decide(e, action, source)\n" + anchor)
	anchor = "    if op == 'routeros_read':"
	return replace(source, anchor,
				   "    if op == 'hc3_read':\n"
				   "        return hc3_read_dispatch(q)\n"
				   "    if op == 'propose_hc3_request':\n"
				   "        return hc3_request_propose(q)\n" + anchor)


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
	print(f'V2.27 staged: {args.output}')


if __name__ == '__main__':
	main()
