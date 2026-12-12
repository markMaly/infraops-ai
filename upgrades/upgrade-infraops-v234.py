#!/usr/bin/env python3
"""Stage V2.34 Cloudflare diagnostics on installed InfraOps V2.33.

Run with installed app.py, installed executor.py, and a new output directory.
Deploy the staged sources through the installation's normal lifecycle.
On the executor, create /opt/infraops-executor/cloudflare-read.json owned by
its service user with mode 0600 and keys account_id, zone_id and token.
Scope the token to the intended account and zone with Zone Read, DNS Read
and Cloudflare Tunnel Read permissions. Never commit the configuration.
"""
import argparse
from pathlib import Path

AGENT = '''
add_tool('cloudflare_diagnostics',
         'Read Cloudflare zone, DNS and tunnel health for the configured account. '
         'Operations: zone, dns_records, tunnels, tunnel, connections. '
         'Use a tunnel UUID for tunnel and connections, or an empty string otherwise. '
         'For paginated lists provide a page number starting at 1.',
         {'operation': {'type': 'string', 'enum': ['zone', 'dns_records', 'tunnels', 'tunnel', 'connections']},
          'tunnel_id': {'type': 'string'}, 'page': {'type': 'integer'}})
NEW_TOOLS['cloudflare_diagnostics'] = managed_device_tool('cloudflare_diagnostics')


'''

EXECUTOR = '''
def cloudflare_diagnostics(q):
    import json
    import os
    import re
    import stat
    import urllib.error
    import urllib.parse
    import urllib.request
    from pathlib import Path

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    operation = q.get('operation')
    tunnel_id = q.get('tunnel_id', '')
    page = q.get('page', 1)
    if type(page) is not int or not 1 <= page <= 10000:
        return {'error': 'Invalid page'}
    config_path = Path('/opt/infraops-executor/cloudflare-read.json')
    try:
        # Open the secret only from the fixed path and reject symlinks.
        fd = os.open(config_path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, encoding='utf-8') as config_file:
            info = os.fstat(config_file.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                return {'error': 'Cloudflare configuration must be private and executor-owned'}
            config = json.loads(config_file.read(8193))
        account, zone, token = (config[key] for key in ('account_id', 'zone_id', 'token'))
        if not all(isinstance(value, str) and re.fullmatch('[a-f0-9]{32}', value) for value in (account, zone)):
            return {'error': 'Invalid Cloudflare account or zone ID'}
        if not isinstance(token, str) or not re.fullmatch('[A-Za-z0-9_-]{20,256}', token):
            return {'error': 'Invalid Cloudflare API token format'}
        tunnel_base = f'/accounts/{account}/cfd_tunnel'
        if operation in ('tunnel', 'connections'):
            if not isinstance(tunnel_id, str) or not re.fullmatch('[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}', tunnel_id):
                return {'error': 'Invalid tunnel UUID'}
        elif tunnel_id:
            return {'error': 'This operation takes no tunnel ID'}
        routes = {
            'zone': (f'/zones/{zone}', ('name', 'status', 'paused', 'name_servers')),
            'dns_records': (f'/zones/{zone}/dns_records', ('name', 'type', 'proxied', 'ttl')),
            'tunnels': (tunnel_base, ('id', 'name', 'status')),
            'tunnel': (f'{tunnel_base}/{tunnel_id}', ('id', 'name', 'status')),
            'connections': (f'{tunnel_base}/{tunnel_id}/connections', ('id', 'colo_name', 'opened_at', 'is_pending_reconnect', 'client_version')),
        }
        if not isinstance(operation, str) or operation not in routes:
            return {'error': 'Unknown Cloudflare diagnostic'}
        path, fields = routes[operation]
        if operation in ('dns_records', 'tunnels'):
            query = {'page': page, 'per_page': 20}
            if operation == 'tunnels':
                query['is_deleted'] = 'false'
            path += '?' + urllib.parse.urlencode(query)
        request = urllib.request.Request('https://api.cloudflare.com/client/v4' + path,
            headers={'Authorization': 'Bearer ' + token, 'Accept': 'application/json'}, method='GET')
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        with opener.open(request, timeout=10) as response:
            payload = response.read(1024 * 1024 + 1)
        if len(payload) > 1024 * 1024:
            return {'error': 'Cloudflare response exceeds diagnostic limit'}
        envelope = json.loads(payload)
        if envelope.get('success') is not True:
            return {'error': 'Cloudflare API rejected the request'}
        result = envelope.get('result')
        def project(row):
            return {key: row[key] for key in fields if key in row}
        info = envelope.get('result_info') or {}
        return {'result': [project(item) for item in result[:50]] if isinstance(result, list) else project(result),
                'pagination': {key: info[key] for key in ('page', 'per_page', 'total_pages') if key in info},
                'truncated': isinstance(result, list) and len(result) > 50}
    except urllib.error.HTTPError as error:
        return {'error': 'Cloudflare HTTP request failed', 'http_status': error.code}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {'error': 'Cloudflare configuration unavailable or diagnostic request failed'}


'''


def insert_before(source, anchor, block):
    if source.count(anchor) != 1:
        raise ValueError(f'Expected one installed anchor: {anchor}')
    return source.replace(anchor, block + anchor, 1)


def resolve_decide_anchor(source):
    primary = "def decide(ident,action,source='manual'):"
    if source.count(primary) == 1:
        return primary
    alt = "def decide(ident, action, source='manual'):"
    if source.count(alt) == 1:
        return alt
    raise ValueError('Expected one installed decide() anchor')


def resolve_ssh_read_anchor(source):
    """Prefer the dispatch ssh_read branch; fail closed when missing/ambiguous."""
    primary = "    if op == 'ssh_read':"
    if source.count(primary) == 1:
        return primary
    raise ValueError('Expected one installed ssh_read dispatch anchor')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('agent', type=Path)
    parser.add_argument('executor', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    agent = args.agent.read_text(encoding='utf-8')
    executor = args.executor.read_text(encoding='utf-8')
    if agent.count('"version":"2.33"') != 1 or "add_tool('cloudflare_diagnostics'," in agent or 'def cloudflare_diagnostics(q):' in executor:
        raise ValueError('Expected installed V2.33 without Cloudflare diagnostics')
    agent = agent.replace('"version":"2.33"', '"version":"2.34"', 1)
    agent = insert_before(agent, 'def api(items,', AGENT)
    executor = insert_before(executor, resolve_decide_anchor(executor), EXECUTOR)
    executor = insert_before(
        executor,
        resolve_ssh_read_anchor(executor),
        "    if op == 'cloudflare_diagnostics':\n        return cloudflare_diagnostics(q)\n",
    )
    for name, source in [('app.py', agent), ('executor.py', executor)]:
        compile(source, name, 'exec')
    args.output.mkdir(mode=0o700)
    for name, source in [('app.py', agent), ('executor.py', executor)]:
        output = args.output / name
        output.touch(mode=0o600, exist_ok=False)
        output.write_text(source, encoding='utf-8')


if __name__ == '__main__':
    main()
