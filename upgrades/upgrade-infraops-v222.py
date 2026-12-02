#!/usr/bin/env python3
"""Stage a V2.22 upgrade from the installed application and executor sources."""
import argparse
from pathlib import Path

AGENT = '''
def docker_service_status(q):
    return device_rpc({'_ui': 'docker_service_status', 'service': q['service']})


def propose_docker_service_start(q):
    return device_rpc({'_ui': 'propose_docker_service_start', 'service': q['service']})


def prometheus_compare(q):
    uid, expression, lookback = q['uid'], q['expression'], q['lookback_seconds']
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,80}', uid) or not 1 <= len(expression) <= 1000:
        raise ValueError('Invalid datasource UID or expression')
    if type(lookback) is not int or not 30 <= lookback <= 86400:
        raise ValueError('Lookback must be 30–86400 seconds')
    if grafana_get('/api/datasources/uid/' + uid).get('type') != 'prometheus':
        raise ValueError('Prometheus datasource required')
    now = int(time.time())
    result = {}
    for key, stamp in (('previous', now - lookback), ('now', now)):
        response = grafana_get('/api/datasources/proxy/uid/' + uid + '/api/v1/query',
                               {'query': expression, 'time': stamp, 'timeout': '5s'})
        data = response.get('data', {})
        rows = data.get('result')
        if response.get('status') != 'success' or data.get('resultType') != 'vector' or not isinstance(rows, list):
            raise ValueError('Prometheus did not return a vector')
        result[key] = {'evaluation_time': stamp, 'series_count': len(rows),
                       'samples': [{'labels': {k: str(v)[:120] for k, v in
                                               list(row.get('metric', {}).items())[:5]},
                                    'value': row.get('value')} for row in rows[:4]]}
    return result


for name, description, properties, function in (
    ('docker_service_status', 'Check installed monitoring container lifecycle and health. Read only.',
     {'service': {'type': 'string'}}, docker_service_status),
    ('propose_docker_service_start', 'Propose starting an exited Alloy, Prometheus, Loki or cAdvisor container. Manual approval only.',
     {'service': {'type': 'string', 'enum': ['alloy', 'prometheus', 'loki', 'cadvisor']}}, propose_docker_service_start),
    ('prometheus_compare', 'Compare a PromQL vector at two explicit timestamps through the same Grafana datasource. Empty vectors are valid.',
     {'uid': {'type': 'string'}, 'expression': {'type': 'string'},
      'lookback_seconds': {'type': 'integer'}}, prometheus_compare),
):
    add_tool(name, description, properties)
    NEW_TOOLS[name] = function


'''

EXECUTOR = '''
MONITORING_SERVICES = {'alloy', 'prometheus', 'loki', 'cadvisor', 'grafana', 'cloudflared'}
STARTABLE_SERVICES = MONITORING_SERVICES - {'grafana', 'cloudflared'}


def monitoring_container(service):
    if not isinstance(service, str) or service not in MONITORING_SERVICES:
        raise ValueError('Unsupported monitoring service')
    obj = json.loads(docker_alloy('inspect', '--type', 'container', service))[0]
    if obj.get('Name') != '/' + service:
        raise ValueError('Unexpected container identity')
    state = obj['State']
    return {'service': service, 'id': obj['Id'], 'status': state['Status'],
            'running': state['Running'], 'exit_code': state.get('ExitCode'),
            'health': (state.get('Health') or {}).get('Status'),
            'restart_count': obj.get('RestartCount')}


def monitoring_start_propose(service):
    if not isinstance(service, str) or service not in STARTABLE_SERVICES:
        raise ValueError('Service is unavailable for start proposals')
    with LOCK:
        before = monitoring_container(service)
        if before['running'] or before['status'] != 'exited':
            raise ValueError('An exited container is required')
        entry = {'id': secrets.token_hex(12), 'kind': 'monitoring_container_start',
                 'request': {'operation': 'Start stopped container', 'selector': service},
                 'before': before, 'created': time.time(), 'status': 'pending'}
        save(entry)
        record(dict(entry))
        return entry


def monitoring_start_decide(entry, action):
    with LOCK:
        service = entry['request']['selector']
        if service not in STARTABLE_SERVICES:
            raise ValueError('Service is unavailable for start proposals')
        if action == 'reject':
            entry['status'] = 'rejected'
        elif time.time() - entry['created'] > 600:
            entry['status'] = 'expired'
        else:
            try:
                current = monitoring_container(service)
                if current['id'] != entry['before']['id']:
                    entry['status'] = 'conflict'
                elif current['running']:
                    entry['status'] = 'unchanged'
                    entry['results'] = current
                elif current['status'] != 'exited':
                    entry['status'] = 'conflict'
                else:
                    entry['status'] = 'executing'
                    save(entry)
                    record(dict(entry))
                    docker_alloy('start', current['id'])
                    observed = monitoring_container(service)
                    if observed['id'] != current['id'] or not observed['running']:
                        raise RuntimeError('Container running verification failed')
                    entry['status'] = 'executed'
                    entry['results'] = observed
            except Exception:
                entry['status'] = 'manual_review' if entry['status'] == 'executing' else 'conflict_or_unavailable'
        save(entry)
        record(dict(entry))
        return entry


'''


DEVICE_AGENT = '''
def enrolled_device_tool(operation):
    def call(args):
        return device_rpc(dict(args, _ui=operation))
    return call


for name, description, properties in (
    ('registered_devices', 'List operator-enrolled SSH hosts and Fibaro HC3 controllers.',
     {}),
    ('ssh_host_status', 'Read time, load, root disk usage and optional systemd service state on an enrolled host.',
     {'device': {'type': 'string'}}),
    ('fibaro_devices', 'Read a page of Fibaro devices. Returns names, types and reachability.',
     {'device': {'type': 'string'}, 'offset': {'type': 'integer'}}),
    ('propose_ssh_service_restart', 'Propose restart of the exact configured service on an enrolled SSH host. Manual approval only.',
     {'device': {'type': 'string'}}),
    ('propose_fibaro_switch', 'Propose on/off for an explicitly enrolled Fibaro binary switch. Manual approval only.',
     {'device': {'type': 'string'}, 'id': {'type': 'integer'}, 'on': {'type': 'boolean'}}),
):
    add_tool(name, description, properties)
    NEW_TOOLS[name] = enrolled_device_tool(name)


'''

DEVICE_EXECUTOR = '''
DEVICE_CONFIG = BASE / 'devices-v222.json'
DEVICE_ID = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}')
DEVICE_OPERATIONS = {
    'registered_devices': set(),
    'ssh_host_status': {'device'},
    'fibaro_devices': {'device', 'offset'},
    'propose_ssh_service_restart': {'device'},
    'propose_fibaro_switch': {'device', 'id', 'on'},
}


def enrolled_devices():
    if not DEVICE_CONFIG.exists():
        return {}
    stat = DEVICE_CONFIG.stat()
    if stat.st_uid != os.geteuid() or stat.st_mode & 0o077:
        raise ValueError('Device registry must be private and owned by the executor user')
    data = json.loads(DEVICE_CONFIG.read_text())
    if not isinstance(data, dict):
        raise ValueError('Invalid device registry')
    return data


def enrolled_ssh(config, command):
    alias = config.get('ssh_alias', '')
    if not isinstance(alias, str) or not DEVICE_ID.fullmatch(alias):
        raise ValueError('Invalid enrolled SSH alias')
    try:
        result = subprocess.run(
            ['/usr/bin/ssh', '-F', str(BASE / 'ssh-v222.conf'), '-o', 'BatchMode=yes',
             '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=5', '-o',
             'ClearAllForwardings=yes', '-o', 'RequestTTY=no', '--', alias, command],
            capture_output=True, text=True, timeout=12,
        )
    except subprocess.TimeoutExpired:
        raise ValueError('SSH command timed out') from None
    if result.returncode == 255:
        raise ValueError('SSH connection or host authentication failed')
    return result.returncode, result.stdout[:2000].strip()


def enrolled_unit(config):
    unit = config.get('unit', '')
    if not isinstance(unit, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.@-]{0,79}\\.service', unit):
        raise ValueError('No valid systemd service enrolled')
    return unit


def enrolled_service_state(config):
    unit = enrolled_unit(config)
    code, output = enrolled_ssh(config, 'systemctl show --no-pager -p LoadState -p ActiveState -p SubState -p InvocationID ' + unit)
    state = dict(line.split('=', 1) for line in output.splitlines() if '=' in line)
    if code or state.get('LoadState') != 'loaded' or 'InvocationID' not in state:
        raise ValueError('Cannot identify the enrolled service')
    return state


def fibaro_call(config, path, write=False):
    import base64
    parts = urllib.parse.urlsplit(config.get('url', ''))
    if (parts.scheme != 'https' or not parts.hostname or parts.username is not None
            or parts.query or parts.fragment or parts.path not in ('', '/')):
        raise ValueError('Fibaro requires an enrolled HTTPS origin')
    name = config.get('credentials', '')
    if not isinstance(name, str) or not DEVICE_ID.fullmatch(name):
        raise ValueError('Invalid Fibaro credentials file name')
    path_secret = BASE / name
    stat = path_secret.stat()
    if stat.st_uid != os.geteuid() or stat.st_mode & 0o077:
        raise ValueError('Fibaro credentials must be private and owned by the executor user')
    secret = json.loads(path_secret.read_text())
    auth = base64.b64encode((secret['username'] + ':' + secret['password']).encode()).decode()
    request = urllib.request.Request(
        urllib.parse.urlunsplit((parts.scheme, parts.netloc, path, '', '')),
        data=b'{"args":[]}' if write else None, method='POST' if write else 'GET',
        headers={'Authorization': 'Basic ' + auth, 'Content-Type': 'application/json'},
    )
    try:
        with urllib.request.build_opener(NoRedirect()).open(request, timeout=8) as response:
            raw = response.read(2000001)
    except urllib.error.URLError:
        raise ValueError('Fibaro HTTPS request failed') from None
    if len(raw) > 2000000:
        raise ValueError('Fibaro response exceeds the limit')
    return None if write else json.loads(raw)


def fibaro_switch_state(config, ident):
    if type(ident) is not int or ident <= 0 or ident not in config.get('switch_ids', []):
        raise ValueError('Fibaro switch ID is not enrolled')
    data = fibaro_call(config, '/api/devices/' + str(ident))
    state = data.get('properties', {}).get('value')
    if (data.get('id') != ident or data.get('type') != 'com.fibaro.binarySwitch'
            or type(state) is not bool or data.get('properties', {}).get('dead') is True):
        raise ValueError('Expected a reachable Fibaro binary switch with boolean state')
    return state


def enrolled_device_dispatch(op, q):
    devices = enrolled_devices()
    if op == 'registered_devices':
        return [{'device': key, 'type': value.get('type')} for key, value in list(devices.items())[:30]]
    device = q['device']
    if not isinstance(device, str) or device not in devices:
        raise ValueError('Unknown enrolled device')
    config = devices[device]
    if op == 'ssh_host_status' and config.get('type') == 'ssh':
        code, output = enrolled_ssh(config, 'uptime; df -Pk /')
        result = {'device': device, 'exit_code': code, 'summary': output}
        if config.get('unit'):
            result['service'] = enrolled_service_state(config)
        return result
    if op == 'fibaro_devices' and config.get('type') == 'fibaro':
        offset = q['offset']
        if type(offset) is not int or not 0 <= offset <= 10000:
            raise ValueError('Invalid page offset')
        rows = fibaro_call(config, '/api/devices')
        return {'total': len(rows), 'items': [
            {'id': row.get('id'), 'name': str(row.get('name', ''))[:120],
             'type': row.get('type'), 'dead': row.get('properties', {}).get('dead')}
            for row in rows[offset:offset+20]]}
    request = {'selector': device}
    if op == 'propose_ssh_service_restart' and config.get('type') == 'ssh' and config.get('allow_restart') is True:
        request.update(operation='Restart systemd service', unit=enrolled_unit(config))
        before = enrolled_service_state(config)
    elif op == 'propose_fibaro_switch' and config.get('type') == 'fibaro' and type(q['on']) is bool:
        request.update(operation='Set Fibaro switch', switch=q['id'], on=q['on'])
        before = fibaro_switch_state(config, q['id'])
    else:
        raise ValueError('Operation is unavailable for this enrolled device')
    with LOCK:
        entry = {'id': secrets.token_hex(12), 'kind': 'enrolled_device_change',
                 'request': request, 'before': before, 'enrollment': config,
                 'created': time.time(), 'status': 'pending'}
        save(entry)
        record(dict(entry))
        return entry


def enrolled_device_decide(entry, action):
    with LOCK:
        request = entry['request']
        config = enrolled_devices().get(request['selector'])
        if action == 'reject':
            entry['status'] = 'rejected'
        elif time.time() - entry['created'] > 600:
            entry['status'] = 'expired'
        elif config != entry['enrollment']:
            entry['status'] = 'conflict'
        else:
            try:
                ssh_restart = request['operation'] == 'Restart systemd service'
                if ssh_restart:
                    if config.get('allow_restart') is not True:
                        raise ValueError('Restart is unavailable')
                    unit = enrolled_unit(config)
                    current = enrolled_service_state(config)
                else:
                    ident = request['switch']
                    current = fibaro_switch_state(config, ident)
                if current != entry['before']:
                    entry['status'] = 'conflict'
                elif not ssh_restart and current == request['on']:
                    entry['status'] = 'unchanged'
                else:
                    entry['status'] = 'executing'
                    save(entry)
                    record(dict(entry))
                    if ssh_restart:
                        code, _ = enrolled_ssh(config, 'sudo -n /usr/bin/systemctl restart ' + unit)
                        observed = enrolled_service_state(config)
                        if (code or observed.get('ActiveState') != 'active'
                                or not observed.get('InvocationID')
                                or observed['InvocationID'] == current.get('InvocationID')):
                            raise ValueError('Restart could not be verified')
                    else:
                        command = 'turnOn' if request['on'] else 'turnOff'
                        fibaro_call(config, f'/api/devices/{ident}/action/{command}', write=True)
                        observed = fibaro_switch_state(config, ident)
                        if observed != request['on']:
                            raise ValueError('Switch state could not be verified')
                    entry['status'] = 'executed'
                    entry['results'] = {'observed': observed}
            except Exception:
                entry['status'] = 'manual_review' if entry['status'] == 'executing' else 'conflict_or_unavailable'
        save(entry)
        record(dict(entry))
        return entry


'''


def replace(source, old, new):
    if source.count(old) != 1:
        raise ValueError(f'Unexpected source structure near {old[:90]!r}')
    return source.replace(old, new, 1)


def patch_agent(source):
    anchor = 'def api(items, incident=False, final_only=False, session="legacy", selected_model=None, knowledge_context=""):'
    source = replace(source, anchor, AGENT + DEVICE_AGENT + anchor)
    anchor = "    payload['instructions'] += '\\n'+AGENT_POLICY+'\\n'+KM_POLICY"
    policy = (
        'V2.22: Diagnose across enrolled infrastructure using current inventory, exact target '
        'and historical evidence. Use docker_service_status for monitoring container lifecycle '
        'and prometheus_compare for time mismatches. For an explicit operator request to repair '
        'an exited supported monitoring container, offer propose_docker_service_start. '
        'It always needs manual Operations approval. Verify service metrics separately '
        'from the container running state. Use existing typed DNS and MikroTik proposals '
        'only within their supported scope. Use registered_devices for Raspberry Pi, Homebridge and Fibaro. '
        'Offer enrolled service restarts and Fibaro switch changes only for explicit operator requests. '
        'These proposals require manual Operations approval.'
    )
    source = replace(source, anchor, anchor + "\n    payload['instructions'] += " + repr('\n' + policy))
    return replace(source, '"version":"2.21"', '"version":"2.22"')


def patch_executor(source):
    anchor = "def decide(ident,action,source='manual'):"
    source = replace(source, anchor, EXECUTOR + DEVICE_EXECUTOR + anchor)
    anchor = "        e['approval_source']=source; save(e); record(dict(e))"
    source = replace(source, anchor, anchor + '''
        if e.get('kind') == 'enrolled_device_change':
            if source != 'manual':
                raise ValueError('Manual approval required')
            return enrolled_device_decide(e, action)
        if e.get('kind') == 'monitoring_container_start':
            if source != 'manual':
                raise ValueError('Manual approval required')
            return monitoring_start_decide(e, action)''')
    anchor = "    op=q['_ui']"
    return replace(source, anchor, anchor + '''
    if op in DEVICE_OPERATIONS:
        if set(q) != DEVICE_OPERATIONS[op] | {'_ui'}:
            raise ValueError('Invalid enrolled-device request')
        return enrolled_device_dispatch(op, q)
    if op == 'docker_service_status' and set(q) == {'_ui', 'service'}:
        return monitoring_container(q['service'])
    if op == 'propose_docker_service_start' and set(q) == {'_ui', 'service'}:
        return monitoring_start_propose(q['service'])''')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('agent', type=Path)
    parser.add_argument('executor', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    outputs = {'app.py': patch_agent(args.agent.read_text()),
               'executor.py': patch_executor(args.executor.read_text())}
    for name, source in outputs.items():
        compile(source, name, 'exec')
    args.output.mkdir(mode=0o700)
    for name, source in outputs.items():
        path = args.output / name
        path.touch(mode=0o600, exist_ok=False)
        path.write_text(source)
    print(f'V2.22 staged: {args.output}')


if __name__ == '__main__':
    main()
