#!/usr/bin/env python3
"""Stage RouterOS tools on top of InfraOps V2.22."""
import argparse
from pathlib import Path

AGENT = '''
ROUTEROS_DIAGNOSTICS = {**MT_OPS, **SW_OPS}


def routeros_diagnostic(q):
    operation = q['operation']
    if operation not in ROUTEROS_DIAGNOSTICS:
        raise ValueError('Unknown RouterOS diagnostic')
    return net_read(q['device'], ROUTEROS_DIAGNOSTICS[operation])


def propose_routeros_change(q):
    return device_rpc(dict(q, _ui='propose_routeros_change'))


add_tool('routeros_diagnostic',
         'Run a predefined read-only RouterOS diagnostic on a known router or switch. Use diagnostic_page for supported paginated switch reads.',
         {'device': {'type': 'string', 'enum': list(ALL_DEVICES)},
          'operation': {'type': 'string', 'enum': sorted(ROUTEROS_DIAGNOSTICS)}})
NEW_TOOLS['routeros_diagnostic'] = routeros_diagnostic

add_tool('propose_routeros_change',
         'Manual approval required. Change system identity or an existing interface comment on a write-enrolled RouterOS device. For identity set interface to an empty string.',
         {'device': {'type': 'string'}, 'operation': {'type': 'string', 'enum': ['identity', 'interface_comment']},
          'interface': {'type': 'string'}, 'value': {'type': 'string'}})
NEW_TOOLS['propose_routeros_change'] = propose_routeros_change


'''

# Quotes, backslashes, dollar signs and other RouterOS syntax are excluded
# from operator-selected values. Existing values enter commands only after validation.
EXECUTOR = r'''
def routeros_proposal_config(device):
    configs = enrolled_devices()
    config = configs.get(device) if isinstance(device, str) else None
    if not isinstance(config, dict) or config.get('type') != 'routeros':
        raise ValueError('RouterOS device is not write-enrolled')
    return config


def routeros_run(config, command):
    status, output = enrolled_ssh(config, command)
    if status:
        raise ValueError('RouterOS request returned a failure')
    return output.splitlines()


def routeros_snapshot(config, request):
    lines = routeros_run(config, ':put ("INFRAOPS-ID:" . [/system identity get name])')
    identities = [line.removeprefix('INFRAOPS-ID:') for line in lines if line.startswith('INFRAOPS-ID:')]
    if len(identities) != 1 or not SAFE_NAME.fullmatch(identities[0]):
        raise ValueError('RouterOS identity is missing or unsupported')
    snapshot = {'identity': identities[0]}
    if request['operation'] == 'interface_comment':
        name = request['interface']
        prefix = ':local ids [/interface find where name="' + name + '"]; '
        lines = routeros_run(config, prefix +
            ':if ([:len $ids] != 1) do={ :error "interface not unique" }; '
            ':put ("INFRAOPS-COMMENT:" . [/interface get $ids comment] . ":END")')
        comments = [line[len('INFRAOPS-COMMENT:'):-4] for line in lines
                    if line.startswith('INFRAOPS-COMMENT:') and line.endswith(':END')]
        if len(comments) != 1 or not SAFE_COMMENT.fullmatch(comments[0]):
            raise ValueError('Existing interface comment is unsupported')
        snapshot['comment'] = comments[0]
    return snapshot


def routeros_change_propose(q):
    if set(q) != {'_ui', 'device', 'operation', 'interface', 'value'}:
        raise ValueError('Invalid RouterOS proposal')
    if not all(isinstance(q[k], str) for k in ('device', 'operation', 'interface', 'value')):
        raise ValueError('Invalid RouterOS proposal values')
    config = routeros_proposal_config(q['device'])
    op, name, value = q['operation'], q['interface'], q['value']
    if op not in ('identity', 'interface_comment') or op not in config.get('allow_changes', []):
        raise ValueError('RouterOS operation is not enrolled')
    if op == 'identity':
        if name or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,62}', value):
            raise ValueError('Invalid new RouterOS identity')
    elif not SAFE_NAME.fullmatch(name) or not SAFE_COMMENT.fullmatch(value):
        raise ValueError('Invalid interface or comment')
    request = {'selector': q['device'], 'operation': op, 'interface': name, 'value': value}
    with LOCK:
        before = routeros_snapshot(config, request)
        known = config.get('expected_identity')
        if not isinstance(known, str) or before['identity'] != known:
            raise ValueError('Live RouterOS identity differs from enrollment')
        entry = {'id': secrets.token_hex(12), 'kind': 'routeros_change', 'request': request,
                 'created': time.time(), 'before': before, 'enrollment': config, 'status': 'pending'}
        save(entry)
        record(dict(entry))
        return entry


def routeros_change_decide(entry, action):
    with LOCK:
        request, before = entry['request'], entry['before']
        if action == 'reject':
            entry['status'] = 'rejected'
        elif time.time() - entry['created'] > 600:
            entry['status'] = 'expired'
        else:
            try:
                config = routeros_proposal_config(request['selector'])
                op, value = request['operation'], request['value']
                field = 'identity' if op == 'identity' else 'comment'
                if config != entry['enrollment'] or routeros_snapshot(config, request) != before:
                    entry['status'] = 'conflict'
                elif before[field] == value:
                    entry['status'] = 'unchanged'
                else:
                    check = ':if ([/system identity get name] != "' + before['identity'] + '") do={ :error "identity changed" }; '
                    if op == 'identity':
                        command = '/system identity set name="' + value + '"'
                    else:
                        name = request['interface']
                        command = (
                            ':local ids [/interface find where name="' + name + '"]; '
                            ':if ([:len $ids] != 1) do={ :error "interface not unique" }; '
                            ':if ([/interface get $ids comment] != "' + before['comment'] + '") do={ :error "comment changed" }; '
                            '/interface set $ids comment="' + value + '"'
                        )
                    entry['status'] = 'executing'
                    save(entry)
                    record(dict(entry))
                    routeros_run(config, check + command)
                    observed = routeros_snapshot(config, request)
                    if observed != dict(before, **{field: value}):
                        raise ValueError('RouterOS readback differed from the approved change')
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
    source = replace(source, anchor, AGENT + anchor)
    anchor = "    if knowledge_context: payload['input']="
    policy = ('RouterOS V2.23: use routeros_diagnostic for predefined diagnostics across known devices. '
              'The older restrictions described for propose_mt_* still apply to those tools. '
              'The new propose_routeros_change supports identity and interface comments on write-enrolled '
              'devices only, with manual Operations approval. Use registered_devices to locate enrolled aliases. '
              'After a successful rename tell the operator to update expected_identity in the enrollment registry.')
    source = replace(source, anchor, "    payload['instructions'] += " + repr('\n' + policy) + '\n' + anchor)
    return replace(source, '"version":"2.22"', '"version":"2.23"')


def patch_executor(source):
    anchor = "def decide(ident,action,source='manual'):"
    source = replace(source, anchor, EXECUTOR + anchor)
    anchor = "        if e.get('kind') == 'enrolled_device_change':"
    source = replace(source, anchor, """        if e.get('kind') == 'routeros_change':
            if source != 'manual':
                raise ValueError('Manual approval required')
            return routeros_change_decide(e, action)
""" + anchor)
    anchor = "    if op in DEVICE_OPERATIONS:"
    return replace(source, anchor, """    if op == 'propose_routeros_change':
        return routeros_change_propose(q)
""" + anchor)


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
    print(f'V2.23 staged: {args.output}')


if __name__ == '__main__':
    main()
