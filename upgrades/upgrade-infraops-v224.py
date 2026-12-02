#!/usr/bin/env python3
"""Stage bounded RouterOS diagnostics and approved interface MTU changes for InfraOps V2.23."""

import argparse
from pathlib import Path


READS = {
    'bridge_mdb': '/interface bridge mdb print count-only',
    'bridge_filters': '/interface bridge filter print stats',
    'bridge_nat': '/interface bridge nat print stats',
    'bonding_status': '/interface bonding print terse',
    'ip_pools': '/ip pool print terse',
    'ip_pool_usage': '/ip pool used print count-only',
    'dhcp_relays': '/ip dhcp-relay print terse',
    'dhcpv6_servers': '/ipv6 dhcp-server print terse',
    'dhcpv6_bindings': '/ipv6 dhcp-server binding print count-only',
    'ipv6_neighbors': '/ipv6 neighbor print terse',
    'routing_tables': '/routing table print terse',
    'routing_rules': '/routing rule print terse',
    'bgp_session_count': '/routing bgp session print count-only',
    'ospf_neighbors': '/routing ospf neighbor print terse',
    'bfd_sessions': '/routing bfd session print terse',
    'ipv6_nat_stats': '/ipv6 firewall nat print stats',
    'ipv6_raw_stats': '/ipv6 firewall raw print stats',
    'ipv6_mangle_stats': '/ipv6 firewall mangle print stats',
    'ppp_active_count': '/ppp active print count-only',
    'certificate_count': '/certificate print count-only',
    'disk_status': '/disk print terse',
    'system_clock': '/system clock print',
}


def replace(source, old, new):
    if source.count(old) != 1:
        raise ValueError(f'Expected exactly one occurrence of {old!r}')
    return source.replace(old, new, 1)


def patch_agent(source):
    anchor = 'ROUTEROS_DIAGNOSTICS = {**MT_OPS, **SW_OPS}'
    source = replace(source, anchor, anchor + '\nROUTEROS_DIAGNOSTICS.update(' + repr(READS) + ')')
    source = replace(source, 'Change system identity or an existing interface comment',
                     'Change system identity, interface comment or configured Ethernet MTU')
    source = replace(source, 'supports identity and interface comments on write-enrolled',
                     'supports identity, interface_comment and interface_mtu on write-enrolled')
    source = replace(source, "'enum': ['identity', 'interface_comment']",
                     "'enum': ['identity', 'interface_comment', 'interface_mtu']")
    return replace(source, '"version":"2.23"', '"version":"2.24"')


def patch_executor(source):
    anchor = "    return snapshot\n\n\ndef routeros_change_propose"
    source = replace(source, anchor, """    if request['operation'] == 'interface_mtu':
        selector = routeros_mtu_selector(request['interface'])
        lines = routeros_run(config, selector + ':put ("INFRAOPS-MTU:" . [/interface ethernet get $ids mtu])')
        values = [line.split(':', 1)[1] for line in lines if line.startswith('INFRAOPS-MTU:')]
        if len(values) != 1 or not re.fullmatch(r'[0-9]{1,5}', values[0]):
            raise ValueError('Configured MTU is unavailable')
        snapshot['mtu'] = values[0]
    return snapshot


def routeros_mtu_selector(name):
    if not SAFE_NAME.fullmatch(name):
        raise ValueError('Invalid interface name')
    return (
        ':local ids [/interface ethernet find where name="' + name + '" and dynamic=no]; '
        ':if ([:len $ids] != 1) do={ :error "static interface not unique" }; '
    )


def routeros_change_propose""")
    source = replace(source, "op not in ('identity', 'interface_comment')",
                     "op not in ('identity', 'interface_comment', 'interface_mtu')")
    anchor = '    elif not SAFE_NAME.fullmatch(name) or not SAFE_COMMENT.fullmatch(value):'
    source = replace(source, anchor, """    elif op == 'interface_mtu':
        routeros_mtu_selector(name)
        if not re.fullmatch(r'[1-9][0-9]{3}', value) or not 1280 <= int(value) <= 9000:
            raise ValueError('MTU must be between 1280 and 9000')
""" + anchor)
    source = replace(source, "field = 'identity' if op == 'identity' else 'comment'",
                     "field = {'identity': 'identity', 'interface_comment': 'comment', 'interface_mtu': 'mtu'}[op]")
    anchor = '                    else:\n                        name = request[\'interface\']'
    return replace(source, anchor, """                    elif op == 'interface_mtu':
                        command = (
                            routeros_mtu_selector(request['interface']) +
                            ':if ([/interface ethernet get $ids mtu] != ' + before['mtu'] +
                            ') do={ :error "MTU changed" }; ' +
                            '/interface ethernet set $ids mtu=' + value
                        )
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
    print(f'V2.24 staged: {args.output}')


if __name__ == '__main__':
    main()
