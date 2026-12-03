#!/usr/bin/env python3
"""Stage V2.33 chat evidence formatting on the installed V2.32 resolver."""

import argparse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BEGIN = '# BEGIN V2.33 CHAT EXTENSIONS\n'
END = '# END V2.33 CHAT EXTENSIONS\n'
RESOLVER = '# BEGIN RESOLVER V232\n'
CALL = 'return chat(prompt, session, incident=True, resolver_stage=stage)'
FORMATTED_CALL = 'return chat(wrap_artifact_request(prompt, stage), session, incident=True, resolver_stage=stage)'


def patch_agent(source):
    old_version = '"version":"2.32"'
    new_version = '"version":"2.33"'
    if source.count(RESOLVER) != 1:
        raise ValueError('Expected exactly one installed V2.32 resolver block')

    extensions = (ROOT / 'resolver' / 'chat_extensions.py').read_text(encoding='utf-8')
    block = BEGIN + extensions.rstrip() + '\n' + END + '\n'
    if source.count(old_version) == 1 and new_version not in source:
        if source.count(CALL) != 1 or BEGIN in source or END in source:
            raise ValueError('Unexpected V2.32 resolver call or extension markers')
        source = source.replace(old_version, new_version, 1)
        source = source.replace(CALL, FORMATTED_CALL, 1)
        source = source.replace(RESOLVER, block + RESOLVER, 1)
    elif source.count(new_version) == 1 and old_version not in source:
        if source.count(BEGIN) != 1 or source.count(END) != 1 or source.count(FORMATTED_CALL) != 1:
            raise ValueError('Unsupported installed V2.33 source')
        start = source.index(BEGIN)
        stop = source.index(END, start) + len(END)
        if source[stop:stop + 1] == '\n':
            stop += 1
        source = source[:start] + block + source[stop:]
    else:
        raise ValueError('Installed V2.32 or supported V2.33 agent required')

    compile(source, 'app.py', 'exec')
    return source


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('agent', type=Path)
    parser.add_argument('executor', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    outputs = {
        'app.py': patch_agent(args.agent.read_text(encoding='utf-8')),
        'executor.py': args.executor.read_text(encoding='utf-8'),
    }
    compile(outputs['executor.py'], 'executor.py', 'exec')
    args.output.mkdir(mode=0o700)
    for name, source in outputs.items():
        path = args.output / name
        path.touch(mode=0o600, exist_ok=False)
        path.write_text(source, encoding='utf-8')
    print(f'V2.33 staged: {args.output}')


if __name__ == '__main__':
    main()
