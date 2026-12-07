#!/usr/bin/env python3
"""Deploy signed origin/main revisions from a dedicated root-owned checkout."""
import argparse
import fcntl
import json
import os
import re
from pathlib import Path
import stat
import sys
import tempfile

import deploy


def root_owned(path):
    """Reject paths replaceable by non-root users."""
    if not path.is_absolute():
        raise ValueError(f'Use an absolute path: {path}')
    for entry in (path, *path.parents):
        info = entry.lstat()
        if info.st_uid != 0 or info.st_mode & 0o022 or stat.S_ISLNK(info.st_mode):
            raise ValueError(f'Expected a root-controlled path: {entry}')


def verify_signed_revision(repo,signers,commit):
    if not isinstance(commit,str) or not re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}',commit):
        raise ValueError('Invalid commit identity')
    deploy.signed_git(repo,'-c','gpg.format=ssh','-c',f'gpg.ssh.allowedSignersFile={signers}','-c','gpg.minTrustLevel=fully','verify-commit',commit)


def open_poll_lock(path):
    """Reject non-regular, shared or replaced lock objects before acquiring flock."""
    fd = os.open(path, os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDWR, 0o600)
    try:
        info = os.fstat(fd)
        current = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or info.st_mode & 0o077 or info.st_nlink != 1
                or (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino)):
            raise ValueError("Untrusted deployment poll lock")
        return os.fdopen(fd, 'r+')
    except BaseException:
        os.close(fd)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', required=True, type=Path)
    parser.add_argument('--config', required=True, type=Path)
    parser.add_argument('--signers', required=True, type=Path)
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error('Run as root from a dedicated checkout')
    for path in (Path(__file__).absolute(), Path(deploy.__file__).absolute(), Path(deploy.__file__).absolute().with_name('sqlite_backup.py'),
                 args.repo / '.git' / 'config', args.config, args.signers):
        root_owned(path)
    config = deploy.load_config(args.config)
    state_path = Path(config['state_path'])
    root_owned(state_path)
    deploy.private_file(state_path)
    for key in ('agent_path','executor_path','command_cwd'):
        root_owned(Path(config[key]))
    for database in deploy.validate_database_paths(config):
        root_owned(database.parent)
    for ledger in deploy.validate_executor_ledgers(config):
        root_owned(Path(ledger['path']))
    # Existing backup directory or its nearest existing parent must be trusted.
    backup_parent = Path(config['backup_root'])
    while not backup_parent.exists():
        if backup_parent.is_symlink():
            raise ValueError('Untrusted backup root')
        backup_parent = backup_parent.parent
    root_owned(backup_parent)
    poll_lock = state_path.with_name('auto-deploy.lock')
    with open_poll_lock(poll_lock) as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        deploy.signed_git(args.repo, 'fetch', '--no-tags', 'origin',
                   '+refs/heads/main:refs/remotes/origin/main')
        commit = deploy.signed_git(args.repo, 'rev-parse', '--verify',
                            'refs/remotes/origin/main^{commit}').decode().strip()
        deploy.require_no_pending(config)
        verify_signed_revision(args.repo,args.signers,commit)
        # All later Git reads must use the same constrained environment.
        deploy.git=deploy.signed_git
        apply_lock = Path(str(state_path) + '.lock')
        apply_lock.mkdir(mode=0o700)
        try:
            plan = deploy.make_plan(args.repo, config, commit)
            if not plan['pending']:
                print('Already deployed; installed hashes verified', commit)
                return
            with tempfile.TemporaryDirectory(prefix='infraops-auto-deploy-') as directory:
                sources = deploy.prepare(args.repo, config, plan, Path(directory))
                backup = deploy.install(config, plan, sources)
            print('DEPLOYED', commit, 'version', plan['target'], 'backup', backup)
        finally:
            apply_lock.rmdir()


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print('ERROR: signed deployment failed ('+type(error).__name__+'); inspect private deployment state and backups',file=sys.stderr)
        raise SystemExit(1) from None
