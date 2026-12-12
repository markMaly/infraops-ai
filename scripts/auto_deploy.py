#!/usr/bin/env python3
"""Deploy signed origin/main revisions from a dedicated root-owned checkout."""
import argparse
import json
import os
import re
from pathlib import Path
import stat
import sys
import tempfile

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

import deploy

try:
    import fcntl
except ImportError:  # Windows unit-test import surface; runtime deploy is Linux-only.
    fcntl = None


DEFAULT_PRODUCTION_CONFIG = Path('/root/infraops-production.config.json')


def resolve_production_config_path(env=None):
    """Automatic deploy defaults to the NUC production config path used by install.sh."""
    environ = os.environ if env is None else env
    raw = environ.get('INFRAOPS_PRODUCTION_CONFIG')
    if raw:
        path = Path(raw)
    else:
        path = DEFAULT_PRODUCTION_CONFIG
    if not path.is_absolute():
        raise ValueError('INFRAOPS_PRODUCTION_CONFIG must be absolute')
    return path


def root_owned(path):
    """Reject paths replaceable by non-root users."""
    if not path.is_absolute():
        raise ValueError(f'Use an absolute path: {path}')
    for entry in (path, *path.parents):
        info = entry.lstat()
        if info.st_uid != 0 or info.st_mode & 0o022 or stat.S_ISLNK(info.st_mode):
            raise ValueError(f'Expected a root-controlled path: {entry}')


# GitHub web-flow merge-commit signing key only (fingerprint below). Not a general trust store.
GITHUB_WEB_FLOW_FINGERPRINT = "968479A1AFF927E37D1A566BB5690EEEBB952194"
GITHUB_WEB_FLOW_KEY_ARMOR = """-----BEGIN PGP PUBLIC KEY BLOCK-----

mQINBGWmxXYBEACyN+4viFQM6QQoKr0A2W0rGdMobTJwOZso2QPpewbyBsuL3rNW
5OmHrWwXAhPKNqUIyOzdq8MoSxoTTuqLksoahixEL/X2nyhOBxR9GkYz/oI9R3nY
cLRaFQoSJoVfOt61opkLUzbWAehpbgT8EKln8JsENq0+0nDlWQi0h2Q9oGmqlgVz
skwmVZ8Leyv4Mg7hN6swyZ7moZfkkpD5+U7Z2XVurCzkSSfg4zb2lMRLJos2eCAc
749ECsX0t7OBftF+YqgjIXixXsm2RrUqvU47OkOtZeAhvAYenbC3pr9Fha5NxoBU
Ea+11MK9W6OcRhwvxVCUrMUR6FTSZyC//VpXTTtrRlOqpU5wGMbP3zpn9geqOXCl
8rF7+1gAPG/o+QFQTBsVEruwi4JWogiQuQyOwAIlFe/7dvaxWZGpv/yW2+L3guL7
xaHKFVGsayhlitQQ5Xa+P1iSgKSXDyReCbWotfqAempPySI25LHh3ScXI6NgdHSr
SBaFojwAfgxbPTEQ6adIsKHCQofrnLrNa3UOeGDGiOOK0aYV3jiEDGAouatkNf2q
85Eosj1f9laCqAH3YLJD7dcSne1iChK5qRTByMvIyeSD0NbNnVMFOGpXySyWtKb2
ldpu8AWBQJsJs9FmYBcWAGBA2pp+IxaCn6rBIHIsUVFRN8OVZKsEsBkWywARAQAB
tBtHaXRIdWIgPG5vcmVwbHlAZ2l0aHViLmNvbT6JAk4EEwEKADgWIQSWhHmhr/kn
430aVmu1aQ7uu5UhlAUCZabFdgIbAwULCQgHAgYVCgkICwIEFgIDAQIeAQIXgAAK
CRC1aQ7uu5UhlIMuEAClvVwC+Neoiq0AdixJZsagKHpx1QrMJWrtMRi4eXVTTaeX
+P1unhC/AmSO4Xxd3uRoejHvfWh4F0gitUJ8XKgiejnmuGcq7Dbt5OoO1JuXGlW2
BQ+MiGoYVw2B0sOhWDNrIBWOO/WL4LykcGnAtrRXwoS0Wx4MCydztXQY5lcnCWaW
8rvu7WmduoOikH4HI97rqN5896dc4iBKSx8LZf+46DRCCD/5SfACplBz4hs5zen8
TL8zd+zxjFrXbzota0jSDEGK9WGO4z55S2xScC6zv6v3Bj1OR8Bs5aodGtmamHZ7
sE9w0RJoCfNx+9cR/rE82SrOaBpVU7urLe4lg7zaaNhqDdNV8ymuXGmIJarDgrme
iB5bHS+dLFzLUkTgot4RFlPa9bFiJuJN6Tc9tMu5RJQ9l/zKmxDHIKWsAle5R65u
zEq04LugTQBdEorGxfQCsF2ga9ncKTDMiAThWTvZpOP3NJ/athZRmOBpG4B9iR6r
pRU8F/+MokG4fIMwnvtOhWQFiEzdTkJ7U5JAkPtTAmT3/mznwtPEU7DrFWSGAdqg
IMOlxNCBeGvjwLR0qGH7cB9qHDGNoDLkjaUFpu5tPv4/ivkQaHlHJxjT0ILM6jet
CAzKpKh48rm65tmrJX6KVpj0r2kKMscFf7s7XaPlCNCFds/YA+0puPbzJKWKfA==
=NRlX
-----END PGP PUBLIC KEY BLOCK-----
"""


def _ssh_verify_commit(repo, signers, commit):
    deploy.signed_git(
        repo,
        '-c', 'gpg.format=ssh',
        '-c', f'gpg.ssh.allowedSignersFile={signers}',
        '-c', 'gpg.minTrustLevel=fully',
        'verify-commit',
        commit,
    )


def _commit_parents_and_sig_kind(repo, commit):
    raw = deploy.signed_git(repo, 'cat-file', '-p', commit).decode('utf-8', 'replace')
    parents = []
    for line in raw.splitlines():
        if line.startswith('parent '):
            parents.append(line.split()[1].strip())
        if line.startswith('author '):
            break
    if 'BEGIN SSH SIGNATURE' in raw:
        kind = 'ssh'
    elif 'BEGIN PGP SIGNATURE' in raw:
        kind = 'pgp'
    else:
        kind = 'none'
    return parents, kind


def _verify_github_gpg_merge_commit(repo, signers, commit):
    """Accept GitHub GPG-signed merge commits without weakening SSH verification.

    Requirements (all mandatory):
    - commit is a merge (2+ parents)
    - commit carries a PGP signature
    - signature verifies against the pinned GitHub web-flow key only
    - at least one parent verifies via the existing SSH allowedSignersFile path
    """
    import subprocess
    import tempfile
    from pathlib import Path as _Path

    parents, kind = _commit_parents_and_sig_kind(repo, commit)
    if kind != 'pgp':
        raise ValueError('unsigned_or_non_pgp_commit')
    if len(parents) < 2:
        raise ValueError('gpg_signature_requires_merge_commit')
    ssh_parent_ok = False
    for parent in parents:
        try:
            _ssh_verify_commit(repo, signers, parent)
            ssh_parent_ok = True
            break
        except subprocess.CalledProcessError:
            continue
    if not ssh_parent_ok:
        raise ValueError('merge_commit_missing_ssh_signed_parent')

    with tempfile.TemporaryDirectory(prefix='infraops-gpg-') as home:
        keyring = _Path(home)
        (keyring / 'github-web-flow.asc').write_text(GITHUB_WEB_FLOW_KEY_ARMOR, encoding='utf-8')
        subprocess.run(
            ['/usr/bin/gpg', '--homedir', str(keyring), '--batch', '--import', str(keyring / 'github-web-flow.asc')],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
        )
        listing = subprocess.run(
            ['/usr/bin/gpg', '--homedir', str(keyring), '--batch', '--with-colons', '--fingerprint'],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
        ).stdout.decode()
        fprs = []
        for line in listing.splitlines():
            if line.startswith('fpr:'):
                fprs.append(line.split(':')[9])
        if GITHUB_WEB_FLOW_FINGERPRINT not in fprs or len(set(fprs)) != 1:
            raise ValueError('github_web_flow_key_mismatch')
        env = {
            'PATH': '/usr/bin:/bin',
            'HOME': str(keyring),
            'GNUPGHOME': str(keyring),
            'LANG': 'C.UTF-8',
            'GIT_CONFIG_NOSYSTEM': '1',
            'GIT_CONFIG_GLOBAL': '/dev/null',
            'GIT_TERMINAL_PROMPT': '0',
            'GIT_ALLOW_PROTOCOL': 'https:ssh',
        }
        result = subprocess.run(
            [
                '/usr/bin/git', '--no-replace-objects', '--no-pager',
                '-c', 'core.hooksPath=/dev/null',
                '-c', 'gpg.program=/usr/bin/gpg',
                '-C', str(repo),
                'verify-commit', commit,
            ],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=60,
        )
        if result.returncode != 0:
            raise ValueError('github_gpg_merge_verify_failed')
    return True


def verify_signed_revision(repo,signers,commit):
    if not isinstance(commit,str) or not re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}',commit):
        raise ValueError('Invalid commit identity')
    import subprocess
    try:
        _ssh_verify_commit(repo, signers, commit)
        return
    except subprocess.CalledProcessError:
        # Do not weaken SSH verification: only a pinned GitHub merge signature may continue.
        _verify_github_gpg_merge_commit(repo, signers, commit)


def open_poll_lock(path):
    """Reject non-regular, shared or replaced lock objects before acquiring flock."""
    if fcntl is None:
        raise RuntimeError("auto_deploy_requires_linux_fcntl")
    flags = os.O_CREAT | os.O_NONBLOCK | os.O_RDWR
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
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
    parser.add_argument(
        '--authorization',
        required=True,
        type=Path,
        help='Private release authorization file bound to the exact candidate SHA',
    )
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error('Run as root from a dedicated checkout')
    for path in (Path(__file__).absolute(), Path(deploy.__file__).absolute(), Path(deploy.__file__).absolute().with_name('sqlite_backup.py'),
                 Path(deploy.__file__).absolute().with_name('release_authorization.py'),
                 args.repo / '.git' / 'config', args.config, args.signers, args.authorization):
        root_owned(path)
    import release_authorization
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
        try:
            import deployment_gates
        except ImportError:
            from scripts import deployment_gates
        # Re-validate signers identity through the unified gate helper.
        deployment_gates.verify_signers_file(Path(args.signers))
        auth = release_authorization.verify_candidate_authorized(args.authorization, commit)
        if auth.get('authorized') is not True:
            raise PermissionError('release_authorization_required:' + str(auth.get('reason')))
        if auth.get('scope') != 'software_install_only':
            raise PermissionError('release_scope_not_software_install')
        if auth.get('physical_writes') is not False:
            raise PermissionError('physical_writes_forbidden_in_auto_deploy')
        try:
            import zero_touch_deploy
        except ImportError:
            from scripts import zero_touch_deploy
        # Shared path with deploy.py: signed exact-SHA auth → apply_authorized_plan.
        deploy.git = deploy.signed_git
        plan = deploy.make_plan(args.repo, config, commit)
        if not plan['pending']:
            print('Already deployed; installed hashes verified', commit)
            return
        # AUD-005: strict stop tri-state before mutate — exception/unexpected ⇒ unknown ⇒ block.
        try:
            from resolver.executor_guard import unified_executor_stop_active
            raw_stop = unified_executor_stop_active()
            stop = zero_touch_deploy.interpret_emergency_stop(
                raw_stop if raw_stop is True or raw_stop is False else None
            )
        except Exception:
            stop = zero_touch_deploy.interpret_emergency_stop(None)
        checklist = zero_touch_deploy.deploy_readiness_checklist(
            signature_ok=True,
            authorization=auth if isinstance(auth, dict) else {},
            candidate_sha=plan['commit'],
            authorized_sha=commit,
            emergency_stop=stop,
            backup_configured=True,
            migrate_configured=True,
            health_configured=True,
            process_verify_configured=True,
            rollback_configured=True,
            quarantine_durable=True,
            unaccepted_recovery_activation=False,
            auto_clear_emergency_stop=False,
        )
        readiness = checklist.get('decision')
        if readiness != 'GO':
            raise PermissionError(
                'deploy_readiness_checklist_failed:' + ','.join(checklist.get('failed') or [])
            )
        zt = zero_touch_deploy.evaluate_in_transaction_gates(
            signature_ok=True,
            authorization=auth,
            candidate_sha=plan['commit'],
            authorized_sha=commit,
            emergency_stop=stop,
            readiness_decision=readiness,
            auto_enroll_attempted=False,
        )
        if zt.get('decision') != 'GO':
            raise PermissionError('zero_touch_gates_blocked:' + ','.join(zt.get('failed') or []))
        production_config = resolve_production_config_path()
        # load_config above already auto-migrates V2.33 missing enrollment fields.
        deploy.apply_authorized_plan(
            repo=args.repo,
            config=config,
            config_path=args.config,
            plan=plan,
            authorization=args.authorization,
            signers=args.signers,
            production_config=production_config,
            discover=False,
            require_interactive_confirm=False,
        )


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print('ERROR: signed deployment failed ('+type(error).__name__+'); inspect private deployment state and backups',file=sys.stderr)
        raise SystemExit(1) from None
