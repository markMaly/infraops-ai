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

import deploy

try:
    import fcntl
except ImportError:  # Windows unit-test import surface; runtime deploy is Linux-only.
    fcntl = None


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
        try:
            import production_preflight as preflight
        except ImportError:
            from scripts import production_preflight as preflight
        # Unified abort-before-mutate preflight (same validators as deploy.py / install.sh).
        report = preflight.run_preflight(
            repo=args.repo,
            candidate=commit,
            deploy_config=args.config,
            production_config=Path(os.environ.get('INFRAOPS_PRODUCTION_CONFIG', '/root/infraops-production.config.json')),
            authorization=args.authorization,
            signers=args.signers,
            discover=False,
        )
        preflight.persist_preflight_report(config, report)
        preflight_token = preflight.admit_preflight_for_install(report)
        gate = deployment_gates.evaluate_software_install_gates(
            signature_ok=True,
            authorization=auth,
            preflight_decision=preflight_token,
            readiness_decision=None,
        )
        if gate.get('decision') != 'PREFLIGHT_OK':
            raise PermissionError('software_install_gates_blocked:' + ','.join(gate.get('failed') or []))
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
        # AUD-009: no standalone manual preflight CLI; in-transaction gates after signed exact-SHA auth.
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
                # Re-check authorization + unified preflight before modifying services.
                auth2 = release_authorization.verify_candidate_authorized(args.authorization, plan['commit'])
                report2 = preflight.run_preflight(
                    repo=args.repo,
                    candidate=plan['commit'],
                    deploy_config=args.config,
                    production_config=Path(os.environ.get('INFRAOPS_PRODUCTION_CONFIG', '/root/infraops-production.config.json')),
                    authorization=args.authorization,
                    signers=args.signers,
                    discover=False,
                )
                preflight_token2 = preflight.admit_preflight_for_install(report2)
                gate2 = deployment_gates.evaluate_software_install_gates(
                    signature_ok=True,
                    authorization=auth2,
                    preflight_decision=preflight_token2,
                    readiness_decision=None,
                )
                if gate2.get('decision') != 'PREFLIGHT_OK' or plan['commit'] != commit:
                    raise PermissionError('candidate_revalidation_failed')
                # AUD-005: strict stop tri-state — exception/unexpected ⇒ unknown ⇒ block.
                try:
                    from resolver.executor_guard import unified_executor_stop_active
                    raw_stop = unified_executor_stop_active()
                    stop = zero_touch_deploy.interpret_emergency_stop(
                        raw_stop if raw_stop is True or raw_stop is False else None
                    )
                except Exception:
                    stop = zero_touch_deploy.interpret_emergency_stop(None)
                # BUG-XXXV-008: derive readiness from checklist first — never hardcode GO.
                checklist = zero_touch_deploy.deploy_readiness_checklist(
                    signature_ok=True,
                    authorization=auth2 if isinstance(auth2, dict) else {},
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
                    authorization=auth2,
                    candidate_sha=plan['commit'],
                    authorized_sha=commit,
                    emergency_stop=stop,
                    readiness_decision=readiness,
                    auto_enroll_attempted=False,
                )
                if zt.get('decision') != 'GO':
                    raise PermissionError('zero_touch_gates_blocked:' + ','.join(zt.get('failed') or []))
                # AUD-009: existing deploy.install performs backup/quiesce/migrate/health.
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
