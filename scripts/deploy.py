#!/usr/bin/env python3
"""Preview and manually deploy committed InfraOps upgrades on the existing NUC."""

import argparse
import ast
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shutil
import sqlite3
from contextlib import closing
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

# install.sh executes this file as scripts/deploy.py → ensure repo root imports work.
_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
	sys.path.insert(0, str(_REPO_ROOT))

from scripts import runtime_dependencies


EXAMPLE = {
	# Production NUC mixed layout (Docker Compose agent + systemd executor).
	# Fill/verify with: python3 -B scripts/nuc_discovery.py
	'database_paths': ['/opt/infraops-ai/data/history.db'],
	'executor_ledger_paths': ['/opt/infraops-executor/audit/operations.jsonl'],
	'quiescence_targets': [
		{'kind': 'docker', 'id': 'a' * 64},
		{'kind': 'systemd', 'id': 'infraops-executor-v24.service'},
	],
	'agent_path': '/opt/infraops-ai/app.py',
	'executor_path': '/opt/infraops-executor/executor.py',
	'state_path': '/var/lib/infraops-deploy/state.json',
	'backup_root': '/var/lib/infraops-deploy/backups',
	'command_cwd': '/opt/infraops-ai',
	'stop_commands': [
		['/usr/bin/docker', 'compose', '-f', 'compose.yaml', '-f', 'compose.override.yaml', 'stop', 'agent'],
		['/usr/bin/systemctl', 'stop', 'infraops-executor-v24.service'],
	],
	'start_commands': [
		['/usr/bin/systemctl', 'start', 'infraops-executor-v24.service'],
		# Recreate container without -v so mounts/credentials/networks/data are preserved.
		['/usr/bin/docker', 'compose', '-f', 'compose.yaml', '-f', 'compose.override.yaml', 'up', '-d', '--force-recreate', '--no-deps', 'agent'],
	],
	'health_url': 'http://127.0.0.1:8090/health',
	# Mixed process identity: Docker agent (exact container + compose service) + systemd executor.
	'process_identity': {
		'agent': {
			'kind': 'docker',
			'container_id': 'a' * 64,
			'compose_service': 'agent',
			'compose_project': 'infraops-ai',
		},
		'executor': {'kind': 'systemd', 'unit': 'infraops-executor-v24.service'},
	},
}

# Keys that V2.33 deploy configs may omit; filled from verified host facts during load.
V233_MIGRATE_KEYS = ('database_paths', 'executor_ledger_paths', 'quiescence_targets', 'process_identity')

COMPOSE_SERVICE_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$')
COMPOSE_PROJECT_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$')
SYSTEMD_UNIT_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.@-]{0,79}\.service$')
CONTAINER_ID_RE = re.compile(r'^[a-f0-9]{64}$')
# Production NUC Compose agent uses unless-stopped so the container returns after reboot.
# Deploy temporarily sets restart=no only while services are quiesced; restore afterwards.
DOCKER_PERMANENT_RESTART_POLICY = 'unless-stopped'
DOCKER_QUIESCENT_RESTART_POLICY = 'no'


def run(argv, cwd=None, *, env=None, timeout=None):
	return subprocess.run(argv, cwd=cwd, env=env, timeout=timeout, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def sanitize_subprocess_text(raw, *, limit=2000):
	"""Redact credential-like tokens and truncate for operator diagnostics."""
	if raw is None:
		return ''
	if isinstance(raw, bytes):
		text = raw.decode('utf-8', 'replace')
	else:
		text = str(raw)
	text = re.sub(
		r'(?i)\b(authorization|bearer|token|secret|password)\b\s*[:=]\s*\S+(?:\s+\S+)?',
		r'\1=<redacted>',
		text,
	)
	text = re.sub(r'(?i)(/run/secrets/[A-Za-z0-9._/-]+)', '/run/secrets/<redacted>', text)
	text = re.sub(r'[A-Za-z0-9_-]{24,}', '<redacted-token>', text)
	text = text.replace('\x00', '')
	if len(text) > limit:
		text = text[:limit] + '…'
	return text


class UpgradeStageError(RuntimeError):
	"""Fail-closed upgrade stage failure with sanitized operator diagnostics."""

	def __init__(self, *, stage, version, script, exit_code, stderr_text='', stdout_text=''):
		self.stage = stage
		self.version = version
		self.script = script
		self.exit_code = exit_code
		self.stderr_text = stderr_text
		self.stdout_text = stdout_text
		message = (
			f"upgrade_stage_failed stage={stage} version={version} script={script} "
			f"exit_code={exit_code} stderr={stderr_text!r}"
		)
		super().__init__(message)


# Explicit context marker for processes executed inside sandbox_candidate_run.
# Outer-host Bubblewrap integration tests must refuse nested re-entry when set.
DEPLOYMENT_SANDBOX_MARKER='INFRAOPS_DEPLOYMENT_SANDBOX'
DEPLOYMENT_SANDBOX_VALUE='1'


def in_deployment_sandbox(environ=None):
	"""True when the current process is inside sandbox_candidate_run."""
	env=os.environ if environ is None else environ
	return env.get(DEPLOYMENT_SANDBOX_MARKER)==DEPLOYMENT_SANDBOX_VALUE


def candidate_environment(work):
	# Do not inherit API keys, SSH agents, Python hooks or production settings.
	home=work/'candidate-home'
	home.mkdir(mode=0o700,exist_ok=True)
	return {'PATH':'/usr/bin:/bin','HOME':str(home),'LANG':'C.UTF-8','INFRAOPS_DEPLOYMENT_ENV':'test','INFRAOPS_ENV':'test'}


def sandbox_candidate_run(work,cwd,argv,timeout=300):
	"""No host-root mount, host network, inherited environment or host sockets."""
	work=Path(work).resolve()
	cwd=Path(cwd).resolve()
	if not cwd.is_relative_to(work):
		raise ValueError('Candidate working directory escapes workspace')
	if not Path('/usr/bin/bwrap').is_file():
		raise FileNotFoundError('bubblewrap_missing:/usr/bin/bwrap required for candidate preparation')
	def inside(value):
		p=Path(value)
		if p.is_absolute() and p.is_relative_to(work):
			return '/work/'+str(p.relative_to(work))
		return value
	python=Path(sys.executable)
	if not python.is_absolute() or not python.is_relative_to('/usr'):
		raise ValueError('Candidate Python must be installed under /usr')
	env=candidate_environment(work)
	env['HOME']='/work/candidate-home'
	env['TMPDIR']='/tmp'
	env['INFRAOPS_DEPLOYMENT']='test'
	# Always mark candidate execution so nested real-bwrap integration tests
	# can exclude themselves without masking unrelated permission failures.
	env[DEPLOYMENT_SANDBOX_MARKER]=DEPLOYMENT_SANDBOX_VALUE
	cmd=['/usr/bin/bwrap','--unshare-all','--die-with-parent','--new-session',
	     '--uid','65534','--gid','65534','--cap-drop','ALL',
	     '--clearenv','--ro-bind','/usr','/usr','--proc','/proc','--dev','/dev',
	     '--tmpfs','/tmp','--dir','/etc','--dir','/run','--dir','/var','--dir','/home']
	for name in ('bin','sbin','lib','lib64'):
		path=Path('/')/name
		if path.is_symlink():
			target=os.readlink(path)
			if target not in ('usr/'+name,'/usr/'+name):
				raise ValueError('Unsupported system library layout')
			cmd+=['--symlink',target,str(path)]
		elif path.is_dir():
			cmd+=['--ro-bind',str(path),str(path)]
	# Root-owned staging inputs are readable but immutable to the sandbox UID.
	# Only a dedicated output directory is writable; never chown arbitrary trees.
	output=work/'candidate-output'
	output.mkdir(mode=0o700,exist_ok=True)
	if output.is_symlink() or not output.is_dir():
		raise ValueError('Invalid candidate output directory')
	# Bubblewrap maps its requested inner UID to the invoking host UID.
	# Keep host ownership; chown to an unmapped host UID denies writes.
	for folder in (output,work/'candidate-home'):
		info=folder.lstat()
		if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:
			raise ValueError('Untrusted sandbox writable directory')
	cmd+=['--ro-bind',str(work),'/work','--bind',str(output),'/work/candidate-output','--bind',str(work/'candidate-home'),'/work/candidate-home','--chdir',inside(str(cwd))]
	for key,value in env.items():
		cmd+=['--setenv',key,value]
	cmd+=['--',*map(inside,argv)]
	# Missing bwrap, namespace denial and test failures all abort preparation.
	return run(cmd,env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'},timeout=timeout)


def read_candidate_output(work,path):
	work=Path(work).resolve()
	path=Path(path)
	if not path.is_relative_to(work) or path.resolve()!=path:
		raise ValueError('Candidate output escapes workspace or uses symlink')
	for parent in path.parents:
		if parent==work:
			break
		if not stat.S_ISDIR(parent.lstat().st_mode):
			raise ValueError('Candidate output parent is not a directory')
	fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
	with os.fdopen(fd,'rb') as stream:
		info=os.fstat(stream.fileno())
		if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_size>32*1024*1024:
			raise ValueError('Invalid candidate output')
		data=stream.read(32*1024*1024+1)
		if len(data)>32*1024*1024:
			raise ValueError('Candidate output too large')
	return data


def git(repo, *args):
	return run(['git', '--no-replace-objects', '--no-pager', '-C', str(repo), *args])


def signed_git(repo,*args):
	# Ignore inherited Git configuration overrides and executable search paths.
	# Use the system SSH verifier, no external diff/filter or remote helpers.
	env={'PATH':'/usr/bin:/bin','HOME':'/root','LANG':'C.UTF-8','GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null','GIT_TERMINAL_PROMPT':'0','GIT_ALLOW_PROTOCOL':'https:ssh'}
	return run(['/usr/bin/git','--no-replace-objects','--no-pager','-c','core.hooksPath=/dev/null','-c','gpg.ssh.program=/usr/bin/ssh-keygen','-C',str(repo),*args],env=env)


def digest(data):
	return hashlib.sha256(data).hexdigest()


def private_file(path):
	info = path.lstat()
	if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
		raise ValueError(f'Expected a regular, non-symlink file with one link: {path}')
	if os.name == 'posix' and (info.st_uid != os.geteuid() or info.st_mode & 0o077):
		raise ValueError(f'File must be private and deployment-user owned: {path}')


def validate_process_identity_entry(role, row):
	if not isinstance(row, dict) or 'kind' not in row:
		raise ValueError(
			f'process_identity.{role} invalid: expected object with kind=systemd|docker, got {type(row).__name__}'
		)
	kind = row.get('kind')
	if kind == 'systemd':
		if set(row) != {'kind', 'unit'}:
			raise ValueError(
				f'process_identity.{role} systemd fields invalid: allowed keys are kind,unit; got {sorted(row)}'
			)
		unit = row.get('unit')
		if not isinstance(unit, str) or not SYSTEMD_UNIT_RE.fullmatch(unit) or 'REPLACE' in unit:
			raise ValueError(
				f'Configure process_identity.{role}.unit to an exact loaded systemd unit '
				f'(production executor: infraops-executor-v24.service); got {unit!r}'
			)
		return row
	if kind == 'docker':
		allowed = {'kind', 'container_id', 'compose_service', 'compose_project'}
		if not set(row) <= allowed or not {'kind', 'container_id', 'compose_service'} <= set(row):
			raise ValueError(
				f'process_identity.{role} docker fields invalid: require kind,container_id,compose_service '
				f'(optional compose_project); got {sorted(row)}'
			)
		cid = row.get('container_id')
		service = row.get('compose_service')
		project = row.get('compose_project', 'infraops-ai')
		if not isinstance(cid, str) or not CONTAINER_ID_RE.fullmatch(cid):
			raise ValueError(
				f'process_identity.{role}.container_id must be the exact 64-hex Docker Id '
				f'(not a mutable name); got {cid!r}'
			)
		if not isinstance(service, str) or not COMPOSE_SERVICE_RE.fullmatch(service) or 'REPLACE' in service:
			raise ValueError(
				f'process_identity.{role}.compose_service invalid: production agent service is "agent"; got {service!r}'
			)
		if not isinstance(project, str) or not COMPOSE_PROJECT_RE.fullmatch(project) or 'REPLACE' in project:
			raise ValueError(
				f'process_identity.{role}.compose_project invalid: production project is "infraops-ai"; got {project!r}'
			)
		return {
			'kind': 'docker',
			'container_id': cid,
			'compose_service': service,
			'compose_project': project,
		}
	raise ValueError(
		f'process_identity.{role}.kind unsupported: {kind!r}; use systemd (executor) or docker (Compose agent)'
	)


def validate_process_identity(config):
	identity = config.get('process_identity')
	if not isinstance(identity, dict) or set(identity) != {'agent', 'executor'}:
		raise ValueError(
			'process_identity_agent_executor_required: enroll both agent and executor '
			'(production NUC: Docker Compose agent + infraops-executor-v24.service)'
		)
	normalized = {}
	for role in ('agent', 'executor'):
		normalized[role] = validate_process_identity_entry(role, identity[role])
	config['process_identity'] = normalized
	return normalized


def discover_production_host_facts(*, run_cmd=None):
	"""Verified host facts for V2.33→V2.37 auto-migration. Fail closed on ambiguity."""
	runner = run_cmd or (lambda argv, **kw: run(argv, timeout=kw.get('timeout', 8)))
	# Prefer the Compose-managed production agent container name, then legacy alias.
	container = None
	last_error = None
	for name in ('infraops-ai-agent-1', 'infraops-ai-agent'):
		try:
			fmt = (
				'{{.Id}}|{{.State.Status}}|{{.State.Pid}}|{{.HostConfig.RestartPolicy.Name}}|'
				'{{index .Config.Labels "com.docker.compose.service"}}|'
				'{{index .Config.Labels "com.docker.compose.project"}}|'
				'{{json .Mounts}}'
			)
			raw = runner(
				['/usr/bin/docker', 'inspect', '--type', 'container', '--format', fmt, '--', name],
				timeout=8,
			).decode().strip()
			parts = raw.split('|', 6)
			if len(parts) != 7 or not CONTAINER_ID_RE.fullmatch(parts[0]):
				raise ValueError(
					f'docker_inspect_invalid: container={name!r} expected Id|Status|Pid|RestartPolicy|service|project|mounts'
				)
			mounts = json.loads(parts[6])
			if not isinstance(mounts, list):
				raise ValueError(f'docker_mounts_invalid: container={name!r} mounts JSON must be a list')
			container = {
				'container_id': parts[0],
				'status': parts[1],
				'pid': int(parts[2] or '0'),
				'restart_policy': parts[3],
				'compose_service': parts[4] or 'agent',
				'compose_project': parts[5] or 'infraops-ai',
				'mounts': [
					{k: row[k] for k in ('Type', 'Source', 'Destination', 'RW') if k in row}
					for row in mounts if isinstance(row, dict)
				],
				'name': name,
			}
			break
		except Exception as exc:  # noqa: BLE001
			last_error = exc
			continue
	if container is None:
		detail = type(last_error).__name__ if last_error else 'missing'
		raise ValueError(
			'docker_agent_container_unavailable: looked for infraops-ai-agent-1 then infraops-ai-agent; '
			f'last_error={detail}. One-click deploy requires the Compose agent container on the NUC.'
		)
	if container['restart_policy'] != DOCKER_PERMANENT_RESTART_POLICY:
		raise ValueError(
			'docker_restart_policy_must_be_unless_stopped: '
			f'observed={container["restart_policy"]!r} expected={DOCKER_PERMANENT_RESTART_POLICY!r} '
			f'container={container["container_id"][:12]} name={container["name"]}. '
			'Production Compose keeps unless-stopped so the agent starts after NUC reboot; '
			'deploy temporarily sets restart=no only during quiescence and restores afterwards.'
		)
	if not COMPOSE_SERVICE_RE.fullmatch(container['compose_service']):
		raise ValueError(
			f'compose_service_invalid: observed={container["compose_service"]!r}; production agent service is "agent"'
		)
	if not COMPOSE_PROJECT_RE.fullmatch(container['compose_project']):
		raise ValueError(
			f'compose_project_invalid: observed={container["compose_project"]!r}; production project is "infraops-ai"'
		)

	agent_path = Path('/opt/infraops-ai/app.py')
	database = Path('/opt/infraops-ai/data/history.db')
	executor_path = Path('/opt/infraops-executor/executor.py')
	ledger = Path('/opt/infraops-executor/audit/operations.jsonl')
	for path in (agent_path, database, executor_path, ledger):
		info = path.lstat()
		if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
			raise ValueError(
				f'host_artifact_invalid: {path} must be a regular non-symlink file with one hard link '
				'(NUC mixed layout under /opt/infraops-ai and /opt/infraops-executor)'
			)

	unit = 'infraops-executor-v24.service'
	raw = runner(
		['/usr/bin/systemctl', 'show', '--property=Id,LoadState,ActiveState,MainPID', '--', unit],
		timeout=8,
	).decode()
	fields = dict(line.split('=', 1) for line in raw.splitlines() if '=' in line)
	if fields.get('Id') != unit or fields.get('LoadState') != 'loaded':
		raise ValueError(
			f'executor_unit_unavailable: expected loaded unit {unit}; '
			f'Id={fields.get("Id")!r} LoadState={fields.get("LoadState")!r}'
		)

	return {
		'database_paths': [str(database)],
		'executor_ledger_paths': [str(ledger)],
		'quiescence_targets': [
			{'kind': 'docker', 'id': container['container_id']},
			{'kind': 'systemd', 'id': unit},
		],
		'process_identity': {
			'agent': {
				'kind': 'docker',
				'container_id': container['container_id'],
				'compose_service': container['compose_service'],
				'compose_project': container['compose_project'],
			},
			'executor': {'kind': 'systemd', 'unit': unit},
		},
		'agent_path': str(agent_path),
		'executor_path': str(executor_path),
		'command_cwd': '/opt/infraops-ai',
		'docker_mounts': container['mounts'],
		'executor_unit': unit,
	}


def migrate_v233_deploy_config(config, *, host_facts=None, discover=True):
	"""Backwards-compatible fill of V2.33 configs missing V2.37 enrollment fields."""
	if not isinstance(config, dict):
		raise ValueError('deploy_config_not_object')
	missing = [key for key in V233_MIGRATE_KEYS if key not in config]
	if not missing:
		return config, False
	facts = host_facts
	if facts is None:
		if not discover:
			raise ValueError('V2.33 config missing ' + ','.join(missing) + '; host discovery required')
		facts = discover_production_host_facts()
	for key in missing:
		if key not in facts:
			raise ValueError('host_facts_missing:' + key)
		config[key] = facts[key]
	# Prefer verified host artifact paths when legacy placeholders remain.
	for key in ('agent_path', 'executor_path', 'command_cwd'):
		value = config.get(key)
		if key in facts and (
			not isinstance(value, str)
			or not value
			or 'REPLACE' in value
			or value.startswith('/opt/infraops/')  # pre-Docker layout
		):
			config[key] = facts[key]
	return config, True


def load_config(path, *, host_facts=None, persist_migration=True, discover=True):
	private_file(path)
	config = json.loads(path.read_text(encoding='utf-8'))
	if not isinstance(config, dict):
		raise ValueError('Configuration must be a JSON object (see deploy/infraops-deploy.json.example)')
	config, migrated = migrate_v233_deploy_config(config, host_facts=host_facts, discover=discover)
	extra = set(config) - set(EXAMPLE)
	missing = set(EXAMPLE) - set(config)
	if extra or missing:
		raise ValueError(
			'Configuration fields must match --example-config: '
			f'missing={sorted(missing)} extra={sorted(extra)}'
		)
	for key in ('agent_path', 'executor_path', 'state_path', 'backup_root', 'command_cwd'):
		value = config[key]
		if not isinstance(value, str) or not Path(value).is_absolute() or 'REPLACE' in value:
			raise ValueError(
				f'Configure an actual absolute {key} (NUC mixed layout uses '
				f'/opt/infraops-ai and /opt/infraops-executor); got {value!r}'
			)
	for key in ('stop_commands', 'start_commands'):
		rows = config[key]
		if not isinstance(rows, list) or not rows:
			raise ValueError(f'Configure {key} as a nonempty list of argv arrays')
		for row in rows:
			if not isinstance(row, list) or not row or not all(isinstance(v, str) and v and 'REPLACE' not in v and '\x00' not in v for v in row):
				raise ValueError(f'{key} must contain nonempty argv arrays, not shell strings')
	parts = urllib.parse.urlsplit(config['health_url'])
	if (parts.scheme != 'http' or parts.hostname not in ('127.0.0.1', 'localhost')
			or parts.username is not None or parts.path != '/health' or parts.query or parts.fragment):
		raise ValueError(
			'health_url must be a loopback HTTP /health endpoint '
			'(production: http://127.0.0.1:8090/health); '
			f'got {config.get("health_url")!r}'
		)
	paths = [Path(config[k]).resolve() for k in ('agent_path', 'executor_path', 'state_path')]
	if len(set(paths)) != 3:
		raise ValueError('Agent, executor and state paths must differ')
	validate_database_paths(config)
	validate_executor_ledgers(config)
	validate_quiescence_targets(config)
	validate_process_identity(config)
	if migrated and persist_migration:
		atomic_write(Path(path), json.dumps(config, indent=2).encode() + b'\n')
		private_file(path)
	return config


def validate_database_paths(config):
	values=config.get('database_paths')
	if not isinstance(values,list) or not 1<=len(values)<=16:
		raise ValueError('Configure all host-visible SQLite database_paths')
	seen=set()
	reserved={Path(config[k]).resolve() for k in ('agent_path','executor_path','state_path')}
	for value in values:
		if not isinstance(value,str) or not Path(value).is_absolute() or 'REPLACE' in value:
			raise ValueError('Invalid database path')
		path=Path(value)
		info=path.lstat()
		identity=(info.st_dev,info.st_ino)
		if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or identity in seen or path.resolve() in reserved:
			raise ValueError('Invalid or duplicate database identity')
		seen.add(identity)
	return [Path(v) for v in values]


def validate_executor_ledgers(config):
	values=config.get('executor_ledger_paths')
	if not isinstance(values,list) or not 1<=len(values)<=128:
		raise ValueError('Explicit executor_ledger_paths required')
	reserved={Path(config[k]).resolve() for k in ('agent_path','executor_path','state_path')}
	reserved.update(p.resolve() for p in validate_database_paths(config))
	seen=set()
	result=[]
	for value in values:
		if not isinstance(value,str) or not Path(value).is_absolute() or 'REPLACE' in value:
			raise ValueError('Invalid executor ledger path')
		path=Path(value)
		info=path.lstat()
		ident=(info.st_dev,info.st_ino)
		if path.resolve()!=path or not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_mode&0o077 or ident in seen or path in reserved:
			raise ValueError('Invalid or duplicate private executor ledger')
		if path.suffix not in ('.json','.jsonl'):
			raise ValueError('Only explicit JSON/JSONL executor ledgers; SQLite belongs in database_paths')
		seen.add(ident)
		result.append({'path':str(path),'device':info.st_dev,'inode':info.st_ino,'estimated_bytes':info.st_size})
	return result


def backup_executor_ledgers(config,backup,expected):
	# Copy exact bytes; no interpretation, replay, or implicit restoration.
	current=validate_executor_ledgers(config)
	if [(r['path'],r['device'],r['inode']) for r in current]!=[(r['path'],r['device'],r['inode']) for r in expected]:
		raise ValueError('Executor ledger identity changed')
	result=[]
	for index,row in enumerate(current):
		path=Path(row['path'])
		name=f'executor-ledger-{index}.bak'
		dest=backup/name
		fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
		with os.fdopen(fd,'rb') as src:
			before=os.fstat(src.fileno())
			identity=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
			if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or before.st_mode&0o077 or (before.st_dev,before.st_ino)!=(row['device'],row['inode']):
				raise ValueError('Executor ledger changed before backup')
			checksum=hashlib.sha256()
			outfd=os.open(dest,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
			with os.fdopen(outfd,'wb') as out:
				for chunk in iter(lambda:src.read(1048576),b''):
					checksum.update(chunk)
					out.write(chunk)
				out.flush()
				os.fsync(out.fileno())
			if identity(before)!=identity(os.fstat(src.fileno())) or identity(before)!=identity(path.lstat()):
				raise ValueError('Executor ledger changed during backup')
		private_file(dest)
		with dest.open('rb') as copied:
			if hashlib.file_digest(copied,'sha256').hexdigest()!=checksum.hexdigest():
				raise ValueError('Executor ledger backup checksum mismatch')
		result.append({'source':str(path),'file':name,'sha256':checksum.hexdigest(),'bytes':before.st_size,'automatic_restore':False})
	sync_directory(backup)
	return result


def deployment_database_backup(config,backup):
	# Load the trusted installed sibling, not code from the candidate snapshot.
	spec=importlib.util.spec_from_file_location('deployment_sqlite_backup',Path(__file__).with_name('sqlite_backup.py'))
	module=importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	result=[]
	for index,source in enumerate(validate_database_paths(config)):
		name=f'database-{index}.sqlite'
		path=backup/name
		checksum=module.online_backup(source,path)
		module.verify_backup(path,checksum)
		result.append({'source':str(source),'file':name,'sha256':checksum})
	return result


def installed_sources(config):
	result = {}
	for key in ('agent_path', 'executor_path'):
		path = Path(config[key])
		if not stat.S_ISREG(path.lstat().st_mode):
			raise ValueError(f'Live source must be a regular non-symlink file: {path}')
		result[key] = path.read_bytes()
	return result


def application_version(source):
	versions = set()
	for node in ast.walk(ast.parse(source.decode('utf-8'))):
		if isinstance(node, ast.Constant) and isinstance(node.value, str):
			try:
				value = json.loads(node.value)
			except ValueError:
				continue
			if isinstance(value, dict) and value.get('status') == 'ok' and re.fullmatch(r'\d+\.\d+(?:\.\d+)?', str(value.get('version', ''))):
				versions.add(value['version'])
	if len(versions) != 1:
		raise ValueError('Cannot identify exactly one installed /health version')
	return versions.pop()


def upgrade_route(manifest, current):
	if manifest.get('schema') != 1 or not isinstance(manifest.get('upgrades'), list):
		raise ValueError('Unsupported deployment manifest')
	latest = manifest.get('latest', '')
	# V2.38.1+: allow optional patch segment (N.M or N.M.P).
	if not re.fullmatch(r'\d+\.\d+(?:\.\d+)?', latest):
		raise ValueError('Invalid latest version')
	route, seen = [], set()
	while current != latest:
		if current in seen:
			raise ValueError('Cyclic upgrade route')
		seen.add(current)
		candidates = [row for row in manifest['upgrades'] if current in row.get('from', [])]
		if len(candidates) > 1:
			raise ValueError(f'Ambiguous upgrade route from {current}')
		if not candidates:
			raise ValueError(f'No supported upgrade route from {current} to {latest}; no downgrade or snapshot overwrite allowed')
		row = candidates[0]
		if not re.fullmatch(r'upgrades/upgrade-infraops-v\d+\.py', row.get('script', '')) or not re.fullmatch(r'\d+\.\d+(?:\.\d+)?', row.get('version', '')):
			raise ValueError('Invalid upgrade manifest entry')
		route.append(row)
		current = row['version']
	return route


def pending_path(config):
	return Path(config['state_path'] + '.pending')


def apply_lock_path(config):
	return Path(config['state_path'] + '.lock')


def apply_lock_owner_path(lock):
	return Path(lock) / 'owner.json'


def read_boot_id():
	path = Path('/proc/sys/kernel/random/boot_id')
	value = path.read_text(encoding='utf-8').strip()
	if not re.fullmatch(r'[0-9a-f-]{36}', value):
		raise RuntimeError('boot_id_unreadable')
	return value


def apply_lock_owner_alive(lock):
	"""True when lock directory is owned by a live same-boot process."""
	owner_path = apply_lock_owner_path(lock)
	if owner_path.is_symlink() or not owner_path.is_file():
		return False
	try:
		private_file(owner_path)
		owner = json.loads(owner_path.read_text(encoding='utf-8'))
	except (OSError, ValueError, json.JSONDecodeError, UnicodeError):
		# Untrusted/corrupt owner evidence is not proof of an active holder.
		return False
	if not isinstance(owner, dict) or owner.get('schema') != 1:
		return False
	if owner.get('boot_id') != read_boot_id():
		return False
	pid = owner.get('pid')
	if type(pid) is not int or pid <= 1:
		return False
	try:
		os.kill(pid, 0)
	except ProcessLookupError:
		return False
	except PermissionError:
		# PID exists but is not kill(0)-visible to this UID — treat as held.
		return True
	return True


def clear_stale_apply_lock(lock):
	"""Remove only proven-stale apply locks. Never delete an active owned lock."""
	lock = Path(lock)
	if not lock.exists():
		return False
	if lock.is_symlink() or not lock.is_dir():
		raise RuntimeError(f'Interrupted deployment requires manual reconciliation: untrusted apply lock {lock}')
	if apply_lock_owner_alive(lock):
		raise RuntimeError(f'Interrupted deployment requires manual reconciliation: apply lock held: {lock}')
	owner_path = apply_lock_owner_path(lock)
	if owner_path.exists() or owner_path.is_symlink():
		try:
			owner_path.unlink()
		except OSError as exc:
			raise RuntimeError(
				f'Interrupted deployment requires manual reconciliation: stale apply lock owner unreadable ({lock})'
			) from exc
	# Refuse to delete a non-empty lock with unexpected contents.
	leftover = [path.name for path in lock.iterdir()]
	if leftover:
		raise RuntimeError(
			f'Interrupted deployment requires manual reconciliation: non-empty apply lock {lock}: {leftover}'
		)
	lock.rmdir()
	sync_directory(lock.parent)
	return True


def install_diagnostic(
	*,
	transaction_id,
	phase,
	code,
	component,
	message,
	stopped=None,
	startup_attempted=None,
	rollback=None,
	pending=None,
	operator_action=None,
):
	"""Structured, secret-free operator diagnostic for install/finalize failures."""
	return {
		'schema': 1,
		'transaction_id': transaction_id,
		'phase': phase,
		'code': code,
		'component': component,
		'message': sanitize_subprocess_text(message, limit=500),
		'stopped': stopped,
		'startup_attempted': startup_attempted,
		'rollback': rollback,
		'pending': pending,
		'operator_action': operator_action,
	}


def clear_pending(config):
	marker = pending_path(config)
	marker.unlink()
	sync_directory(marker.parent)


def reconcile_interrupted_deploy(config):
	"""Safe auto-recovery for interrupted software installs.

	Auto-clears a pending marker only when live sources still match the
	pre-mutate ``original_hashes`` and candidate startup was never attempted.
	Any candidate write/start ambiguity fails closed for operator review.
	Never deletes an apply lock owned by a live same-boot process.
	"""
	marker = pending_path(config)
	lock = apply_lock_path(config)
	if not marker.exists() and not marker.is_symlink() and not lock.exists():
		return {'status': 'clean', 'pending': False, 'lock': False}
	if marker.is_symlink() or (lock.exists() and lock.is_symlink()):
		raise RuntimeError(f'Interrupted deployment requires manual reconciliation: untrusted marker/lock at {marker}')
	if not marker.exists():
		# Active ApplyLock always writes owner.json; never assume an empty dir is stale.
		if clear_stale_apply_lock(lock):
			return {'status': 'cleared_stale_lock', 'pending': False, 'lock': False}
		raise RuntimeError(f'Interrupted deployment requires manual reconciliation: apply lock held: {lock}')
	private_file(marker)
	payload = json.loads(marker.read_text(encoding='utf-8'))
	if not isinstance(payload, dict) or payload.get('schema') != 1:
		raise RuntimeError(f'Interrupted deployment requires manual reconciliation: invalid pending marker {marker}')
	if payload.get('candidate_start_attempted') is True:
		raise RuntimeError(
			f'Interrupted deployment requires manual reconciliation: candidate startup attempted ({marker})'
		)
	original = payload.get('original_hashes')
	if not isinstance(original, dict) or not original:
		raise RuntimeError(f'Interrupted deployment requires manual reconciliation: missing original hashes ({marker})')
	live = {key: digest(value) for key, value in installed_sources(config).items()}
	if live != original:
		raise RuntimeError(
			f'Interrupted deployment requires manual reconciliation: live sources drifted from pre-mutate hashes ({marker})'
		)
	# Temporary restart=no may have been applied after the pending marker was written.
	# Restore unless-stopped before clearing the marker so reboot auto-start returns and
	# the next deploy's steady-state observe_quiescence check can pass.
	try:
		restored = restore_docker_permanent_restart_policies(config)
	except Exception as exc:  # noqa: BLE001
		raise RuntimeError(
			'Interrupted deployment requires manual reconciliation: '
			f'failed to restore Docker restart policy {DOCKER_PERMANENT_RESTART_POLICY!r} '
			f'before clearing pending ({marker}): {type(exc).__name__}:{exc}'
		) from None
	clear_pending(config)
	if lock.exists() or lock.is_symlink():
		clear_stale_apply_lock(lock)
	return {
		'status': 'auto_recovered',
		'pending': False,
		'lock': False,
		'commit': payload.get('commit'),
		'backup': payload.get('backup'),
		'docker_restart_policies_restored': list(restored),
	}


def require_no_pending(config):
	# Safe auto-recovery first; ambiguous interruptions still fail closed.
	reconcile_interrupted_deploy(config)
	marker = pending_path(config)
	if marker.exists() or marker.is_symlink():
		raise RuntimeError(f'Interrupted deployment requires manual reconciliation: {marker}')


def make_plan(repo, config, ref):
	require_no_pending(config)
	commit = git(repo, 'rev-parse', '--verify', '--end-of-options', ref + '^{commit}').decode().strip()
	if not re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}', commit):
		raise ValueError('Invalid resolved Git commit')
	manifest = json.loads(git(repo, 'show', commit + ':deploy/manifest.json'))
	live = installed_sources(config)
	hashes = {key: digest(value) for key, value in live.items()}
	state_path = Path(config['state_path'])
	state = None
	if state_path.exists():
		private_file(state_path)
		state = json.loads(state_path.read_text(encoding='utf-8'))
		if hashes != state.get('hashes'):
			raise ValueError('Installed source drift detected; review manual changes before deploying')
		git(repo, 'merge-base', '--is-ancestor', state['commit'], commit)
		changed = git(repo, 'diff', '--name-only', state['commit'], commit).decode().splitlines()
	else:
		changed = git(repo, 'ls-tree', '-r', '--name-only', commit).decode().splitlines()
	current = application_version(live['agent_path'])
	route = upgrade_route(manifest, current)
	runtime_changes = [p for p in changed if p.startswith(('source/', 'upgrades/', 'ui/', 'resolver/'))]
	refresh = False
	if not route and (state is None or runtime_changes):
		allowed = manifest.get('refresh_paths', [])
		if state is not None and (not allowed or any(not any(p == prefix or p.startswith(prefix) for prefix in allowed) for p in runtime_changes)):
			raise ValueError('Runtime changes need a new upgrade version; historical snapshots/older patches are never copied over live sources')
		script = manifest.get('refresh', '')
		if not re.fullmatch(r'upgrades/upgrade-infraops-v\d+\.py', script):
			raise ValueError('No supported refresh route')
		route = [{'version': current, 'script': script}]
		refresh = True
	return {'commit': commit, 'previous_commit': state.get('commit') if state else None,
			'current': current, 'target': manifest['latest'], 'changed': changed,
			'route': route, 'refresh': refresh, 'hashes': hashes,
			'pending': state is None or state.get('commit') != commit}


def materialize(repo, commit, destination):
	archive = git(repo, 'archive', '--format=tar', commit)
	with tarfile.open(fileobj=io.BytesIO(archive)) as bundle:
		for member in bundle.getmembers():
			name = PurePosixPath(member.name)
			if name.is_absolute() or '..' in name.parts or not (member.isfile() or member.isdir()):
				raise ValueError('Git snapshot contains unsupported links or unsafe paths')
			path = destination.joinpath(*name.parts)
			if member.isdir():
				path.mkdir(parents=True, exist_ok=True, mode=0o700)
			else:
				path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
				with bundle.extractfile(member) as source, path.open('xb') as output:
					output.write(source.read())
				path.chmod(0o600)


def prepare(repo, config, plan, work):
	outer=Path(work).resolve()
	work=outer/'sandbox-work'
	work.mkdir(mode=0o700)
	snapshot = work / 'snapshot'
	snapshot.mkdir(mode=0o700)
	materialize(repo, plan['commit'], snapshot)
	# The private outer temp directory is mounted read-only. Files inside it
	# must be readable by the mapped non-root user.
	if os.geteuid()==0:
		work.chmod(0o711)
		for path in [snapshot,*snapshot.rglob('*')]:
			path.chmod(0o755 if path.is_dir() else 0o644)
	# Candidate code is executed only after the explicit commit confirmation.
	sandbox_candidate_run(work,snapshot,[sys.executable, '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-v'])
	live = installed_sources(config)
	agent, executor = work / 'app.py', work / 'executor.py'
	agent.write_bytes(live['agent_path'])
	executor.write_bytes(live['executor_path'])
	if os.geteuid()==0:
		for path in (agent,executor):
			os.chown(path,0,65534)
			path.chmod(0o640)
	for number, item in enumerate(plan['route']):
		output = work / 'candidate-output' / ('stage-' + str(number))
		script = item.get('script')
		version = item.get('version')
		argv = [sys.executable, '-B', str(snapshot / script), str(agent), str(executor), str(output)]
		try:
			sandbox_candidate_run(work, snapshot, argv)
		except subprocess.CalledProcessError as exc:
			raise UpgradeStageError(
				stage=number,
				version=str(version),
				script=str(script),
				exit_code=exc.returncode,
				stderr_text=sanitize_subprocess_text(exc.stderr),
				stdout_text=sanitize_subprocess_text(exc.stdout),
			) from None
		except FileNotFoundError as exc:
			raise UpgradeStageError(
				stage=number,
				version=str(version),
				script=str(script),
				exit_code=127,
				stderr_text=sanitize_subprocess_text(str(exc)),
			) from None
		agent, executor = output / 'app.py', output / 'executor.py'
		try:
			staged_version = application_version(read_candidate_output(work, agent))
		except Exception as exc:  # noqa: BLE001
			raise UpgradeStageError(
				stage=number,
				version=str(version),
				script=str(script),
				exit_code=1,
				stderr_text=sanitize_subprocess_text(f'unable to read staged agent: {type(exc).__name__}:{exc}'),
			) from None
		if staged_version != version:
			raise UpgradeStageError(
				stage=number,
				version=str(version),
				script=str(script),
				exit_code=1,
				stderr_text=sanitize_subprocess_text(
					f'Staged upgrade version differs from manifest: got={staged_version!r} expected={version!r}'
				),
			)
	sources = {'agent_path': read_candidate_output(work,agent), 'executor_path': read_candidate_output(work,executor)}
	for key, source in sources.items():
		compile(source, key, 'exec')
	return sources


def sync_directory(path):
	if os.name == 'posix':
		fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
		try:
			os.fsync(fd)
		finally:
			os.close(fd)


def atomic_write(path, data, metadata=None):
	path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
	if path.is_symlink():
		raise ValueError('Refusing to replace a symlink')
	fd, temporary = tempfile.mkstemp(prefix='.' + path.name + '.', dir=path.parent)
	try:
		with os.fdopen(fd, 'wb') as file:
			file.write(data)
			file.flush()
			if metadata and os.name == 'posix' and os.geteuid() == 0:
				os.fchown(file.fileno(), metadata.st_uid, metadata.st_gid)
			os.fchmod(file.fileno(), stat.S_IMODE(metadata.st_mode) if metadata else 0o600)
			os.fsync(file.fileno())
		os.replace(temporary, path)
		sync_directory(path.parent)
	finally:
		if os.path.exists(temporary):
			os.unlink(temporary)


class NoRedirect(urllib.request.HTTPRedirectHandler):
	def redirect_request(self, *args, **kwargs):
		return None


def check_health(config, version, attempts=30):
	opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
	for attempt in range(attempts):
		try:
			with opener.open(config['health_url'], timeout=2) as response:
				raw = response.read(4097)
				if len(raw) > 4096:
					raise ValueError('Health response too large')
				value = json.loads(raw)
			if isinstance(value, dict) and value.get('status') == 'ok' and value.get('version') == version:
				return
		except (OSError, ValueError):
			pass
		if attempt + 1 < attempts:
			time.sleep(2)
	raise RuntimeError(f'Health/version check failed for {version}')


def _systemd_main_pid(unit):
	raw = run(['/usr/bin/systemctl', 'show', '--property=MainPID,ActiveState', '--', unit], timeout=8).decode()
	fields = dict(line.split('=', 1) for line in raw.splitlines() if '=' in line)
	if fields.get('ActiveState') != 'active':
		raise RuntimeError('process_unit_not_active:' + unit)
	pid = int(fields.get('MainPID') or '0')
	if pid <= 0:
		raise RuntimeError('process_pid_unavailable:' + unit)
	return pid


def _docker_inspect_identity(container_id):
	"""Exact enrolled container: id, host PID, compose service/project, restart policy, mounts."""
	if not isinstance(container_id, str) or not CONTAINER_ID_RE.fullmatch(container_id):
		raise ValueError('docker_container_id_invalid')
	fmt = (
		'{{.Id}}|{{.State.Status}}|{{.State.Pid}}|{{.HostConfig.RestartPolicy.Name}}|'
		'{{index .Config.Labels "com.docker.compose.service"}}|'
		'{{index .Config.Labels "com.docker.compose.project"}}|'
		'{{json .Mounts}}'
	)
	raw = run(
		['/usr/bin/docker', 'inspect', '--type', 'container', '--format', fmt, '--', container_id],
		timeout=8,
	).decode().strip()
	parts = raw.split('|', 6)
	if len(parts) != 7 or parts[0] != container_id:
		raise RuntimeError('docker_identity_mismatch')
	mounts = json.loads(parts[6])
	if not isinstance(mounts, list):
		raise RuntimeError('docker_mounts_invalid')
	return {
		'container_id': parts[0],
		'status': parts[1],
		'pid': int(parts[2] or '0'),
		'restart_policy': parts[3],
		'compose_service': parts[4] or '',
		'compose_project': parts[5] or '',
		'mounts': [
			{k: row[k] for k in ('Type', 'Source', 'Destination', 'RW') if k in row}
			for row in mounts if isinstance(row, dict)
		],
	}


def docker_mount_fingerprint(mounts):
	rows = []
	for row in mounts or []:
		rows.append((
			str(row.get('Type') or ''),
			str(row.get('Source') or ''),
			str(row.get('Destination') or ''),
			bool(row.get('RW')),
		))
	return tuple(sorted(rows))


def enrolled_docker_container_ids(config):
	"""Exact Docker container IDs that own restart-policy transitions.

	Includes process_identity docker roles and every docker quiescence_target so
	observe_quiescence (steady-state unless-stopped / stopped temporary no) stays
	consistent with disable/restore. Dedupes identical IDs.
	"""
	ids = []
	seen = set()

	def add(cid):
		if isinstance(cid, str) and CONTAINER_ID_RE.fullmatch(cid) and cid not in seen:
			seen.add(cid)
			ids.append(cid)

	identity = config.get('process_identity') or {}
	if isinstance(identity, dict):
		for role in ('agent', 'executor'):
			row = identity.get(role)
			if isinstance(row, dict) and row.get('kind') == 'docker':
				add(row.get('container_id'))
	for row in config.get('quiescence_targets') or []:
		if isinstance(row, dict) and row.get('kind') == 'docker':
			add(row.get('id'))
	return ids


def docker_update_restart_policy(container_id, policy, *, run_cmd=None, inspect=None):
	"""Apply and verify a Docker HostConfig restart policy on one enrolled container."""
	if not isinstance(container_id, str) or not CONTAINER_ID_RE.fullmatch(container_id):
		raise ValueError(
			f'docker_container_id_invalid: need exact 64-hex enrolled id; got {container_id!r}'
		)
	if policy not in (DOCKER_PERMANENT_RESTART_POLICY, DOCKER_QUIESCENT_RESTART_POLICY):
		raise ValueError(
			f'docker_restart_policy_unsupported: {policy!r}; '
			f'allowed={DOCKER_PERMANENT_RESTART_POLICY!r}|{DOCKER_QUIESCENT_RESTART_POLICY!r}'
		)
	runner = run_cmd or run
	inspect_fn = inspect or _docker_inspect_identity
	try:
		runner(
			['/usr/bin/docker', 'update', f'--restart={policy}', '--', container_id],
			timeout=30,
		)
	except subprocess.CalledProcessError as exc:
		raise RuntimeError(
			f'docker_update_restart_failed: container={container_id[:12]} policy={policy} '
			f'exit={exc.returncode}'
		) from None
	observed = inspect_fn(container_id)
	if observed['restart_policy'] != policy:
		raise RuntimeError(
			f'docker_restart_policy_not_applied: container={container_id[:12]} '
			f'expected={policy!r} observed={observed["restart_policy"]!r}'
		)
	return observed


def disable_docker_restarts_for_quiescence(config, *, run_cmd=None, inspect=None):
	"""Temporarily set restart=no so stopped containers stay stopped during the deploy transaction."""
	inspect_fn = inspect or _docker_inspect_identity
	ids = enrolled_docker_container_ids(config)
	if not ids:
		return []
	updated = []
	for cid in ids:
		observed = inspect_fn(cid)
		if observed['restart_policy'] == DOCKER_QUIESCENT_RESTART_POLICY:
			updated.append(cid)
			continue
		if observed['restart_policy'] != DOCKER_PERMANENT_RESTART_POLICY:
			raise RuntimeError(
				'docker_restart_policy_unexpected_before_quiescence: '
				f'container={cid[:12]} observed={observed["restart_policy"]!r} '
				f'expected={DOCKER_PERMANENT_RESTART_POLICY!r}'
			)
		docker_update_restart_policy(
			cid, DOCKER_QUIESCENT_RESTART_POLICY, run_cmd=run_cmd, inspect=inspect_fn
		)
		updated.append(cid)
	return updated


def restore_docker_permanent_restart_policies(config, *, run_cmd=None, inspect=None):
	"""Restore unless-stopped after successful deploy, rollback start, or safe recovery start."""
	inspect_fn = inspect or _docker_inspect_identity
	ids = enrolled_docker_container_ids(config)
	restored = []
	for cid in ids:
		observed = inspect_fn(cid)
		if observed['restart_policy'] == DOCKER_PERMANENT_RESTART_POLICY:
			restored.append(cid)
			continue
		docker_update_restart_policy(
			cid, DOCKER_PERMANENT_RESTART_POLICY, run_cmd=run_cmd, inspect=inspect_fn
		)
		restored.append(cid)
	return restored


def _docker_host_pid(row):
	observed = _docker_inspect_identity(row['container_id'])
	if observed['restart_policy'] != DOCKER_PERMANENT_RESTART_POLICY:
		raise RuntimeError(
			'docker_restart_policy_unsafe: '
			f'container={row["container_id"][:12]} observed={observed["restart_policy"]!r} '
			f'expected={DOCKER_PERMANENT_RESTART_POLICY!r} '
			'(steady-state / post-restore production policy; temporary no is only valid while quiesced)'
		)
	if observed['compose_service'] != row['compose_service']:
		raise RuntimeError(
			f'docker_compose_service_mismatch: expected={row["compose_service"]!r} '
			f'observed={observed["compose_service"]!r} container={row["container_id"][:12]}'
		)
	if observed['compose_project'] != row.get('compose_project', 'infraops-ai'):
		raise RuntimeError(
			f'docker_compose_project_mismatch: expected={row.get("compose_project", "infraops-ai")!r} '
			f'observed={observed["compose_project"]!r} container={row["container_id"][:12]}'
		)
	if observed['status'] != 'running' or observed['pid'] <= 0:
		raise RuntimeError(
			f'docker_process_not_running: container={row["container_id"][:12]} '
			f'status={observed["status"]!r} pid={observed["pid"]}'
		)
	return observed['pid'], observed


def resolve_compose_container(compose_project, compose_service):
	"""Resolve the unique regular Compose container, excluding auxiliary/one-off jobs."""
	if not COMPOSE_PROJECT_RE.fullmatch(compose_project) or not COMPOSE_SERVICE_RE.fullmatch(compose_service):
		raise ValueError('compose_identity_invalid')
	raw = run(
		[
			'/usr/bin/docker', 'ps', '-aq',
			'--filter', f'label=com.docker.compose.project={compose_project}',
			'--filter', f'label=com.docker.compose.service={compose_service}',
			'--filter', 'label=com.docker.compose.oneoff=False',
		],
		timeout=8,
	).decode().strip()
	if not raw:
		raise RuntimeError('compose_container_missing')
	ids = []
	for line in raw.splitlines():
		token = line.strip()
		if not token:
			continue
		# docker ps -aq may return short ids; resolve to exact 64-hex.
		ident = run(
			['/usr/bin/docker', 'inspect', '--type', 'container', '--format', '{{.Id}}', '--', token],
			timeout=8,
		).decode().strip()
		if not CONTAINER_ID_RE.fullmatch(ident):
			raise RuntimeError('compose_container_id_invalid')
		ids.append(ident)
	unique = sorted(set(ids))
	if len(unique) != 1:
		raise RuntimeError('compose_container_ambiguous')
	return unique[0]


def rebind_docker_identities(config, *, previous_mounts=None, require_recreate=True, config_path=None):
	"""After compose recreate: re-enroll exact container ids and verify mounts/data preserved."""
	identity = validate_process_identity(config)
	changed = False
	for role, row in identity.items():
		if row.get('kind') != 'docker':
			continue
		old_id = row['container_id']
		new_id = resolve_compose_container(row['compose_project'], row['compose_service'])
		if require_recreate and new_id == old_id:
			raise RuntimeError('docker_container_not_recreated:' + role)
		observed = _docker_inspect_identity(new_id)
		if observed['compose_service'] != row['compose_service'] or observed['compose_project'] != row['compose_project']:
			raise RuntimeError(
				f'docker_rebind_label_mismatch:{role}: '
				f'expected service={row["compose_service"]!r} project={row["compose_project"]!r}; '
				f'observed service={observed["compose_service"]!r} project={observed["compose_project"]!r}'
			)
		# Compose recreate usually reapplies unless-stopped; recovery of a quiesced
		# container may still be restart=no — restore without manual compose edits.
		if observed['restart_policy'] != DOCKER_PERMANENT_RESTART_POLICY:
			docker_update_restart_policy(new_id, DOCKER_PERMANENT_RESTART_POLICY)
			observed = _docker_inspect_identity(new_id)
		if observed['restart_policy'] != DOCKER_PERMANENT_RESTART_POLICY:
			raise RuntimeError(
				f'docker_rebind_restart_policy_unsafe:{role}: '
				f'container={new_id[:12]} observed={observed["restart_policy"]!r} '
				f'expected={DOCKER_PERMANENT_RESTART_POLICY!r} '
				'(Compose recreate / restore must leave unless-stopped for reboot auto-start)'
			)
		if observed['status'] != 'running' or observed['pid'] <= 0:
			raise RuntimeError(
				f'docker_rebind_not_running:{role}: container={new_id[:12]} '
				f'status={observed["status"]!r} pid={observed["pid"]}'
			)
		if previous_mounts is not None and role in previous_mounts:
			if docker_mount_fingerprint(observed['mounts']) != previous_mounts[role]:
				raise RuntimeError('docker_mounts_changed:' + role)
		row['container_id'] = new_id
		changed = True
		# Keep quiescence enrollment in lockstep with process identity.
		targets = config.get('quiescence_targets') or []
		replaced = False
		for target in targets:
			if target.get('kind') == 'docker' and target.get('id') == old_id:
				target['id'] = new_id
				replaced = True
		if not replaced:
			targets.append({'kind': 'docker', 'id': new_id})
			config['quiescence_targets'] = targets
	if changed:
		validate_quiescence_targets(config)
		validate_process_identity(config)
		if config_path is not None:
			payload = {key: config[key] for key in EXAMPLE}
			atomic_write(Path(config_path), json.dumps(payload, indent=2).encode() + b'\n')
			private_file(Path(config_path))
	return config


def snapshot_docker_mounts(config):
	identity = validate_process_identity(config)
	result = {}
	for role, row in identity.items():
		if row.get('kind') != 'docker':
			continue
		observed = _docker_inspect_identity(row['container_id'])
		if observed['compose_service'] != row['compose_service']:
			raise RuntimeError('docker_compose_service_mismatch')
		result[role] = docker_mount_fingerprint(observed['mounts'])
	return result


def collect_process_specs(config, *, identity_reader=None):
	"""Build agent+executor process specs from enrolled systemd units and/or Docker Compose services."""
	spec = importlib.util.spec_from_file_location(
		'infraops_production_readiness',
		Path(__file__).resolve().with_name('production_readiness.py'),
	)
	mod = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(mod)
	reader = identity_reader or mod.read_process_identity
	identity = validate_process_identity(config)
	rows = []
	for role in ('agent', 'executor'):
		row = identity[role]
		artifact = config['agent_path' if role == 'agent' else 'executor_path']
		if row.get('kind') == 'systemd':
			pid = _systemd_main_pid(row['unit'])
			meta = {'kind': 'systemd', 'unit': row['unit']}
		elif row.get('kind') == 'docker':
			pid, observed = _docker_host_pid(row)
			meta = {
				'kind': 'docker',
				'container_id': row['container_id'],
				'compose_service': row['compose_service'],
				'compose_project': row['compose_project'],
				'host_pid': pid,
			}
		else:
			raise ValueError('process_identity_kind_unsupported')
		observed_proc = reader(pid)
		exact = observed_proc.get('cmdline_exact')
		if not isinstance(exact, (bytes, bytearray)):
			raise RuntimeError('process_cmdline_missing_artifact:' + role)
		if row.get('kind') == 'docker':
			# The enrolled container PID uses its own filesystem namespace.
			# Only accept the known Python script invocation and bind its bytes
			# to the trusted installed artifact; never accept basename alone.
			args = bytes(exact).rstrip(b'\x00').split(b'\x00')
			inside = '/app/' + Path(artifact).name
			if (len(args) != 2 or Path(os.fsdecode(args[0])).name not in ('python', 'python3', 'python3.12')
			    or args[1] not in (os.fsencode(inside), os.fsencode(Path(inside).name))):
				raise RuntimeError('docker_process_cmdline_invalid:' + role)
			proc = Path('/proc') / str(pid)
			if args[1] != os.fsencode(inside):
				if os.readlink(proc / 'cwd') != '/app':
					raise RuntimeError('docker_process_workdir_invalid:' + role)
			live_artifact = proc / 'root' / inside.lstrip('/')
			trusted = mod.verify_trusted_artifact_path(Path(artifact))
			expected = mod.file_sha256(trusted)
			if live_artifact.is_symlink() or not live_artifact.is_file() or mod.file_sha256(live_artifact) != expected:
				raise RuntimeError('docker_process_artifact_digest_mismatch:' + role)
			if _docker_host_pid(row)[0] != pid or reader(pid).get('cmdline_exact') != exact:
				raise RuntimeError('docker_process_identity_changed:' + role)
			meta.update({'namespace_artifact_path': str(live_artifact),
			             'namespace_artifact_sha256': expected})
		elif artifact.encode() not in bytes(exact).split(b'\x00'):
			raise RuntimeError('process_cmdline_missing_artifact:' + role)
		rows.append({
			'role': role,
			'pid': pid,
			'exe': observed_proc.get('exe'),
			'cmdline_exact': bytes(exact),
			'uid': observed_proc.get('uid'),
			**meta,
		})
	return rows


def check_production_readiness(config, version, commit, *, state_file=None, expected_hashes=None, process_specs=None):
	"""Require production_readiness GO after /health version match.

	Pending deploy markers remain until install() returns successfully, so this
	gate checks live health/ready/database + installed artifact digests + process
	identity (PR12-AUD-005) before success is persisted by the caller.
	"""
	spec = importlib.util.spec_from_file_location(
		'infraops_production_readiness',
		Path(__file__).resolve().with_name('production_readiness.py'),
	)
	mod = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(mod)
	parts = urllib.parse.urlsplit(config['health_url'])
	ready_url = urllib.parse.urlunsplit((parts.scheme, parts.netloc, '/ready', '', ''))
	databases = config.get('database_paths') or []
	database = databases[0] if databases else None
	# post_install: version required; commit optional but pinned when known.
	expected_commit = commit if isinstance(commit, str) and re.fullmatch(r'[0-9a-f]{40}', commit) else None
	artifact_paths = {
		'agent_path': config['agent_path'],
		'executor_path': config['executor_path'],
	}
	if process_specs is None:
		process_specs = collect_process_specs(config, identity_reader=mod.read_process_identity)
	report = mod.evaluate(
		health_url=config['health_url'],
		ready_url=ready_url,
		expected_version=version,
		expected_commit=expected_commit,
		database=database,
		state_path=str(state_file) if state_file is not None else None,
		scope='post_install',
		artifact_paths=artifact_paths,
		expected_artifact_hashes=expected_hashes,
		process_specs=process_specs,
		process_identity_reader=mod.read_process_identity,
	)
	if report.get('decision') != 'GO':
		raise RuntimeError('Production readiness NO_GO: ' + ','.join(report.get('failed') or ['unknown']))
	report['deploy_commit'] = commit
	return report


def lifecycle(config, key):
	for argv in config[key]:
		run(argv, cwd=config['command_cwd'],timeout=60)


def preflight_lifecycle(config):
	# Resolve executables without running any lifecycle command.
	cwd=Path(config['command_cwd'])
	if not cwd.is_dir():
		raise ValueError('Lifecycle working directory unavailable')
	for key in ('stop_commands','start_commands'):
		if not 1<=len(config[key])<=16:
			raise ValueError('Lifecycle command count outside limit')
		for argv in config[key]:
			if '/' in argv[0]:
				path=Path(argv[0])
				if not path.is_absolute():
					raise ValueError('Relative lifecycle executable not allowed')
				valid=path.is_file() and os.access(path,os.X_OK)
			else:
				valid=shutil.which(argv[0]) is not None
			if not valid:
				raise ValueError('Lifecycle executable unavailable')


def validate_quiescence_targets(config):
	targets=config.get('quiescence_targets')
	if not isinstance(targets,list) or not 1<=len(targets)<=32:
		raise ValueError('Explicit quiescence_targets required')
	seen=set()
	for row in targets:
		if not isinstance(row,dict) or set(row)!={'kind','id'} or not isinstance(row['id'],str):
			raise ValueError('Invalid quiescence target')
		kind,ident=row['kind'],row['id']
		if not ((kind=='docker' and re.fullmatch(r'[a-f0-9]{64}',ident)) or (kind=='systemd' and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.@-]{0,100}\.(?:service|timer|socket|path)',ident))):
			raise ValueError('Invalid quiescence identity')
		if (kind,ident) in seen:
			raise ValueError('Duplicate quiescence target')
		seen.add((kind,ident))
	return targets


def observe_quiescence(config,stopped=False):
	"""Check explicitly enrolled identities, not service names inferred from commands.

	Steady-state (stopped=False) requires permanent restart policy unless-stopped so the
	agent returns after NUC reboot. While quiesced (stopped=True) the deploy transaction
	must have temporarily set restart=no so Docker cannot race the stop.
	"""
	expected_policy = DOCKER_QUIESCENT_RESTART_POLICY if stopped else DOCKER_PERMANENT_RESTART_POLICY
	for row in validate_quiescence_targets(config):
		ident=row['id']
		if row['kind']=='docker':
			fmt='{{.Id}}|{{.State.Status}}|{{.State.Pid}}|{{.HostConfig.RestartPolicy.Name}}'
			raw=run(['/usr/bin/docker','inspect','--type','container','--format',fmt,'--',ident],timeout=8).decode().strip()
			parts=raw.split('|')
			if len(parts)!=4 or parts[0]!=ident:
				raise RuntimeError(
					f'Docker identity unsafe: enrolled={ident[:12]} inspect={raw!r}'
				)
			if parts[3] != expected_policy:
				raise RuntimeError(
					f'Docker restart policy unsafe: container={ident[:12]} '
					f'observed={parts[3]!r} expected={expected_policy!r} '
					f'(stopped={stopped}; permanent={DOCKER_PERMANENT_RESTART_POLICY!r}, '
					f'quiescent={DOCKER_QUIESCENT_RESTART_POLICY!r})'
				)
			if stopped and (parts[1]!='exited' or parts[2]!='0'):
				raise RuntimeError(
					f'Docker quiescence not verified: container={ident[:12]} '
					f'status={parts[1]!r} pid={parts[2]!r} (want exited/0)'
				)
		else:
			raw=run(['/usr/bin/systemctl','show','--property=Id,LoadState,ActiveState,SubState,MainPID,ControlPID','--',ident],timeout=8).decode()
			fields=dict(line.split('=',1) for line in raw.splitlines())
			if fields.get('Id')!=ident or fields.get('LoadState')!='loaded':
				raise RuntimeError(
					f'Systemd identity unavailable: unit={ident} '
					f'Id={fields.get("Id")!r} LoadState={fields.get("LoadState")!r}'
				)
			if stopped and (fields.get('ActiveState')!='inactive' or fields.get('SubState')!='dead' or fields.get('MainPID','0')!='0' or fields.get('ControlPID','0')!='0'):
				raise RuntimeError(
					f'Systemd quiescence not verified: unit={ident} '
					f'ActiveState={fields.get("ActiveState")!r} SubState={fields.get("SubState")!r} '
					f'MainPID={fields.get("MainPID")!r} ControlPID={fields.get("ControlPID")!r}'
				)


def database_preflight(config):
	# Read-only schema/quick_check; include WAL and journal bytes in estimates.
	result=[]
	for path in validate_database_paths(config):
		info=path.lstat()
		deadline=time.monotonic()+15
		with closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True,timeout=1)) as db:
			db.set_progress_handler(lambda:int(time.monotonic()>=deadline),1000)
			if db.execute('PRAGMA quick_check(1)').fetchall()!=[('ok',)]:
				raise ValueError('Database preflight integrity check failed')
			pages=db.execute('PRAGMA page_count').fetchone()[0]
			page_size=db.execute('PRAGMA page_size').fetchone()[0]
		current=path.lstat()
		if (current.st_dev,current.st_ino)!=(info.st_dev,info.st_ino):
			raise ValueError('Database identity changed during preflight')
		size=max(info.st_size,current.st_size,pages*page_size)
		for suffix in ('-wal','-journal','-shm'):
			try:
				sidecar=Path(str(path)+suffix).lstat()
			except FileNotFoundError:
				continue
			if not stat.S_ISREG(sidecar.st_mode) or sidecar.st_nlink!=1:
				raise ValueError('Untrusted SQLite sidecar')
			size+=sidecar.st_size
		result.append({'path':str(path),'estimated_bytes':size,'device':info.st_dev,'inode':info.st_ino})
	return result


def check_install_space(config, original, sources, previous_state, database_estimates=()):
	# Aggregate requirements for paths sharing a filesystem. Keep a small reserve
	# for state, manifests, filesystem metadata and rollback temporary files.
	needs = {}
	def account(path, size):
		parent = Path(path).parent
		while not parent.exists():
			parent = parent.parent
		device = parent.stat().st_dev
		entry = needs.setdefault(device, [parent, 1048576])
		entry[1] += size
	account(Path(config['backup_root']) / 'backup', sum(map(len, original.values())) + len(previous_state or b'') + sum(2*r['estimated_bytes'] for r in database_estimates))
	for key, data in original.items():
		account(config[key], max(len(data), len(sources[key])))
	account(config['state_path'], len(previous_state or b'') + 65536)
	for parent, required in needs.values():
		if shutil.disk_usage(parent).free < required:
			raise OSError(f'Insufficient free space before deployment: {parent}')


def apply_authorized_live_schema_migration(config, plan, *, production_config=None):
	"""Initialize empty legacy resolver_settings + V2.37 ledgers inside the install transaction.

	Runs only while services are stopped and after SQLite backups. Never clears an
	engaged emergency_stop. Idempotent when schema is already current. Physical
	infra writes remain unauthorized; this is software-install schema only.
	Empty settings initialize from the approved production profile (cloud_only + safe).
	"""
	try:
		import schema_migration_admission as admit
	except ImportError:
		from scripts import schema_migration_admission as admit

	current = plan.get('current')
	target = plan.get('target')
	if not isinstance(current, str) or not isinstance(target, str):
		raise ValueError('upgrade_versions_unavailable_for_schema_migration')
	if admit.parse_version(target) < admit.V237_LEDGER_SINCE:
		return []
	if admit.parse_version(current) >= admit.V237_LEDGER_SINCE:
		# Already on ≥2.37: ledgers must exist; still align settings to production profile
		# (cloud_only + safe) when emergency stop is clear so post-start verify cannot
		# fail with ai_mode_live_not_cloud_only after candidate start.
		results = []
		for path in validate_database_paths(config):
			snap = admit.inspect_database(path)
			if not snap['settings_ok'] or snap['missing_v237_ledgers']:
				raise RuntimeError(
					'live_schema_migration_blocked_on_v237: '
					f'path={path} settings_ok={snap["settings_ok"]} '
					f'missing_ledgers={snap["missing_v237_ledgers"]}'
				)
			before_stop = snap.get('emergency_stop') is True
			settings = admit.initialize_legacy_resolver_settings(
				path, production_config=production_config
			)
			after = admit.inspect_database(path)
			if before_stop and after.get('emergency_stop') is not True:
				raise RuntimeError('migration_cleared_emergency_stop:' + str(path))
			results.append({
				'path': str(path),
				'action': 'already_current',
				'settings': settings,
				'emergency_stop': after.get('emergency_stop'),
			})
		return results

	results = []
	for path in validate_database_paths(config):
		before = admit.inspect_database(path)
		if before['settings_ok'] and not before['missing_v237_ledgers']:
			# Schema current but profile may still need cloud_only alignment.
			before_stop = before.get('emergency_stop') is True
			settings = admit.initialize_legacy_resolver_settings(
				path, production_config=production_config
			)
			after = admit.inspect_database(path)
			if before_stop and after.get('emergency_stop') is not True:
				raise RuntimeError('migration_cleared_emergency_stop:' + str(path))
			results.append({
				'path': str(path),
				'action': 'already_current',
				'settings': settings,
				'emergency_stop': after.get('emergency_stop'),
			})
			continue
		applied = admit.apply_authorized_schema_migration(path, production_config=production_config)
		if before.get('emergency_stop') is True and applied['after'].get('emergency_stop') is not True:
			raise RuntimeError('migration_cleared_emergency_stop:' + str(path))
		results.append({
			'path': str(path),
			'action': 'migrated',
			'settings': applied['settings'],
			'created_ledgers': applied['ledgers']['created'],
			'emergency_stop': applied['after']['emergency_stop'],
		})
	return results


def bind_production_runtime_profile(config, *, production_config_path=None, commit=None, prepared_agent=None, backup=None):
	"""Bind production.config into agent EnvironmentFile + process env before start.

	Never writes OpenAI secret material. Never arms physical writes.
	software_install_only: INFRAOPS_ALLOW_PHYSICAL_WRITES forced to 0.
	Fails closed if EnvironmentFile cannot be written (services would not see bind).
	"""
	try:
		import production_runtime_profile as profile
	except ImportError:
		from scripts import production_runtime_profile as profile

	path = Path(production_config_path) if production_config_path else profile.resolve_production_config_path()
	cfg = profile.load_production_config(path)
	operating = str(cfg.get('operating_mode') or 'shadow')
	deploy_block = cfg.get('deploy') if isinstance(cfg.get('deploy'), dict) else {}
	agent_env = Path(deploy_block.get('agent_env_file') or '/etc/infraops/agent.env')
	runtime_bind = {}
	if prepared_agent is not None:
		runtime_bind = runtime_dependencies.configure_runtime(
			config, prepared_agent, commit, path, agent_env, backup, run=run, atomic_write=atomic_write
		)
	env_result = profile.ensure_agent_env_profile(
		agent_env_file=agent_env,
		production_config_path=path,
		operating_mode=operating,
	)
	if env_result.get('action') == 'skipped':
		raise RuntimeError(
			'agent_env_bind_skipped:' + str(env_result.get('reason') or 'unknown')
		)
	# Deploy process mirrors the bound EnvironmentFile for subsequent child tools.
	# Live verify still reads the EnvironmentFile + /ready, not only this process.
	os.environ['INFRAOPS_OPERATING_MODE'] = operating
	os.environ['INFRAOPS_PRODUCTION_CONFIG'] = str(path)
	os.environ['INFRAOPS_ALLOW_PHYSICAL_WRITES'] = '0'
	os.environ.setdefault('INFRAOPS_AI_LOCAL_PROVIDER', 'null')
	os.environ.setdefault('INFRAOPS_AI_CLOUD_PROVIDER', 'openai')
	# Drop local GPU endpoint if previously set — cloud_only install.
	if os.environ.get('INFRAOPS_LOCAL_AI_URL'):
		os.environ.pop('INFRAOPS_LOCAL_AI_URL', None)
	return {
		'production_config_path': str(path),
		'operating_mode': operating,
		'agent_env': env_result,
		'runtime_config_paths': list(runtime_bind.get('runtime_config_paths') or ()),
		'created_runtime_configs': list(runtime_bind.get('created_runtime_configs') or ()),
		'agent_env_file': str(agent_env),
		'physical_writes_authorized': False,
	}


def _fetch_ready_payload(config):
	"""Read live agent /ready JSON (running role), not deployer process state.

	SEC-16 F-01: full posture (stop/AI secret flags) requires administrator Bearer.
	Probe-only responses without auth lack those fields — fail closed for profile verify.
	"""
	parts = urllib.parse.urlsplit(config['health_url'])
	ready_url = urllib.parse.urlunsplit((parts.scheme, parts.netloc, '/ready', '', ''))
	opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
	headers = {}
	token = os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN') or ''
	if isinstance(token, str) and len(token) >= 32:
		headers['Authorization'] = 'Bearer ' + token
	request = urllib.request.Request(ready_url, headers=headers, method='GET')
	try:
		with opener.open(request, timeout=5) as response:
			raw = response.read(65537)
			status = response.status
	except urllib.error.HTTPError as exc:
		# Authorized /ready may still be 503 when not ready; body remains useful.
		raw = exc.read(65537)
		status = exc.code
		if status not in (200, 503):
			raise
	if len(raw) > 65536:
		raise ValueError('ready_response_too_large')
	payload = json.loads(raw)
	if not isinstance(payload, dict):
		raise ValueError('ready_payload_invalid')
	if payload.get('detail') == 'auth_required' or payload.get('probe') is True:
		raise ValueError('ready_detail_auth_required')
	return payload


def _docker_container_env(container_id):
	"""Return Config.Env map for an enrolled Docker agent container."""
	if not isinstance(container_id, str) or not CONTAINER_ID_RE.fullmatch(container_id):
		raise ValueError('docker_container_id_invalid')
	raw = run(
		[
			'/usr/bin/docker',
			'inspect',
			'--type',
			'container',
			'--format',
			'{{range .Config.Env}}{{println .}}{{end}}',
			'--',
			container_id,
		],
		timeout=8,
	).decode()
	env = {}
	for line in raw.splitlines():
		if '=' not in line:
			continue
		key, _, value = line.partition('=')
		env[key] = value
	return env


def _systemd_unit_env(unit):
	"""Best-effort Environment= / EnvironmentFile= effective keys from systemctl show."""
	raw = run(
		['/usr/bin/systemctl', 'show', '--property=Environment,EnvironmentFiles', '--', unit],
		timeout=8,
	).decode()
	fields = dict(line.split('=', 1) for line in raw.splitlines() if '=' in line)
	env = {}
	# Environment="KEY=value KEY2=value2" (space-separated assignments).
	blob = fields.get('Environment') or ''
	# systemctl may emit Environment=KEY=value KEY2=value without quotes in show.
	for part in blob.split():
		if '=' not in part:
			continue
		key, _, value = part.partition('=')
		env[key] = value
	files_raw = fields.get('EnvironmentFiles') or ''
	# Format: /path (ignore_errors=no) — extract absolute paths and merge.
	for token in files_raw.replace('(', ' ').replace(')', ' ').split():
		if token.startswith('/') and Path(token).is_file():
			try:
				import production_runtime_profile as profile
			except ImportError:
				from scripts import production_runtime_profile as profile
			env.update(profile.read_env_file(Path(token)))
	return env


def verify_production_runtime_profile(config, *, production_config_path=None):
	"""Fail closed when live running roles do not match authorized production profile.

	Uses EnvironmentFile on disk + live agent /ready + enrolled process env —
	not the deployer's process environment alone.
	"""
	try:
		import production_runtime_profile as profile
	except ImportError:
		from scripts import production_runtime_profile as profile

	cfg_path = Path(production_config_path) if production_config_path else profile.resolve_production_config_path()
	cfg = profile.load_production_config(cfg_path)
	deploy_block = cfg.get('deploy') if isinstance(cfg.get('deploy'), dict) else {}
	agent_env_path = Path(deploy_block.get('agent_env_file') or '/etc/infraops/agent.env')
	if not agent_env_path.is_file():
		raise RuntimeError('production_runtime_profile_mismatch:agent_env_missing')
	bound_env = profile.read_env_file(agent_env_path)
	# Verify against the bound EnvironmentFile (what services are configured to load).
	report = profile.verify_authorized_production_profile(
		production_config_path=cfg_path,
		database_paths=validate_database_paths(config),
		env=bound_env,
		require_settings=True,
	)
	failures = list(report.get('failures') or [])
	# Live agent /ready must echo the authorized safety posture.
	try:
		ready = _fetch_ready_payload(config)
	except Exception as exc:  # noqa: BLE001
		failures.append(f'ready_fetch:{type(exc).__name__}')
		ready = None
	if isinstance(ready, dict):
		# Host /run/secrets/openai need not exist for a Docker agent. Prove the
		# enrolled process sees its own mounted nonempty secret without reading it.
		agent_identity = validate_process_identity(config)['agent']
		if agent_identity['kind'] == 'docker':
			pid, _ = _docker_host_pid(agent_identity)
			secret = Path('/proc') / str(pid) / 'root/run/secrets/openai'
			if ready.get('openai_secret_present') is True and secret.is_file() and secret.stat().st_size > 0:
				failures = [f for f in failures if f != 'openai_secret_missing']
		safety = ready.get('safety') if isinstance(ready.get('safety'), dict) else {}
		effective = ready.get('effective_runtime') if isinstance(ready.get('effective_runtime'), dict) else {}
		if effective.get('cloud_only_ai_ready') is not True or safety.get('CLOUD_ONLY_AI_READY') is not True:
			failures.append('ready_cloud_ai_not_ready')
		if ready.get('shadow_mode_enforced') is not True and safety.get('SHADOW_MODE_ENFORCED') is not True:
			failures.append('ready_shadow_not_enforced')
		if ready.get('production_writes_authorized') is not False:
			failures.append('ready_physical_writes_authorized')
		if ready.get('physical_writes_blocked') is not True and safety.get('PHYSICAL_WRITES_BLOCKED') is not True:
			failures.append('ready_physical_writes_not_blocked')
		ai_mode = ready.get('ai_mode') or effective.get('ai_mode')
		if ai_mode not in (None, 'cloud_only') and ready.get('unified_stop_active') is not True:
			# Engaged stop may preserve pre-overlay ai_mode; clear-stop must be cloud_only.
			if ai_mode != 'cloud_only':
				failures.append('ready_ai_mode_not_cloud_only')
		if bound_env.get('INFRAOPS_OPERATING_MODE') == 'shadow':
			# Running agent must agree with bound file.
			live_mode = effective.get('operating_mode') or ready.get('operating_mode')
			if live_mode not in ('shadow', 'Monitoring Only', None):
				# operating_mode_name is Monitoring Only; raw may be shadow.
				if effective.get('operating_mode_name') != 'Monitoring Only' and ready.get('shadow_mode_enforced') is not True:
					failures.append('ready_operating_mode_mismatch')
	# Running roles: Docker agent must carry bound env in Config.Env; systemd
	# executor must be active and list the bound EnvironmentFile (file already verified).
	identity = validate_process_identity(config)
	role_env_failures = []
	expected_mode = bound_env.get('INFRAOPS_OPERATING_MODE')
	for role, row in identity.items():
		try:
			if row.get('kind') == 'docker':
				live_env = _docker_container_env(row['container_id'])
				if live_env.get('INFRAOPS_OPERATING_MODE') != expected_mode:
					role_env_failures.append(f'{role}_operating_mode_not_bound')
				if live_env.get('INFRAOPS_ALLOW_PHYSICAL_WRITES') != '0':
					role_env_failures.append(f'{role}_physical_write_block_not_bound')
				if live_env.get('INFRAOPS_AGENT_STOP_DATABASE') != '/data/history.db':
					role_env_failures.append(f'{role}_database_path_not_bound')
			elif row.get('kind') == 'systemd':
				pid = _systemd_main_pid(row['unit'])
				raw_env = (Path('/proc') / str(pid) / 'environ').read_bytes()
				live_env = {}
				for entry in raw_env.split(b'\x00'):
					key, sep, value = entry.partition(b'=')
					if sep and key in (b'INFRAOPS_OPERATING_MODE', b'INFRAOPS_ALLOW_PHYSICAL_WRITES',
					                   b'INFRAOPS_AGENT_STOP_DATABASE'):
						live_env[key.decode()] = value.decode()
				if Path(live_env.get('INFRAOPS_AGENT_STOP_DATABASE') or '') not in validate_database_paths(config):
					role_env_failures.append(f'{role}_database_path_not_bound')
				if live_env.get('INFRAOPS_ALLOW_PHYSICAL_WRITES') != '0':
					role_env_failures.append(f'{role}_physical_write_block_not_bound')
				# Prefer Environment= / parsed EnvironmentFiles; else require file path listed.
				if live_env.get('INFRAOPS_OPERATING_MODE') != expected_mode:
					role_env_failures.append(f'{role}_operating_mode_not_bound')
				if live_env.get('INFRAOPS_ALLOW_PHYSICAL_WRITES') in ('1', 'true', 'TRUE', 'yes'):
					role_env_failures.append(f'{role}_physical_writes_armed')
			else:
				role_env_failures.append(f'{role}_kind_unsupported')
		except Exception as exc:  # noqa: BLE001
			role_env_failures.append(f'{role}_env:{type(exc).__name__}')
	failures.extend(role_env_failures)
	status = 'PASS' if not failures else 'FAIL'
	report = {
		**report,
		'status': status,
		'failures': failures,
		'ready_verified': isinstance(ready, dict),
		'agent_env_file': str(agent_env_path),
		'acceptance': {
			**(report.get('acceptance') or {}),
			'SHADOW_MODE_ENFORCED': (
				status == 'PASS'
				and (report.get('acceptance') or {}).get('SHADOW_MODE_ENFORCED') is True
				and 'ready_shadow_not_enforced' not in failures
			),
			'PHYSICAL_WRITES_BLOCKED': (
				status == 'PASS'
				and 'ready_physical_writes_authorized' not in failures
				and 'ready_physical_writes_not_blocked' not in failures
			),
		},
	}
	if status != 'PASS':
		raise RuntimeError(
			'production_runtime_profile_mismatch:' + ','.join(failures or ['unknown'])
		)
	return report


def install(config, plan, sources, *, config_path=None, production_config_path=None, prepared_agent=None):
	require_no_pending(config)
	original = installed_sources(config)
	if {key: digest(value) for key, value in original.items()} != plan['hashes']:
		raise ValueError('Installed sources changed after preview; no changes made')
	metadata = {key: Path(config[key]).stat() for key in original}
	state_path = Path(config['state_path'])
	if state_path.exists() or state_path.is_symlink():
		private_file(state_path)
	previous_state = state_path.read_bytes() if state_path.exists() else None
	if set(sources) != set(original):
		raise ValueError('Candidate source set differs from installed source set')
	if not plan['route'] and sources != original:
		raise ValueError('Metadata-only deployment cannot change source hashes')
	if prepared_agent is not None and prepared_agent.agent_sha256 != digest(sources['agent_path']):
		raise runtime_dependencies.RuntimeDependencyError('prepared_agent_source_mismatch')
	estimates=[]
	ledgers=[]
	if plan['route']:
		preflight_lifecycle(config)
		observe_quiescence(config)
		estimates=database_preflight(config)
		ledgers=validate_executor_ledgers(config)
	check_install_space(config, original, sources, previous_state, estimates+ledgers)
	backup = Path(config['backup_root']) / (time.strftime('%Y%m%dT%H%M%SZ', time.gmtime()) + '-' + secrets.token_hex(4))
	backup.mkdir(mode=0o700, parents=True, exist_ok=False)
	sync_directory(backup.parent)
	sync_directory(backup.parent.parent)
	for key, data in original.items():
		atomic_write(backup / (key + '.bak'), data)
	if previous_state is not None:
		atomic_write(backup / 'state.json.bak', previous_state)
	manifest = {**plan, 'backup_hashes': {key + '.bak': digest(data) for key, data in original.items()}}
	if prepared_agent is not None:
		manifest['prepared_agent_image'] = {'id': prepared_agent.image_id, 'agent_sha256': prepared_agent.agent_sha256}
	if prepared_agent is not None and getattr(prepared_agent, 'runtime_kind', None) == 'package_native':
		import nuc_rollback
		manifest['previous_runtime'] = nuc_rollback.capture(config, prepared_agent, backup, config_path)
	if previous_state is not None:
		manifest['backup_hashes']['state.json.bak'] = digest(previous_state)
	atomic_write(backup / 'deployment.json', json.dumps(manifest, indent=2).encode())
	for name, expected in manifest['backup_hashes'].items():
		path = backup / name
		private_file(path)
		if digest(path.read_bytes()) != expected:
			raise ValueError(f'Rollback backup integrity check failed: {name}')
	# Publish a durable recovery marker before the first service or live-source change.
	# A process death leaves this marker intact; never replay an ambiguous deployment.
	atomic_write(pending_path(config), json.dumps({'schema': 1, 'commit': plan['commit'], 'backup': str(backup), 'original_hashes': plan['hashes'], 'candidate_hashes': {key: digest(data) for key, data in sources.items()}}, indent=2).encode())
	touched = False
	lifecycle_attempted = False
	stop_confirmed = False
	candidate_start_attempted = False
	docker_mounts = None
	docker_restarts_disabled = False
	runtime_bind = None
	try:
		if plan['route']:
			lifecycle_attempted = True
			# Capture bind mounts before stop/recreate so post-start identity can prove preservation.
			docker_mounts = snapshot_docker_mounts(config)
			# Temporarily disable Docker restart only for the quiescence window.
			disable_docker_restarts_for_quiescence(config)
			docker_restarts_disabled = True
			lifecycle(config, 'stop_commands')
			observe_quiescence(config,stopped=True)
			stop_confirmed = True
			stopped_estimates=database_preflight(config)
			if [(r['path'],r['device'],r['inode']) for r in stopped_estimates]!=[(r['path'],r['device'],r['inode']) for r in estimates]:
				raise ValueError('Database identity changed after preflight')
			check_install_space(config, original, sources, previous_state, stopped_estimates+validate_executor_ledgers(config))
			# Snapshot after service stop and before replacing any source.
			manifest['database_backups']=deployment_database_backup(config,backup)
			manifest['executor_ledger_backups']=backup_executor_ledgers(config,backup,ledgers)
			atomic_write(backup/'deployment.json',json.dumps(manifest,indent=2).encode())
			marker=json.loads(pending_path(config).read_text(encoding='utf-8'))
			marker['database_backups']=manifest['database_backups']
			marker['executor_ledger_backups']=manifest['executor_ledger_backups']
			atomic_write(pending_path(config),json.dumps(marker,indent=2).encode())
			# An unexpected restart invalidates the previously confirmed stop.
			stop_confirmed=False
			observe_quiescence(config,stopped=True)
			stop_confirmed=True
			# Authorized software-install schema migration (empty V2.33 settings + ledgers).
			prod_cfg = None
			if production_config_path is not None:
				try:
					import production_runtime_profile as _profile
				except ImportError:
					from scripts import production_runtime_profile as _profile
				prod_cfg = _profile.load_production_config(Path(production_config_path))
			schema_migration = apply_authorized_live_schema_migration(
				config, plan, production_config=prod_cfg
			)
			if schema_migration:
				manifest['schema_migration']=schema_migration
				atomic_write(backup/'deployment.json',json.dumps(manifest,indent=2).encode())
				marker=json.loads(pending_path(config).read_text(encoding='utf-8'))
				marker['schema_migration']=schema_migration
				atomic_write(pending_path(config),json.dumps(marker,indent=2).encode())
			touched = True
			candidate_hashes = {key: digest(data) for key, data in sources.items()}
			for key, data in sources.items():
				atomic_write(Path(config[key]), data, metadata[key])
			# Fail closed if live candidate digests drift after write.
			live = installed_sources(config)
			for key, expected in candidate_hashes.items():
				if digest(live[key]) != expected:
					raise ValueError(f'Candidate hash mismatch after write: {key}')
			# Bind production.config → EnvironmentFile + process env before any start.
			# Recovery workers must see shadow / cloud_only / physical_writes=0.
			runtime_bind = bind_production_runtime_profile(
				config, production_config_path=production_config_path, commit=plan['commit'],
				prepared_agent=prepared_agent, backup=backup,
			)
			manifest['production_runtime_bind'] = {
				'production_config_path': runtime_bind.get('production_config_path'),
				'operating_mode': runtime_bind.get('operating_mode'),
				'agent_env_action': (runtime_bind.get('agent_env') or {}).get('action'),
				'physical_writes_authorized': False,
				'runtime_config_paths': runtime_bind.get('runtime_config_paths') or [],
			}
			atomic_write(backup/'deployment.json',json.dumps(manifest,indent=2).encode())
			if 'previous_runtime' in manifest:
				manifest['previous_runtime']['runtime_hashes'] = [
					digest(path.read_bytes()) if path.is_file() else None
					for path in (backup / f'runtime-config-{i}.bak' for i in range(4))
				]
				atomic_write(backup/'deployment.json', json.dumps(manifest, indent=2).encode())
			# Persist the boundary before startup: the candidate may migrate the
			# database or dispatch an external operation even if startup fails.
			marker=json.loads(pending_path(config).read_text(encoding='utf-8'))
			marker['candidate_start_attempted']=True
			marker['candidate_hashes']=candidate_hashes
			marker['production_runtime_bind']=manifest['production_runtime_bind']
			if prepared_agent is not None:
				marker['prepared_agent_image'] = manifest['prepared_agent_image']
			atomic_write(pending_path(config),json.dumps(marker,indent=2).encode())
			candidate_start_attempted = True
			if prepared_agent is not None:
				if config_path is not None:
					atomic_write(Path(config_path), json.dumps({key: config[key] for key in EXAMPLE}, indent=2).encode()+b'\n')
				runtime_dependencies.start_prepared_agent(config, prepared_agent, run=run)
			else:
				lifecycle(config, 'start_commands')
			# Compose --force-recreate changes container IDs; re-enroll exact ids before readiness.
			rebind_docker_identities(
				config,
				previous_mounts=docker_mounts,
				require_recreate=bool(docker_mounts),
				config_path=config_path,
			)
			if prepared_agent is not None:
				runtime_dependencies.verify_started_image(
					config['process_identity']['agent']['container_id'], prepared_agent, run=run
				)
			# Compose recreate / start must leave unless-stopped for reboot auto-start.
			restore_docker_permanent_restart_policies(config)
			docker_restarts_disabled = False
		if not plan['route']:
			# Metadata-only path still binds env so verify sees authorized posture.
			runtime_bind = bind_production_runtime_profile(
				config, production_config_path=production_config_path, commit=plan['commit'],
				prepared_agent=prepared_agent, backup=backup,
			)
			manifest['production_runtime_bind'] = {
				'production_config_path': runtime_bind.get('production_config_path'),
				'operating_mode': runtime_bind.get('operating_mode'),
				'agent_env_action': (runtime_bind.get('agent_env') or {}).get('action'),
				'physical_writes_authorized': False,
				'runtime_config_paths': runtime_bind.get('runtime_config_paths') or [],
			}
			atomic_write(backup/'deployment.json',json.dumps(manifest,indent=2).encode())
		check_health(config, plan['target'])
		installed_hashes = {key: digest(value) for key, value in sources.items()}
		state = {'schema': 1, 'commit': plan['commit'], 'version': plan['target'], 'time': time.time(),
				 'hashes': installed_hashes, 'backup': str(backup)}
		atomic_write(state_path, json.dumps(state, indent=2).encode())
		# Persist state before readiness so deployed_commit + artifact digests are available.
		check_production_readiness(
			config,
			plan['target'],
			plan['commit'],
			state_file=state_path,
			expected_hashes=installed_hashes,
		)
		# Effective runtime must match authorized production profile or roll back.
		runtime_verify = verify_production_runtime_profile(
			config, production_config_path=production_config_path
		)
		manifest['production_runtime_verify'] = {
			'status': runtime_verify.get('status'),
			'acceptance': runtime_verify.get('acceptance'),
			'failures': runtime_verify.get('failures'),
		}
		atomic_write(backup/'deployment.json',json.dumps(manifest,indent=2).encode())
		if 'previous_runtime' in manifest:
			print('Retain rollback manifest SHA256:', digest((backup/'deployment.json').read_bytes()))
	except Exception as error:
		failures = []
		if lifecycle_attempted and not stop_confirmed:
			# A partially stopped stack is not a verified rollback. Keep the
			# pending marker and require manual reconciliation before restart.
			# Leave temporary restart=no in place so Docker cannot race recovery.
			failures.append('initial stop incomplete; service quiescence unknown')
		if touched:
			try:
				if not docker_restarts_disabled:
					disable_docker_restarts_for_quiescence(config)
					docker_restarts_disabled = True
				lifecycle(config, 'stop_commands')
				observe_quiescence(config,stopped=True)
			except Exception as failure:
				failures.append('stop: ' + type(failure).__name__ + ':' + str(failure))
			if candidate_start_attempted:
				# No proven backwards-compatible DB migration or external ledger
				# reconciliation exists. Preserve candidate sources and evidence;
				# never automatically start old code over possibly upgraded data.
				failures.append('candidate startup attempted; database compatibility and external operation reconciliation required')
			if not failures:
				for key, data in original.items():
					try:
						atomic_write(Path(config[key]), data, metadata[key])
					except Exception as failure:
						failures.append(key + ': ' + type(failure).__name__ + ':' + str(failure))
		# Safe path only: restore managed runtime configs mutated before candidate start
		# (covers metadata-only binds where sources were never rewritten).
		if (runtime_bind and runtime_bind.get('runtime_config_paths')
		    and not candidate_start_attempted and not failures):
			try:
				runtime_dependencies.restore_runtime_configs(
					backup, runtime_bind['runtime_config_paths'], run=run, atomic_write=atomic_write
				)
			except Exception as failure:
				failures.append('runtime_config: ' + type(failure).__name__ + ':' + str(failure))
		try:
			if lifecycle_attempted and not failures:
				lifecycle(config, 'start_commands')
				# Recovery start_commands may force-recreate Compose services; rebind
				# enrolled container IDs before declaring original stack restored.
				rebind_docker_identities(
					config,
					previous_mounts=docker_mounts,
					require_recreate=False,
					config_path=config_path,
				)
				restore_docker_permanent_restart_policies(config)
				docker_restarts_disabled = False
				check_health(config, plan['current'])
		except Exception as failure:
			failures.append('restart/health: ' + type(failure).__name__ + ':' + str(failure))
		try:
			if previous_state is not None:
				atomic_write(state_path, previous_state)
			elif state_path.exists():
				state_path.unlink()
				sync_directory(state_path.parent)
		except Exception as failure:
			failures.append('state: ' + type(failure).__name__ + ':' + str(failure))
		if not failures:
			try:
				clear_pending(config)
			except Exception as failure:
				failures.append('pending marker: ' + type(failure).__name__ + ':' + str(failure))
		detail = '; rollback incomplete: ' + '; '.join(failures) if failures else ('; original sources restored/restarted' if lifecycle_attempted else '; services untouched')
		if docker_restarts_disabled and failures:
			detail += (
				f'; docker restart still {DOCKER_QUIESCENT_RESTART_POLICY!r} until safe recovery '
				f'restores {DOCKER_PERMANENT_RESTART_POLICY!r}'
			)
		reason=type(error).__name__ if isinstance(error,subprocess.SubprocessError) else str(error)
		diagnostic = install_diagnostic(
			transaction_id=digest(str(backup).encode())[:16],
			phase='install',
			code=('runtime_dependency_failed' if isinstance(error, runtime_dependencies.RuntimeDependencyError)
			      else 'deployment_failed'),
			component='deploy.install',
			message=f'{reason}{detail}. Backup: {backup}',
			stopped=stop_confirmed,
			startup_attempted=candidate_start_attempted,
			rollback=('incomplete' if failures else ('restored' if lifecycle_attempted and touched else 'untouched')),
			pending=pending_path(config).exists(),
			operator_action=('manual_reconciliation_required' if failures or candidate_start_attempted
			                 else 'retry_after_fix'),
		)
		if isinstance(error, runtime_dependencies.RuntimeDependencyError):
			suffix = '_reconciliation_required' if failures else '_rolled_back'
			exc = runtime_dependencies.RuntimeDependencyError(error.stage + suffix)
			exc.diagnostic = diagnostic
			raise exc from None
		exc = RuntimeError(f'Deployment failed: {reason}{detail}. Backup: {backup}')
		exc.diagnostic = diagnostic
		raise exc from None
	clear_pending(config)
	return backup


def run_unified_preflight(
	*,
	repo,
	config_path,
	config,
	candidate,
	authorization=None,
	signers=None,
	production_config=None,
	discover=False,
):
	"""Single abort-before-mutate gate used by --preflight-only and --apply."""
	try:
		import production_preflight as preflight
	except ImportError:
		from scripts import production_preflight as preflight
	report = preflight.run_preflight(
		repo=Path(repo),
		candidate=candidate,
		deploy_config=Path(config_path) if config_path is not None else None,
		production_config=Path(production_config) if production_config is not None else None,
		authorization=Path(authorization) if authorization is not None else None,
		signers=Path(signers) if signers is not None else None,
		discover=bool(discover),
	)
	preflight.persist_preflight_report(config, report)
	return report


class ApplyLock:
	"""Crash-safe exclusive apply lock with boot-id + pid ownership.

	Uses mkdir for exclusivity and writes ``owner.json`` so reconcile never
	mistakes an active empty lock directory for a stale leftover.
	Leaves the pending marker alone.
	"""

	def __init__(self, config):
		self.path = apply_lock_path(config)
		self._held = False
		self.transaction_id = None

	def __enter__(self):
		self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
		try:
			self.path.mkdir(mode=0o700)
		except FileExistsError as exc:
			if apply_lock_owner_alive(self.path):
				raise RuntimeError(f'Concurrent or interrupted apply lock held: {self.path}') from exc
			# Stale lock from a dead/previous-boot owner — reclaim after proof.
			clear_stale_apply_lock(self.path)
			try:
				self.path.mkdir(mode=0o700)
			except FileExistsError as retry_exc:
				raise RuntimeError(f'Concurrent or interrupted apply lock held: {self.path}') from retry_exc
		self.transaction_id = secrets.token_hex(8)
		owner = {
			'schema': 1,
			'boot_id': read_boot_id(),
			'pid': os.getpid(),
			'time': time.time(),
			'transaction_id': self.transaction_id,
		}
		atomic_write(apply_lock_owner_path(self.path), json.dumps(owner, indent=2).encode())
		self._held = True
		return self

	def __exit__(self, exc_type, exc, tb):
		if self._held:
			owner_path = apply_lock_owner_path(self.path)
			try:
				if owner_path.exists() or owner_path.is_symlink():
					owner_path.unlink()
				self.path.rmdir()
			except OSError:
				# Fail closed: leave lock for operator if unexpected contents appear.
				pass
			self._held = False
		return False


def apply_authorized_plan(
	*,
	repo,
	config,
	config_path,
	plan,
	authorization,
	signers,
	production_config=None,
	discover=False,
	require_interactive_confirm=False,
):
	"""Shared manual/auto install path after signed exact-SHA authorization.

	Interactive SHA re-typing is redundant when release authorization already
	binds the exact candidate; optional --require-interactive-confirm restores it.
	"""
	if require_interactive_confirm and not sys.stdin.isatty():
		raise ValueError('Interactive confirm requested but no TTY')
	try:
		import deployment_gates
	except ImportError:
		from scripts import deployment_gates
	try:
		import production_preflight as preflight
	except ImportError:
		from scripts import production_preflight as preflight
	try:
		import auto_deploy
	except ImportError:
		from scripts import auto_deploy
	import release_authorization

	if not re.fullmatch(r'[0-9a-f]{40}', plan['commit']):
		raise ValueError('Apply requires a 40-character Git SHA1 candidate')
	if sys.platform != 'linux':
		raise ValueError('Apply requires Linux/NUC host')

	package_release = plan.get('target') == '2.38.1' and bool(plan.get('route'))
	if package_release:
		import nuc_install
		nuc_install.require_manual_release(config, plan, interactive=require_interactive_confirm and sys.stdin.isatty())
		if signed_git(repo, 'rev-parse', 'HEAD').decode().strip() != plan['commit'] or signed_git(
			repo, 'status', '--porcelain', '--untracked-files=no').strip():
			raise PermissionError('clean_signed_checkout_required')

	report = run_unified_preflight(
		repo=repo,
		config_path=config_path,
		config=config,
		candidate=plan['commit'],
		authorization=authorization,
		signers=signers,
		production_config=production_config,
		discover=discover,
	)
	# Host Python and container Python are separate runtimes. Bootstrap only after
	# exact signed software authorization and an explicit production freeze lift.
	checks = report.get('checks') or {}
	dependency_code = (checks.get('dependencies') or {}).get('code')
	if dependency_code in ('dependency_missing', 'bubblewrap_missing', 'bubblewrap_not_executable'):
		if package_release:
			raise PermissionError('provision_host_dependencies_before_release')
		if os.environ.get('INFRAOPS_ALLOW_PRODUCTION_DEPLOY') != '1':
			raise PermissionError('host_dependency_install_requires_freeze_lift')
		if any((checks.get(key) or {}).get('status') != 'PASS'
		       for key in ('host', 'release_checksums', 'authorization', 'signers')):
			raise PermissionError('host_dependency_install_prerequisites_failed')
		bootstrap_signers = deployment_gates.verify_signers_file(signers)
		auto_deploy.verify_signed_revision(repo, bootstrap_signers, plan['commit'])
		bootstrap_auth = release_authorization.verify_candidate_authorized(authorization, plan['commit'])
		if (bootstrap_auth.get('authorized') is not True
		    or bootstrap_auth.get('scope') != 'software_install_only'
		    or bootstrap_auth.get('physical_writes') is not False
		    or (bootstrap_auth.get('authorized_commit') or bootstrap_auth.get('candidate')) != plan['commit']):
			raise PermissionError('host_dependency_install_not_authorized')
		if (signed_git(repo, 'rev-parse', 'HEAD').decode().strip() != plan['commit']
		    or signed_git(repo, 'status', '--porcelain', '--untracked-files=no').strip()):
			raise PermissionError('host_dependency_install_requires_clean_candidate_checkout')
		installed = runtime_dependencies.ensure_host_dependencies(run=run)
		importlib.invalidate_caches()
		print('HOST DEPENDENCIES VERIFIED:', ','.join(installed) or 'already installed')
		report = run_unified_preflight(
			repo=repo, config_path=config_path, config=config, candidate=plan['commit'],
			authorization=authorization, signers=signers, production_config=production_config,
			discover=discover,
		)
	print(json.dumps({'unified_preflight': {'decision': report.get('decision'), 'actionable': report.get('actionable')}}, indent=2))
	preflight_token = preflight.admit_preflight_for_install(report)
	signers_path = deployment_gates.verify_signers_file(signers)
	auto_deploy.verify_signed_revision(repo, signers_path, plan['commit'])
	auth = release_authorization.verify_candidate_authorized(authorization, plan['commit'])
	gates = deployment_gates.evaluate_software_install_gates(
		signature_ok=True,
		authorization=auth,
		preflight_decision=preflight_token,
		readiness_decision=None,
	)
	if gates.get('decision') != 'PREFLIGHT_OK' or auth.get('authorized') is not True:
		raise PermissionError('release_authorization_required:' + str(auth.get('reason') or gates.get('failed')))
	if auth.get('scope') != 'software_install_only' or auth.get('physical_writes') is not False:
		raise PermissionError('release_scope_not_software_install')
	authorized_commit = auth.get('authorized_commit') or auth.get('candidate')
	if authorized_commit != plan['commit']:
		raise PermissionError('authorization_commit_mismatch')

	# Signed exact-SHA auth is the confirmation. Optional interactive re-type only.
	if require_interactive_confirm:
		if not sys.stdin.isatty():
			raise ValueError('Interactive confirm requested but no TTY')
		if input('Review/trust this Git code. Type DEPLOY ' + plan['commit'] + ': ') != 'DEPLOY ' + plan['commit']:
			raise ValueError('Not confirmed; no changes made')

	with ApplyLock(config):
		current = make_plan(repo, config, plan['commit'])
		if current != plan:
			raise ValueError('Deployment plan changed; preview again')
		report2 = run_unified_preflight(
			repo=repo,
			config_path=config_path,
			config=config,
			candidate=plan['commit'],
			authorization=authorization,
			signers=signers,
			production_config=production_config,
			discover=False,
		)
		preflight.admit_preflight_for_install(report2)
		with tempfile.TemporaryDirectory(prefix='infraops-deploy-') as temporary:
			sources = prepare(repo, config, plan, Path(temporary))
			prepared_agent = None
			if plan['route'] and config['process_identity']['agent']['kind'] == 'docker':
				lock = signed_git(repo, 'show', plan['commit'] + ':requirements-integrations.lock.txt')
				release = json.loads(signed_git(repo, 'show', plan['commit'] + ':deploy/release-checksums.json'))
				if digest(lock) != release.get('package_files', {}).get(
					'requirements-integrations.lock.txt', {}
				).get('sha256'):
					raise runtime_dependencies.RuntimeDependencyError('requirements_lock_digest_mismatch')
				if package_release:
					tree = signed_git(repo, 'rev-parse', plan['commit'] + '^{tree}').decode().strip()
					prepared_agent = nuc_install.prepare(config, plan, sources, tree=tree, run=run)
				else:
					prepared_agent = runtime_dependencies.prepare_agent(
						config, plan, sources, Path(temporary), lock, run=run
					)
				print('DOCKER RUNTIME DEPENDENCIES VERIFIED; candidate image prepared before service stop')
			backup = install(
				config,
				plan,
				sources,
				config_path=config_path,
				production_config_path=production_config,
				prepared_agent=prepared_agent,
			)
	print('DEPLOYED', plan['commit'], 'version', plan['target'], 'backup', backup)
	return {'commit': plan['commit'], 'version': plan['target'], 'backup': str(backup)}


def finalize_running_candidate(repo, config, *, authorization, signers, production_config, commit):
	"""Explicitly accept a recovered, already running candidate; never restart or replay.

	Only unchanged executor ledgers and exact backed-up candidate hashes qualify.
	All normal readiness/profile checks remain mandatory. No emergency stop clear.
	Idempotent when the pending marker is already cleared and live state matches.
	"""
	try:
		import auto_deploy
	except ImportError:
		from scripts import auto_deploy
	try:
		import release_authorization
	except ImportError:
		from scripts import release_authorization
	try:
		import deployment_gates
	except ImportError:
		from scripts import deployment_gates
	try:
		import release_artifacts
	except ImportError:
		from scripts import release_artifacts
	if os.environ.get('INFRAOPS_ALLOW_PRODUCTION_DEPLOY') != '1':
		raise PermissionError('finalization_requires_freeze_lift')
	if not re.fullmatch(r'[0-9a-f]{40}', commit or ''):
		raise ValueError('finalization_commit_invalid')
	signers_path = deployment_gates.verify_signers_file(signers)
	auto_deploy.verify_signed_revision(repo, signers_path, commit)
	head = signed_git(repo, 'rev-parse', 'HEAD').decode().strip()
	auto_deploy.verify_signed_revision(repo, signers_path, head)
	if signed_git(repo, 'status', '--porcelain', '--untracked-files=no').strip():
		raise PermissionError('finalization_requires_clean_checkout')
	signed_git(repo, 'merge-base', '--is-ancestor', commit, head)
	release = json.loads(signed_git(repo, 'show', head + ':deploy/release-checksums.json'))
	if release_artifacts.verify_against_disk(release, repo=Path(repo)):
		raise RuntimeError('finalization_verifier_checksum_mismatch')
	auth = release_authorization.verify_candidate_authorized(authorization, commit)
	if (auth.get('authorized') is not True or auth.get('scope') != 'software_install_only'
	    or auth.get('physical_writes') is not False
	    or (auth.get('authorized_commit') or auth.get('candidate')) != commit):
		raise PermissionError('finalization_not_authorized')
	with ApplyLock(config) as lock:
		tx = lock.transaction_id
		marker = pending_path(config)
		state_path = Path(config['state_path'])
		# Idempotent path: pending already cleared, live accepted state matches commit.
		if not marker.exists() and not marker.is_symlink():
			if state_path.is_symlink() or not state_path.is_file():
				raise ValueError('finalization_pending_candidate_mismatch')
			private_file(state_path)
			previous = json.loads(state_path.read_bytes())
			live = installed_sources(config)
			expected = {key: digest(value) for key, value in live.items()}
			if (previous.get('schema') != 1 or previous.get('commit') != commit
			    or previous.get('hashes') != expected):
				raise ValueError('finalization_pending_candidate_mismatch')
			version = application_version(live['agent_path'])
			observe_quiescence(config)
			check_health(config, version)
			database_preflight(config)
			ready = _fetch_ready_payload(config)
			if (ready.get('deployed_release') != commit or ready.get('ready') is not True
			    or ready.get('trusted_database') is not True or ready.get('shadow_mode_enforced') is not True
			    or ready.get('physical_writes_blocked') is not True or ready.get('production_writes_authorized') is not False
			    or ready.get('unified_stop_active') is not False
			    or any(type(ready.get(k)) is not int or ready[k] != 0 for k in
			           ('unresolved_claims', 'quarantined_claims', 'verifying_pending_claims'))):
				raise RuntimeError('finalization_live_readiness_mismatch')
			check_production_readiness(config, version, commit, expected_hashes=expected)
			profile = verify_production_runtime_profile(config, production_config_path=production_config)
			if profile.get('status') != 'PASS':
				raise RuntimeError('finalization_profile_failed')
			return {
				'status': 'already_finalized',
				'commit': commit,
				'version': version,
				'pending': False,
				'diagnostic': install_diagnostic(
					transaction_id=tx, phase='finalize', code='already_finalized',
					component='deploy.finalize_running_candidate',
					message='pending marker absent; live state already accepts candidate',
					stopped=False, startup_attempted=False, rollback=None, pending=False,
					operator_action='none',
				),
			}
		private_file(marker)
		raw = marker.read_bytes()
		payload = json.loads(raw)
		if (payload.get('schema') != 1 or payload.get('commit') != commit
		    or payload.get('candidate_start_attempted') is not True):
			raise ValueError('finalization_pending_candidate_mismatch')
		backup = Path(payload['backup'])
		if backup.resolve() != backup or backup.parent != Path(config['backup_root']).resolve():
			raise ValueError('finalization_backup_path_invalid')
		info = backup.lstat()
		if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
			raise ValueError('finalization_backup_untrusted')
		manifest_path = backup / 'deployment.json'
		private_file(manifest_path)
		manifest = json.loads(manifest_path.read_bytes())
		if manifest.get('commit') != commit or manifest.get('hashes') != payload.get('original_hashes'):
			raise ValueError('finalization_backup_manifest_mismatch')
		expected = payload.get('candidate_hashes')
		live = installed_sources(config)
		if expected != {key: digest(value) for key, value in live.items()}:
			raise ValueError('finalization_candidate_hash_mismatch')
		for key, expected_original in payload['original_hashes'].items():
			if key not in live:
				raise ValueError('finalization_original_key_invalid')
			path = backup / (key + '.bak')
			private_file(path)
			if digest(path.read_bytes()) != expected_original:
				raise ValueError('finalization_source_backup_mismatch')
		for field, required_paths in (
			('database_backups', set(map(str, validate_database_paths(config)))),
			('executor_ledger_backups', set(r['path'] for r in validate_executor_ledgers(config))),
		):
			records = payload.get(field)
			if not isinstance(records, list) or records != manifest.get(field):
				raise ValueError('finalization_backup_records_mismatch')
			if {r['source'] for r in records} != required_paths or len(records) != len(required_paths):
				raise ValueError('finalization_backup_coverage_mismatch')
			for row in records:
				if Path(row['file']).name != row['file']:
					raise ValueError('finalization_backup_filename_invalid')
				path = backup / row['file']
				private_file(path)
				if digest(path.read_bytes()) != row['sha256']:
					raise ValueError('finalization_backup_digest_mismatch')
				if field == 'executor_ledger_backups' and digest(Path(row['source']).read_bytes()) != row['sha256']:
					raise RuntimeError('finalization_executor_ledger_changed')
		version = application_version(live['agent_path'])
		release_manifest = json.loads(signed_git(repo, 'show', commit + ':deploy/manifest.json'))
		if version != release_manifest.get('latest') or version != manifest.get('target'):
			raise ValueError('finalization_version_mismatch')
		observe_quiescence(config)
		check_health(config, version)
		database_preflight(config)
		ready = _fetch_ready_payload(config)
		if (ready.get('deployed_release') != commit or ready.get('ready') is not True
		    or ready.get('trusted_database') is not True or ready.get('shadow_mode_enforced') is not True
		    or ready.get('physical_writes_blocked') is not True or ready.get('production_writes_authorized') is not False
		    or ready.get('unified_stop_active') is not False
		    or any(type(ready.get(k)) is not int or ready[k] != 0 for k in
		           ('unresolved_claims', 'quarantined_claims', 'verifying_pending_claims'))):
			raise RuntimeError('finalization_live_readiness_mismatch')
		check_production_readiness(config, version, commit, expected_hashes=expected)
		profile = verify_production_runtime_profile(config, production_config_path=production_config)
		if profile.get('status') != 'PASS':
			raise RuntimeError('finalization_profile_failed')
		# Recheck immutable transaction evidence before committing the recovered state.
		if marker.read_bytes() != raw or {k: digest(v) for k,v in installed_sources(config).items()} != expected:
			raise RuntimeError('finalization_evidence_changed')
		for row in payload['executor_ledger_backups']:
			if digest(Path(row['source']).read_bytes()) != row['sha256']:
				raise RuntimeError('finalization_executor_ledger_changed')
		private_file(state_path)
		previous = json.loads(state_path.read_bytes())
		if previous.get('hashes') not in (payload['original_hashes'], expected):
			raise RuntimeError('finalization_previous_state_mismatch')
		state = {'schema': 1, 'commit': commit, 'version': version, 'time': time.time(),
		         'hashes': expected, 'backup': str(backup)}
		manifest['manual_recovery_acceptance'] = {'status': 'PASS', 'verifier_commit': head,
		                                      'physical_writes_authorized': False, 'time': time.time()}
		atomic_write(backup / 'deployment.json', json.dumps(manifest, indent=2).encode())
		atomic_write(state_path, json.dumps(state, indent=2).encode())
		clear_pending(config)
		return {
			'status': 'finalized',
			'commit': commit,
			'version': version,
			'pending': False,
			'diagnostic': install_diagnostic(
				transaction_id=tx, phase='finalize', code='finalized',
				component='deploy.finalize_running_candidate',
				message='running candidate accepted; pending cleared',
				stopped=False, startup_attempted=False, rollback=None, pending=False,
				operator_action='none',
			),
		}


def main():
	parser = argparse.ArgumentParser(
		description=(
			'One-click software deploy entrypoint: unified preflight (auth, artifacts, '
			'host/deps/config, m610), signed apply, backup/quiesce/migrate/start/verify, '
			'pending-marker recovery, and concurrent apply lock. '
			'Operators should use deploy/install.sh which calls this module.'
		)
	)
	parser.add_argument('--repo', type=Path, default=Path(__file__).resolve().parents[1])
	parser.add_argument('--config', type=Path)
	parser.add_argument('--ref', default='HEAD', help='Committed local ref; use git fetch separately to update remote refs')
	parser.add_argument('--apply', action='store_true', help='Apply signed exact-SHA authorized install (unattended-capable)')
	parser.add_argument('--authorization', type=Path, help='Private release authorization bound to exact SHA (required for --apply)')
	parser.add_argument('--signers', type=Path, help='SSH allowedSignersFile (required for --apply)')
	parser.add_argument('--production-config', type=Path, help='Production operating config JSON (integrated preflight)')
	parser.add_argument('--discover', action='store_true', help='Include NUC discovery reminder in unified preflight')
	parser.add_argument(
		'--require-interactive-confirm',
		action='store_true',
		help='Optional: require typing DEPLOY <sha> even when exact-SHA authorization exists',
	)
	parser.add_argument('--preflight-only', action='store_true', help='Run unified production preflight and exit (no mutations)')
	parser.add_argument('--example-config', action='store_true')
	parser.add_argument('--finalize-running-candidate', action='store_true', help='Explicitly accept verified running pending candidate; no restart')
	args = parser.parse_args()
	if args.example_config:
		print(json.dumps(EXAMPLE, indent=2))
		return
	if args.config is None:
		parser.error('--config is required; generate a template with --example-config')
	config = load_config(args.config)
	if args.finalize_running_candidate:
		if args.apply or args.preflight_only or not args.authorization or not args.signers or not args.production_config:
			parser.error('finalization requires authorization, signers and production config; not --apply')
		print(json.dumps(finalize_running_candidate(args.repo, config, authorization=args.authorization, signers=args.signers, production_config=args.production_config, commit=args.ref), indent=2))
		return
	plan = make_plan(args.repo, config, args.ref)
	print(json.dumps(plan, indent=2))
	print('Lifecycle command counts:', json.dumps({key: len(config[key]) for key in ('stop_commands', 'start_commands')}))
	if args.preflight_only:
		candidate = plan['commit']
		if not re.fullmatch(r'[0-9a-f]{40}', candidate):
			raise ValueError('Preflight requires a 40-character Git SHA1 candidate')
		report = run_unified_preflight(
			repo=args.repo,
			config_path=args.config,
			config=config,
			candidate=candidate,
			authorization=args.authorization,
			signers=args.signers,
			production_config=args.production_config,
			discover=args.discover,
		)
		print(json.dumps(report, indent=2))
		# Diagnostics exit 0 for GO / freeze-held GO_SOFTWARE_ONLY without errors.
		raise SystemExit(0 if report.get('decision') in ('GO', 'GO_SOFTWARE_ONLY') and not report.get('errors') else 1)
	if not plan['pending']:
		print('Already deployed; no changes.')
		return
	if not args.apply:
		print('PREVIEW ONLY. No candidate code, service commands or deployment writes executed.')
		return
	if args.authorization is None or args.signers is None:
		parser.error('--apply requires --authorization and --signers')
	apply_authorized_plan(
		repo=args.repo,
		config=config,
		config_path=args.config,
		plan=plan,
		authorization=args.authorization,
		signers=args.signers,
		production_config=args.production_config,
		discover=args.discover,
		require_interactive_confirm=args.require_interactive_confirm,
	)


if __name__ == '__main__':
	try:
		main()
	except UpgradeStageError as error:
		# Stage diagnostics are pre-sanitized; still avoid dumping full child argv.
		print(
			'ERROR: deployment failed (UpgradeStageError): '
			f'stage={error.stage} version={error.version} script={error.script} '
			f'exit_code={error.exit_code} stderr={error.stderr_text!r}',
			file=sys.stderr,
		)
		raise SystemExit(1) from None
	except runtime_dependencies.RuntimeDependencyError as error:
		print('ERROR: ' + str(error), file=sys.stderr)
		diagnostic = getattr(error, 'diagnostic', None)
		if isinstance(diagnostic, dict):
			print(json.dumps({'install_diagnostic': diagnostic}, indent=2), file=sys.stderr)
		raise SystemExit(1) from None
	except (ValueError, RuntimeError, OSError, PermissionError, subprocess.SubprocessError) as error:
		# Child stderr and argv can contain credentials. Never forward them to journald.
		print('ERROR: deployment failed ('+type(error).__name__+'); inspect private deployment state and backups',file=sys.stderr)
		diagnostic = getattr(error, 'diagnostic', None)
		if isinstance(diagnostic, dict):
			print(json.dumps({'install_diagnostic': diagnostic}, indent=2), file=sys.stderr)
		raise SystemExit(1)
