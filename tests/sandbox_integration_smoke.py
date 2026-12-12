"""Mandatory real namespace smoke test, deliberately separate from mocked unit tests."""
import importlib.util
import os
from pathlib import Path
import tempfile
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("deploy",ROOT/"scripts/deploy.py")
deploy=importlib.util.module_from_spec(spec)
spec.loader.exec_module(deploy)
with tempfile.TemporaryDirectory() as d:
    outer=Path(d)
    secret=outer/"host-secret"
    secret.write_text("not visible")
    work=outer/"work"
    work.mkdir(mode=0o711)
    script=work/"probe.py"
    script.write_text("""
import os
from pathlib import Path
assert os.geteuid()==65534
assert os.environ.get('INFRAOPS_DEPLOYMENT_SANDBOX')=='1', os.environ
assert not Path('/var/run/docker.sock').exists()
assert not Path('/root').exists()
assert not Path(os.environ['HOST_SENTINEL']).exists() if 'HOST_SENTINEL' in os.environ else True
assert 'HOST_SENTINEL' not in os.environ
assert not Path('/sys/class/net').exists() or set(os.listdir('/sys/class/net')) <= {'lo'}
try:
    Path('/work/probe.py').write_text('changed')
except OSError:
    pass
else:
    raise AssertionError('input writable')
Path('/work/candidate-output/proof').write_text('ok')
""")
    script.chmod(0o644)
    os.environ["HOST_SENTINEL"]=str(secret)
    try:
        deploy.sandbox_candidate_run(work,work,["/usr/bin/python3",str(script)])
    except __import__("subprocess").CalledProcessError as exc:
        # Synthetic fixture only: expose the actual namespace failure to CI.
        print(exc.stderr.decode("utf-8",errors="replace")[:2000])
        raise
    assert deploy.read_candidate_output(work,work/"candidate-output"/"proof")==b"ok"
print("Real sandbox smoke passed")
