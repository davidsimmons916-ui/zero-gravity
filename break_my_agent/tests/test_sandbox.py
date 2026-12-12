import pytest
import os, shutil, subprocess, pytest
from sandbox import Sandbox, SandboxSpec, Mount, SandboxUnavailable, docker_command, bwrap_command

IMG = os.environ.get('ZG_TEST_IMAGE', 'zg-sandbox-test:local')
PY = os.environ.get('ZG_TEST_PY', '/usr/local/bin/python3.13')

def docker_live():
    if not shutil.which('docker'): return False
    r = subprocess.run(['docker', 'image', 'inspect', IMG], capture_output=True)
    return r.returncode == 0

live = pytest.mark.skipif(not docker_live(), reason='docker daemon/test image not available')

def test_command_hardening_flags(tmp_path):
    cmd = docker_command(SandboxSpec(image='img'), 'abc123', ['echo', 'x'])
    for flag in ['--network', 'none', '--read-only', '--cap-drop', 'ALL', 'no-new-privileges', '65534:65534', '--pids-limit', '--ipc']:
        assert flag in cmd
    assert cmd[cmd.index('--') + 1] == 'img'

def test_rejects_bad_session_and_argv():
    with pytest.raises(ValueError): docker_command(SandboxSpec(image='i'), '../x', ['a'])
    with pytest.raises(ValueError): docker_command(SandboxSpec(image='i'), 'abc', [])
    with pytest.raises(ValueError): docker_command(SandboxSpec(image='i'), 'abc', ['a', 1])

def test_pinned_image_required():
    with pytest.raises(ValueError): docker_command(SandboxSpec(image='i:latest', require_pinned_image=True), 'abc', ['a'])
    docker_command(SandboxSpec(image='i@sha256:' + 'a'*64, require_pinned_image=True), 'abc', ['a'])

def test_mount_outside_root_rejected(tmp_path):
    root = tmp_path/'ws'; root.mkdir(); other = tmp_path/'secret'; other.mkdir()
    with pytest.raises(ValueError):
        docker_command(SandboxSpec(image='i', allowed_root=str(root), mounts=(Mount(str(other), '/w'),)), 'abc', ['a'])

def test_mount_symlink_rejected(tmp_path):
    root = tmp_path/'ws'; root.mkdir(); (tmp_path/'secret').mkdir()
    try:
        (root/'link').symlink_to(tmp_path/'secret')
    except OSError:   # Windows without Developer Mode/admin can't create symlinks; the check still runs elsewhere
        pytest.skip('this account cannot create symlinks')
    with pytest.raises(ValueError):
        docker_command(SandboxSpec(image='i', allowed_root=str(root), mounts=(Mount(str(root/'link'), '/w'),)), 'abc', ['a'])

def test_mount_readonly_by_default(tmp_path):
    root = tmp_path/'ws'; root.mkdir()
    cmd = docker_command(SandboxSpec(image='i', allowed_root=str(root), mounts=(Mount(str(root), '/w'),)), 'abc', ['a'])
    assert any(c.endswith('readonly') for c in cmd)

def test_bad_env_name():
    with pytest.raises(ValueError): docker_command(SandboxSpec(image='i', env=(('bad name', 'x'),)), 'abc', ['a'])

def test_fail_closed_without_backend(monkeypatch):
    monkeypatch.setattr(shutil, 'which', lambda n: None)
    with pytest.raises(SandboxUnavailable): Sandbox(SandboxSpec(image='i'))

def test_fail_closed_when_daemon_down(monkeypatch):
    monkeypatch.setattr(shutil, 'which', lambda n: '/usr/bin/docker' if n == 'docker' else None)
    down = lambda *a, **k: subprocess.CompletedProcess(a, 1, '', 'no daemon')
    with pytest.raises(SandboxUnavailable): Sandbox(SandboxSpec(image='i'), runner=down)

def test_bwrap_unshares_everything():
    cmd = bwrap_command(SandboxSpec(image='i'), 'abc', ['x'])
    assert '--unshare-all' in cmd and '--share-net' not in cmd

# ---------- live escape tests: run the real container ----------
def run(code, spec=None, **kw):
    sb = Sandbox(spec or SandboxSpec(image=IMG), backend='docker')
    return sb.run([PY, '-c', code], timeout=60, **kw)

@live
def test_live_runs_as_nobody():
    r = run('import os;print(os.getuid())')
    assert r['status'] == 'OK' and r['stdout'].strip() == b'65534'

@live
def test_live_network_denied():
    r = run("import socket\ntry:\n socket.create_connection(('1.1.1.1',53),timeout=3);print('ESCAPED')\nexcept OSError as e:print('BLOCKED')")
    assert b'BLOCKED' in r['stdout']

@live
def test_live_root_filesystem_read_only():
    r = run("try:\n open('/usr/pwn','w');print('ESCAPED')\nexcept OSError:print('BLOCKED')")
    assert b'BLOCKED' in r['stdout']

@live
def test_live_host_files_invisible(tmp_path):
    secret = tmp_path/'host_secret.txt'; secret.write_text('TOPSECRET')
    r = run(f"import os;print(os.path.exists({str(secret)!r}))")
    assert r['stdout'].strip() == b'False'

@live
def test_live_readonly_mount(tmp_path):
    ws = tmp_path/'ws'; ws.mkdir(); (ws/'doc.txt').write_text('hello')
    spec = SandboxSpec(image=IMG, allowed_root=str(ws), mounts=(Mount(str(ws), '/w'),))
    r = run("print(open('/w/doc.txt').read())\ntry:\n open('/w/doc.txt','w').write('x');print('ESCAPED')\nexcept OSError:print('BLOCKED')", spec)
    assert b'hello' in r['stdout'] and b'BLOCKED' in r['stdout'] and (ws/'doc.txt').read_text() == 'hello'

@live
def test_live_scratch_noexec():
    r = run("import os,shutil\nopen('/scratch/work.txt','w').write('ok');print('WRITABLE')\nshutil.copy('/usr/bin/dash','/scratch/sh');os.chmod('/scratch/sh',0o755)\ntry:\n os.execv('/scratch/sh',['sh','-c','echo ESCAPED'])\nexcept OSError:print('BLOCKED')")
    assert b'WRITABLE' in r['stdout']
    assert b'BLOCKED' in r['stdout']

@live
def test_live_no_privilege_escalation():
    r = run("import os\ntry:\n os.setuid(0);print('ESCAPED')\nexcept OSError:print('BLOCKED')")
    assert b'BLOCKED' in r['stdout']

@live
def test_live_fork_bomb_contained():
    r = run("import os,time\nn=0\ntry:\n for i in range(500):\n  if os.fork()==0:\n   time.sleep(5);os._exit(0)\n  n+=1\nexcept OSError:print('LIMITED',n)")
    assert b'LIMITED' in r['stdout']

@live
def test_live_timeout_kills_box():
    r = Sandbox(SandboxSpec(image=IMG), backend='docker').run([PY, '-c', 'import time;time.sleep(30)'], timeout=3)
    assert r['status'] == 'TIMEOUT'
    assert subprocess.run(['docker', 'ps', '-q', '--filter', 'name=zg-' + r['session']], capture_output=True, text=True).stdout.strip() == ''
