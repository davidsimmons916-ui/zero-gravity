"""OS-enforced sandbox for agent work (closes FAILURE_REGISTER P0 'backend bypasses gateway'
and 'untrusted decoy escape'; Build Plan phase P2).

Recommended path (Option B): every agent session runs in its own container that the
OPERATING SYSTEM confines, so the agent cannot reach host files, the network, or other
processes even if it ignores every rule in Zero Gravity's code. Docker Desktop runs the
same container on Windows 11 through WSL2, so one design covers Windows and Linux.

Hardening applied to every session:
  --network none                 no outbound or inbound traffic (blocks egress abuse)
  --read-only + tmpfs /scratch   root filesystem cannot be changed; scratch is noexec
  --cap-drop ALL                 no Linux capabilities
  --security-opt no-new-privileges, default seccomp profile kept
  --user 65534:65534             runs as 'nobody', never root
  --pids-limit / --memory / --cpus   no fork bombs or resource exhaustion
  workspace mounts are read-only unless a mount is explicitly writable
  optional runtime='runsc' (gVisor) adds a user-space kernel between agent and host

Fallback: bubblewrap (Linux) with all namespaces unshared. No backend -> SandboxUnavailable
(fail closed: Zero Gravity must refuse to run the agent rather than run it unconfined).
"""
import json, os, posixpath, re, shutil, subprocess, uuid
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath


class SandboxUnavailable(RuntimeError):
    pass


SAFE_ID = re.compile(r'^[a-z0-9][a-z0-9_-]{2,40}$')


@dataclass(frozen=True)
class Mount:
    source: str
    target: str
    writable: bool = False


@dataclass(frozen=True)
class SandboxSpec:
    image: str
    mounts: tuple = ()
    allowed_root: str = ''           # every mount source must live under this folder
    memory: str = '256m'
    cpus: str = '0.5'
    pids: int = 64
    scratch_mb: int = 64
    runtime: str = ''                # '' = runc default, 'runsc' = gVisor
    require_pinned_image: bool = False
    env: tuple = field(default=())   # (('KEY','value'), ...) - never pass real secrets


def _check_mount(m, allowed_root):
    src = Path(m.source)                       # host path: Windows (C:\\...) or Linux
    target = PurePosixPath(m.target)           # path INSIDE the Linux box, on every host (v2.6.4)
    if not src.is_absolute() or not target.is_absolute() or posixpath.normpath(m.target) != m.target:
        raise ValueError('mount paths must be absolute (and the box path normalized)')
    # Reject symlinks and Windows junctions anywhere in the path: classic escape route.
    probe = src
    while True:
        if probe.is_symlink() or (hasattr(probe, 'is_junction') and probe.is_junction()):
            raise ValueError(f'symlink or junction in mount path: {probe}')
        if probe.parent == probe:
            break
        probe = probe.parent
    real = src.resolve(strict=True)
    root = Path(allowed_root).resolve(strict=True) if allowed_root else None
    if root is None or (real != root and root not in real.parents):
        raise ValueError(f'mount source outside allowed root: {real}')
    if ',' in str(real) or ',' in m.target:
        raise ValueError('comma not allowed in mount paths')
    return real


def _check_limits(spec):
    """v2.7.1: these settings are pasted into option strings (scratch_mb into the scratch mount's options,
    where a stray ',exec' would undo 'noexec'). They come from the operator, not the agent, but a setting
    that can change what a flag means is refused all the same."""
    if type(spec.pids) is not int or not 1 <= spec.pids <= 4096:
        raise ValueError('pids must be a whole number, 1 to 4096')
    if type(spec.scratch_mb) is not int or not 1 <= spec.scratch_mb <= 65536:
        raise ValueError('scratch_mb must be a whole number of megabytes')
    if not isinstance(spec.memory, str) or not re.fullmatch(r'[1-9][0-9]{0,6}[kmg]', spec.memory):
        raise ValueError("memory must look like '256m'")
    if not isinstance(spec.cpus, str) or not re.fullmatch(r'[0-9]{1,3}(\.[0-9]{1,3})?', spec.cpus):
        raise ValueError("cpus must look like '0.5'")
    if not isinstance(spec.runtime, str) or (spec.runtime and not re.fullmatch(r'[a-z0-9][a-z0-9_.-]{0,31}', spec.runtime)):
        raise ValueError('runtime must be a plain name')


def docker_command(spec, session_id, argv, group=''):
    if not SAFE_ID.match(session_id):
        raise ValueError('invalid session id')
    _check_limits(spec)
    if not argv or any(not isinstance(a, str) for a in argv):
        raise ValueError('argv must be a non-empty list of strings')
    if spec.require_pinned_image and '@sha256:' not in spec.image:
        raise ValueError('image must be pinned by digest')
    cmd = ['docker', 'run', '--rm', '--name', f'zg-{session_id}',
           '--label', 'zero-gravity.session=' + session_id,
           '--label', 'zero-gravity.group=' + (group if SAFE_ID.match(group or '') else session_id),
           '--network', 'none', '--read-only', '--cap-drop', 'ALL',
           '--security-opt', 'no-new-privileges',
           '--user', '65534:65534', '--pids-limit', str(spec.pids),
           '--memory', spec.memory, '--memory-swap', spec.memory, '--cpus', spec.cpus,
           '--ipc', 'none',
           '--tmpfs', f'/scratch:rw,noexec,nosuid,nodev,size={spec.scratch_mb}m,uid=65534,gid=65534,mode=0700',
           '--workdir', '/scratch']
    if spec.runtime:
        cmd += ['--runtime', spec.runtime]
    for k, v in spec.env:
        if not re.match(r'^[A-Z][A-Z0-9_]{0,63}$', k):
            raise ValueError('invalid env name')
        cmd += ['--env', f'{k}={v}']
    for m in spec.mounts:
        real = _check_mount(m, spec.allowed_root)
        opt = '' if m.writable else ',readonly'
        cmd += ['--mount', f'type=bind,source={real},target={m.target}{opt}']
    return cmd + ['--', spec.image] + list(argv)


def bwrap_command(spec, session_id, argv, group=''):
    if not SAFE_ID.match(session_id):
        raise ValueError('invalid session id')
    cmd = ['bwrap', '--unshare-all', '--die-with-parent', '--new-session', '--cap-drop', 'ALL',
           '--ro-bind', '/usr', '/usr', '--symlink', 'usr/lib', '/lib', '--symlink', 'usr/lib64', '/lib64',
           '--symlink', 'usr/bin', '/bin', '--proc', '/proc', '--dev', '/dev',
           '--tmpfs', '/scratch', '--chdir', '/scratch']
    for m in spec.mounts:
        real = str(_check_mount(m, spec.allowed_root))
        cmd += ['--bind' if m.writable else '--ro-bind', real, m.target]
    return cmd + ['--'] + list(argv)


class Sandbox:
    def __init__(self, spec, backend=None, runner=subprocess.run):
        self.spec = spec
        self.run_process = runner
        self.backend = backend or self.preflight()
        if spec.runtime:
            self.check_runtime(spec.runtime)

    def check_runtime(self, runtime):
        """A requested runtime (e.g. gVisor 'runsc') must really exist, or we refuse (fail closed)."""
        if self.backend != 'docker':
            raise SandboxUnavailable(f'runtime {runtime!r} needs the docker backend')
        out = self.run_process(['docker', 'info', '--format', '{{json .Runtimes}}'],
                               capture_output=True, text=True, timeout=15)
        try:
            names = set(json.loads(out.stdout or '{}')) if out.returncode == 0 else set()
        except ValueError:
            names = set()
        if runtime not in names:
            raise SandboxUnavailable(f'runtime {runtime!r} not installed in docker; refusing to run')

    def preflight(self):
        """Pick a real OS boundary or refuse. Never falls back to 'no sandbox'."""
        if shutil.which('docker'):
            ok = self.run_process(['docker', 'info', '--format', '{{.ServerVersion}}'],
                                  capture_output=True, text=True, timeout=15)
            if ok.returncode == 0:
                return 'docker'
        if shutil.which('bwrap'):
            return 'bwrap'
        raise SandboxUnavailable('no OS sandbox available; refusing to run agent unconfined')

    def command(self, session_id, argv, group=''):
        build = docker_command if self.backend == 'docker' else bwrap_command
        return build(self.spec, session_id, argv, group)

    def run(self, argv, session_id=None, timeout=30, max_output=65536, group=''):
        session_id = session_id or 's' + uuid.uuid4().hex[:16]
        try:
            proc = self.run_process(self.command(session_id, argv, group), capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            self.destroy(session_id)
            return {'session': session_id, 'status': 'TIMEOUT', 'code': None, 'stdout': b'', 'stderr': b''}
        return {'session': session_id, 'status': 'OK' if proc.returncode == 0 else 'FAILED',
                'code': proc.returncode, 'stdout': proc.stdout[:max_output], 'stderr': proc.stderr[:max_output]}

    def destroy(self, session_id):
        """Kill and remove a session's boxes immediately (used by responder lockdown).
        Removes the box named for this id and every box labelled with this id as its group."""
        if self.backend == 'docker' and SAFE_ID.match(session_id):
            self.run_process(['docker', 'rm', '-f', f'zg-{session_id}'], capture_output=True, timeout=15)
            found = self.run_process(['docker', 'ps', '-aq', '--filter', f'label=zero-gravity.group={session_id}'],
                                     capture_output=True, text=True, timeout=15)
            ids = (found.stdout or '').split() if found.returncode == 0 else []
            if ids:
                self.run_process(['docker', 'rm', '-f'] + ids, capture_output=True, timeout=15)
        return True
