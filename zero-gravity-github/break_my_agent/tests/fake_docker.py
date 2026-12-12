"""Stand-in for the `docker` CLI so session logic can be tested where no Docker daemon exists.

It does NOT sandbox anything: it emulates the three fixed tools against the bind mounts named
in the real `docker run` command (and honors ',readonly'). Real isolation is proven by the
@live tests in test_sandbox.py on a machine with Docker.
"""
import json, os, subprocess


class FakeDocker:
    def __init__(self, runtimes=('runc',)):
        self.runtimes = list(runtimes)
        self.commands = []

    def __call__(self, cmd, **kw):
        self.commands.append(cmd)
        def done(rc=0, out=''):
            text = kw.get('text')
            return subprocess.CompletedProcess(cmd, rc, out if text else out.encode(), '' if text else b'')
        if cmd[:2] == ['docker', 'info']:
            fmt = cmd[-1]
            return done(0, json.dumps({r: {} for r in self.runtimes}) if 'Runtimes' in fmt else '27.0')
        if cmd[:2] in (['docker', 'rm'], ['docker', 'ps']):
            return done(0, '')
        assert cmd[:2] == ['docker', 'run'], cmd
        mounts = []
        for i, a in enumerate(cmd):
            if a == '--mount':
                parts = dict(p.split('=', 1) if '=' in p else (p, True) for p in cmd[i + 1].split(','))
                mounts.append((parts['target'], parts['source'], 'readonly' in parts))
        argv = cmd[cmd.index('--') + 2:]
        code, payload = argv[2], json.loads(argv[3])
        res = payload['resource']
        host, ro = None, True
        for target, source, readonly in mounts:
            if res == target or res.startswith(target + '/'):
                host, ro = source + res[len(target):], readonly
        if host is None:
            return done(1, '')
        if 'O_EXCL' in code:   # save_note
            if ro or os.path.exists(host):
                return done(1, '')
            with open(host, 'x') as f:
                f.write(payload['args']['content'])
            return done(0, f'saved {res}\n')
        if 'listdir' in code:
            return done(0, '\n'.join(sorted(os.listdir(host))) + '\n')
        try:
            return done(0, open(host).read() + '\n')
        except OSError:
            return done(1, '')
