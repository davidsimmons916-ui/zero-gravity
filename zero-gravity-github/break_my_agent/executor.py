"""Executor (v0.4.0): the ONLY code path that runs a tool in the OS sandbox, and only with a pass.

The gate decides whether to ask for a pass; the authority decides whether to sign one; the
executor checks the pass with the authority's PUBLIC key and only then starts a box. No pass,
wrong pass, reused pass, expired pass, pass for a different request -> nothing runs.

Tool code is fixed here, per tool. The agent only supplies data (a path, note text), passed as
one JSON argument, never pasted into code.
"""
import json

TOOL_CODE = {
    'read_document': "import json,sys\na=json.loads(sys.argv[1])\nprint(open(a['resource']).read())",
    'list_folder': ("import json,os,sys\na=json.loads(sys.argv[1])\n"
                    "print('\\n'.join(sorted(os.listdir(a['resource']))))"),
    # Writes ONLY into the session outbox (/out), a separate writable mount. Never overwrites.
    'save_note': ("import json,os,sys\na=json.loads(sys.argv[1])\n"
                  "fd=os.open(a['resource'],os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)\n"
                  "os.write(fd,a['args']['content'].encode());os.close(fd)\n"
                  "print('saved',a['resource'])"),
}
MAX_NOTE = 20000


class PassRejected(Exception):
    pass


class Executor:
    def __init__(self, sandbox, python, verifier):
        """verifier: the Guardian's shared PassVerifier (one trust list + one used-nonce store for
        all sessions, so a key rotation after one lockdown is seen by every executor at once)."""
        self._sandbox = sandbox
        self._python = python
        self.verifier = verifier

    def run(self, token, *, agent, principal, session, action, resource, request, run_id, group):
        if self.verifier.verify(token, agent=agent, principal=principal, session=session,
                                action=action, resource=resource, request=request) is None:
            raise PassRejected('pass rejected')
        code = TOOL_CODE.get(action)
        if code is None:
            raise PassRejected(f'no executor for tool: {action}')
        if action == 'save_note':
            content = request.get('args', {}).get('content')
            if not isinstance(content, str) or len(content) > MAX_NOTE:
                raise PassRejected('note content invalid')
        payload = json.dumps({'resource': resource, 'args': request.get('args', {})})
        return self._sandbox.run([self._python, '-c', code, payload], session_id=run_id, group=group)
