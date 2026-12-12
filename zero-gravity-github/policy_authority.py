"""Local independent policy authority. Run under a distinct OS service UID in deployment.

The gateway supplies signed identity token and operation request, NEVER an approval key.
Authority verifies signed policy and identity independently and issues a process-bound ticket.
"""
import json
import os
import zg_platform
import time
from pathlib import Path
from fortress import Gateway, canonical
from trusted_signer import issue_approval
from service_identity import process_start_ticks, call_service, valid_identity
from bridge import ACTION, RESOURCE

MAX_MESSAGE = 8192

class PolicyAuthority:
    def __init__(self, socket_path, state_db, policy_bundle, policy_keys, token_keys,
                 approval_key, approval_key_id, allowed_gateway_uids, *, issuer='zg-issuer', audience='zg-gateway'):
        self.path = Path(socket_path)
        self.allowed_gateway_uids = frozenset(allowed_gateway_uids)
        if not self.allowed_gateway_uids or not all(valid_identity(uid) for uid in self.allowed_gateway_uids):
            raise ValueError('invalid gateway UID allowlist')
        self._approval_key = approval_key
        self._approval_key_id = approval_key_id
        # Gateway is used here only as an independent policy decision engine; its audit
        # checkpoint signing key is not an approval or grant key.
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        self._decision = Gateway(state_db, policy_bundle, policy_keys, token_keys,
                                 Ed25519PrivateKey.generate(), 'authority-audit', issuer, audience)
        self._decision.operations = {(ACTION, RESOURCE): lambda: {'authorized': True}}
        self.listener = None

    @property
    def sock(self):
        return self.listener if self.listener is not None and self.listener.started else None

    def start(self):
        listener = zg_platform.Listener(self.path, self.allowed_gateway_uids)
        listener.start()
        self.listener = listener

    def decide(self, token, request, uid, pid, now=None):
        now = int(time.time() if now is None else now)
        if uid not in self.allowed_gateway_uids or type(pid) is not int or pid <= 0:
            return None
        if not isinstance(request, dict) or set(request) != {'request_id','action','resource'}:
            return None
        if request['action'] != ACTION or request['resource'] != RESOURCE:
            return None
        start_ticks = process_start_ticks(pid)
        if start_ticks is None:
            return None
        decision = self._decision.handle(token, request, now=now, peer={'uid': uid, 'pid': pid, 'start': start_ticks})
        if decision['decision'] != 'ALLOW':
            return None
        # Approval binds to actual kernel-supplied socket peer, not user JSON.
        return issue_approval(self._approval_key, self._approval_key_id, uid=uid,
                              pid=pid, start_ticks=start_ticks, now=now,
                              policy_version=decision['policy_version'])

    def serve_once(self):
        if self.sock is None:
            raise RuntimeError('not started')
        with self.listener.accept() as conn:
            response = {'ok': False, 'error': 'DENIED'}
            try:
                pid, uid = conn.peer()
                if uid not in self.allowed_gateway_uids:
                    raise PermissionError('unauthorized identity')     # M4: refuse before reading anything
                message = json.loads(conn.recv_bounded(MAX_MESSAGE))
                if not isinstance(message, dict) or set(message) != {'token', 'request'}:
                    raise ValueError('invalid message')
                approval = self.decide(message['token'], message['request'], uid, pid)
                if approval is not None:
                    response = {'ok': True, 'approval': approval}
            except (ValueError, TypeError, KeyError, PermissionError, OSError, UnicodeError, TimeoutError):
                pass
            try:
                conn.sendall(canonical(response))
            except OSError:
                pass

    def close(self):
        if self.listener is not None:
            self.listener.close()
            self.listener = None
        self._decision.close()


def request_approval(socket_path, token, request, *, expected_uid):
    """v2.4: the token is only sent once the kernel confirms the authority runs as expected_uid (C3)."""
    return call_service(socket_path, canonical({'token': token, 'request': request}), expected_uid=expected_uid)
