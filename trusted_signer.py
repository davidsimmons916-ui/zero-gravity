"""Isolated grant signer prototype (v2.5: Linux and Windows through zg_platform). Keep grant private key in this process.

A separately signed decision ticket is mandatory; the signer is not a generic
signing oracle. Approval authority remains a critical trust dependency.
"""
import json, os, secrets, sqlite3, time, string
import zg_platform
from pathlib import Path
from fortress import canonical, sign_document, verify_document
from service_identity import process_start_ticks, call_service, valid_identity, my_identity
from bridge import ACTION, RESOURCE

MAX_MESSAGE = 8192


def issue_approval(approval_key, key_id, *, uid=None, pid=None, start_ticks=None, now=None, policy_version=1):
    now = int(time.time() if now is None else now)
    uid = my_identity() if uid is None else uid
    pid = os.getpid() if pid is None else pid
    start_ticks = process_start_ticks(pid) if start_ticks is None else start_ticks
    return sign_document({'kind':'zg-approval-v1','nonce':secrets.token_hex(24),
                          'action':ACTION,'resource':RESOURCE,'decision':'ALLOW',
                          'policy_version':policy_version,'uid':uid,'pid':pid,
                          'start_ticks':start_ticks,'issued_at':now,'expires_at':now+10},
                         approval_key,key_id)

class TrustedSigner:
    def __init__(self, path, grant_key, grant_key_id, approval_keys, allowed_uids, replay_db):
        self.path=Path(path); self.grant_key=grant_key; self.grant_key_id=grant_key_id
        self.approval_keys=approval_keys; self.allowed_uids=frozenset(allowed_uids)
        if not self.allowed_uids or not all(valid_identity(u) for u in self.allowed_uids): raise ValueError('invalid identity allowlist')
        self.db=sqlite3.connect(str(replay_db),isolation_level=None,check_same_thread=False)
        self.db.execute('CREATE TABLE IF NOT EXISTS approvals (nonce TEXT PRIMARY KEY)')
        self.listener=None
    @property
    def sock(self):
        return self.listener if self.listener is not None and self.listener.started else None
    def start(self):
        listener=zg_platform.Listener(self.path,self.allowed_uids); listener.start(); self.listener=listener
    def authorize_and_sign(self, approval, uid, pid, now=None):
        now=int(time.time() if now is None else now)
        if uid not in self.allowed_uids or not verify_document(approval,self.approval_keys): return None
        p=approval['payload']
        expected={'kind','nonce','action','resource','decision','policy_version','uid','pid','start_ticks','issued_at','expires_at'}
        if not isinstance(p,dict) or set(p)!=expected: return None
        if p['kind']!='zg-approval-v1' or p['action']!=ACTION or p['resource']!=RESOURCE or p['decision']!='ALLOW': return None
        if not valid_identity(p['uid']) or type(p['pid']) is not int or type(p['start_ticks']) is not int: return None
        if p['uid']!=uid or p['pid']!=pid or process_start_ticks(pid)!=p['start_ticks']: return None
        if any(type(p[k]) is not int for k in ('issued_at','expires_at','policy_version')): return None
        if p['policy_version']<1 or p['issued_at']>now+2 or p['expires_at']<=now or p['expires_at']-p['issued_at']!=10: return None
        if not isinstance(p['nonce'],str) or len(p['nonce'])!=48 or any(c not in string.hexdigits for c in p['nonce']): return None
        try: self.db.execute('INSERT INTO approvals(nonce) VALUES (?)',(p['nonce'],))
        except sqlite3.IntegrityError: return None
        return sign_document({'kind':'zg-broker-grant-v1','nonce':secrets.token_hex(24),
                              'action':ACTION,'resource':RESOURCE,'issued_at':now,
                              'expires_at':now+15,'policy_version':p['policy_version'],
                              'gateway_uid':uid,'gateway_pid':pid,
                              'gateway_start_ticks':p['start_ticks']},self.grant_key,self.grant_key_id)
    def serve_once(self):
        if self.sock is None: raise RuntimeError('not started')
        with self.listener.accept() as conn:
            response={'ok':False,'error':'DENIED'}
            try:
                pid,uid=conn.peer()
                if uid not in self.allowed_uids: raise PermissionError('unauthorized identity')
                request=json.loads(conn.recv_bounded(MAX_MESSAGE))
                if not isinstance(request,dict) or set(request)!={'approval'}: raise ValueError('shape')
                grant=self.authorize_and_sign(request['approval'],uid,pid)
                if grant is not None: response={'ok':True,'grant':grant}
            except (ValueError,TypeError,KeyError,PermissionError,OSError,UnicodeError,TimeoutError): pass
            try: conn.sendall(canonical(response))
            except OSError: pass
    def close(self):
        if self.listener is not None:
            self.listener.close();self.listener=None
        self.db.close()

def request_signature(path, approval, *, expected_uid):
    """v2.4: only sent once the kernel confirms the signer runs as expected_uid (C3)."""
    return call_service(path, canonical({'approval':approval}), expected_uid=expected_uid)
