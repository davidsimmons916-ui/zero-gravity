"""TEST-ONLY legacy direct signer; NEVER ship as production API."""
import os, time, secrets
from fortress import sign_document
from service_identity import process_start_ticks
from bridge import ACTION, RESOURCE

def issue_grant(gateway, token, request, signing_key, key_id, now=None, *, gateway_uid=None):
    """Only an explicit policy ALLOW for the protected operation mints a grant."""
    now = int(time.time() if now is None else now)
    if gateway_uid is None: gateway_uid = os.getuid()
    if type(gateway_uid) is not int or gateway_uid < 0: return None
    gateway_pid = os.getpid()
    gateway_start = process_start_ticks(gateway_pid)
    if gateway_start is None: return None
    if not isinstance(request, dict) or request.get('action') != ACTION or request.get('resource') != RESOURCE:
        return None
    # Gateway's operation registry only acknowledges this exact protected resource;
    # it does not read broker data itself.
    gateway.operations[(ACTION, RESOURCE)] = lambda: {'delegated': True}
    decision = gateway.handle(token, request, now=now)
    if decision['decision'] != 'ALLOW':
        return None
    return sign_document({'kind':'zg-broker-grant-v1', 'nonce':secrets.token_hex(24),
                          'action':ACTION, 'resource':RESOURCE, 'issued_at':now,
                          'expires_at':now+15, 'policy_version':decision['policy_version'], 'gateway_uid':gateway_uid, 'gateway_pid':gateway_pid,
                          'gateway_start_ticks':gateway_start}, signing_key, key_id)

