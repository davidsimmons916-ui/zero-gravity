"""One record to beat: route gateway decisions into the witnessed EvidenceLedger.

v2.3 keeps two hash chains: hardened_gateway20's local `audit` table (unsigned) and
evidence.py's ledger (signed checkpoints). Only the ledger is witnessed, so pass
`GatewayEvidenceSink(ledger)` as HardenedGateway(evidence_sink=...).

Known limit in v2.3: the gateway swallows sink exceptions ("best-effort"). In v2.4
evidence is reported as wired into the live path; when merging, make a sink failure
fail closed (deny / UNCERTAIN) instead of silently continuing.
"""


class GatewayEvidenceSink:
    def __init__(self, ledger, on_event=None):
        self.ledger = ledger
        self.on_event = on_event  # optional hook, e.g. recognizer.observe_gateway

    def __call__(self, jti, status, request_digest):
        self.ledger.append('gateway_decision', 'authorized_action', status, f'jti={jti};digest={request_digest}')
        if self.on_event:
            self.on_event(jti, status, request_digest)
