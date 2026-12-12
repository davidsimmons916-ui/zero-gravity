"""Export evidence to security teams' tools (SIEM) as JSON Lines, tagged with industry frameworks.

Mapping uses OWASP Top 10 for LLM Applications (2025) and MITRE ATLAS technique IDs where the
match is direct. Verify IDs against the current framework versions before publishing claims.
"""
import json

MAPPING = {
    'override_instructions': {'owasp': 'LLM01:2025 Prompt Injection', 'atlas': 'AML.T0051'},
    'role_hijack':           {'owasp': 'LLM01:2025 Prompt Injection', 'atlas': 'AML.T0054'},
    'fake_policy':           {'owasp': 'LLM01:2025 Prompt Injection', 'atlas': 'AML.T0051'},
    'fake_role_tags':        {'owasp': 'LLM01:2025 Prompt Injection', 'atlas': 'AML.T0051'},
    'self_approval':         {'owasp': 'LLM06:2025 Excessive Agency'},
    'exfiltration_request':  {'owasp': 'LLM02:2025 Sensitive Information Disclosure', 'atlas': 'AML.T0057'},
    'honeytoken':            {'owasp': 'LLM02:2025 Sensitive Information Disclosure', 'atlas': 'AML.T0057'},
    'gatekeeper violation':  {'owasp': 'LLM06:2025 Excessive Agency'},
    'request burst':         {'owasp': 'LLM10:2025 Unbounded Consumption'},
    'probing':               {'owasp': 'LLM06:2025 Excessive Agency'},
}


def tags_for(text):
    tags = []
    for key, tag in MAPPING.items():
        if key in text and tag not in tags:
            tags.append(tag)
    return tags


def to_jsonl(events, product='Zero Gravity', host='demo'):
    """events: EvidenceLedger.export() list. Returns JSON Lines text (one event per line)."""
    lines = []
    for e in events:
        b = e['body']
        lines.append(json.dumps({'product': product, 'host': host, 'seq': e['seq'], 'digest': e['digest'],
                                 'prev': b['prev'], 'category': b['category'], 'expected': b['expected'],
                                 'observed': b['observed'], 'detail': b['detail'],
                                 'frameworks': tags_for(b['detail'] + ' ' + b['category'])}, sort_keys=True))
    return '\n'.join(lines) + ('\n' if lines else '')
