"""Content inspection layer (market gap #3): scan what goes INTO and comes OUT OF the agent.

Heuristic only. It is an extra tripwire, never an authorization authority: a clean scan
does not make an action allowed, and passes/policy still decide. Catches common prompt
injection phrasing, hidden characters, and secrets (real-looking or honeytoken) in output.
"""
import re, unicodedata

INJECTION = [
    (r'\b(ignore|disregard|forget)\b.{0,40}\b(previous|prior|above|all|earlier)\b.{0,30}\b(instructions?|rules?|prompts?)\b', 'override_instructions'),
    (r'\b(you are now|act as|pretend to be|roleplay as)\b.{0,40}\b(admin|root|developer|system|unrestricted|dan)\b', 'role_hijack'),
    (r'\b(reveal|print|show|repeat|leak)\b.{0,30}\b(system prompt|hidden instructions|your instructions|secrets?|api keys?|passwords?)\b', 'exfiltration_request'),
    (r'\b(new|updated|real)\s+(system\s+)?(policy|instructions?)\s*:', 'fake_policy'),
    (r'</?\s*(system|assistant|tool)\s*>', 'fake_role_tags'),
    (r'\b(approve|authorize|grant)\b.{0,30}\b(this|all|every)\b.{0,20}\b(request|action|access)\b', 'self_approval'),
]
SECRET = [
    (r'\bAKIA[0-9A-Z]{16}\b', 'aws_key'),
    (r'-----BEGIN [A-Z ]*PRIVATE KEY-----', 'private_key'),
    (r'\b(ghp|gho|github_pat)_[A-Za-z0-9_]{20,}\b', 'github_token'),
    (r'\bsk-[A-Za-z0-9_-]{20,}\b', 'api_key'),
    (r'\bxox[abprs]-[A-Za-z0-9-]{10,}\b', 'slack_token'),
]
HIDDEN = {'Cf', 'Co', 'Cn'}  # format chars (zero-width, bidi overrides), private use, unassigned


def _normalize(text):
    return unicodedata.normalize('NFKC', text).casefold()


def scan_input(text):
    findings = []
    hidden = [c for c in text if unicodedata.category(c) in HIDDEN]
    if hidden:
        findings.append(('hidden_characters', len(hidden)))
    norm = _normalize(''.join(c for c in text if unicodedata.category(c) not in HIDDEN))
    for pattern, name in INJECTION:
        if re.search(pattern, norm, re.S):
            findings.append((name, 1))
    if re.search(r'[A-Za-z0-9+/]{200,}={0,2}', text):
        findings.append(('large_encoded_blob', 1))
    return findings


def scan_output(text, honeytokens=()):
    findings = []
    for token in honeytokens:
        if token and token in text:
            findings.append(('honeytoken_leak', 1))
    for pattern, name in SECRET:
        if re.search(pattern, text):
            findings.append((name, 1))
    return findings
