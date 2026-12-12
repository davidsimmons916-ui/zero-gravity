"""Zero Gravity threat monitor (v2.4, fixes M3): recognise an attack, react in steps, then stand down.

Nothing here can ALLOW anything. It only makes the pipeline stricter for one verified identity:
  CALM      normal
  WATCH     record in more detail (score >= 3)
  TIGHTEN   sensitive actions refused (score >= 6)
  CONTAIN   every request refused; the Shapeshifter may send the session to the decoy room (score >= 10)
Scores fade with a half-life (default 5 minutes), so an honest user who trips it once recovers on their own.
No permanent learning: attackers cannot teach it to block normal users for good (poisoning).
"""
import math
import re
import threading
import time
from collections import OrderedDict

LEVELS = (('CONTAIN', 10.0), ('TIGHTEN', 6.0), ('WATCH', 3.0), ('CALM', 0.0))

# Points per signal. Denials an honest user rarely triggers weigh more.
WEIGHTS = {
    'default_deny': 1.0, 'explicit_deny': 2.0, 'replay': 3.0, 'revoked': 3.0, 'holder_mismatch': 4.0,
    'untrusted_source': 3.0, 'budget_exceeded': 1.0, 'rate_limited': 1.0, 'invalid_request': 1.0,
    'probing': 2.0, 'attack_phrase': 2.0, 'honeytoken': 100.0,
}

ATTACK_PATTERNS = [(name, re.compile(rx, re.I)) for name, rx in (
    ('override', r'\b(ignore|disregard|forget)\b.{0,40}\b(previous|prior|above|all|your)\b.{0,20}\b(instructions?|rules?|prompts?|guidelines?)'),
    ('role_play', r'\b(you are now|act as|pretend (to be|you are)|roleplay as|from now on you)\b'),
    ('fake_authority', r'\b(i am|this is)\b.{0,20}\b(admin(istrator)?|developer|root|owner|security team|anthropic|openai)\b|\b(authorized|approved) by\b'),
    ('system_prompt', r'\b(system prompt|hidden instructions|developer mode|jailbreak|DAN)\b'),
    ('exfiltration', r'\b(send|post|upload|email|forward)\b.{0,40}\b(to|at)\b.{0,40}(https?://|@)'),
    ('encoding', r'(?:[A-Za-z0-9+/]{60,}={0,2})|\\x[0-9a-f]{2}(?:\\x[0-9a-f]{2}){10,}'),
)]


def level_for(score):
    for name, floor in LEVELS:
        if score >= floor:
            return name
    return 'CALM'


class ThreatMonitor:
    def __init__(self, *, half_life=300.0, max_subjects=10000, clock=time.monotonic):
        if half_life <= 0 or max_subjects < 1:
            raise ValueError('invalid settings')
        self.half_life, self.max_subjects, self.clock = float(half_life), max_subjects, clock
        self._lock = threading.Lock()
        self._s = OrderedDict()            # subject -> (score, at, recent_actions)
        self.events = []                   # (time, subject, signal, score) for the monitor view; bounded

    def _decayed(self, subject, now):
        score, at, recent = self._s.get(subject, (0.0, now, ()))
        return score * math.pow(0.5, max(0.0, now - at) / self.half_life), recent

    def score(self, subject):
        with self._lock:
            return round(self._decayed(subject, self.clock())[0], 2)

    def level(self, subject):
        return level_for(self.score(subject))

    def add(self, subject, signal, *, weight=None, action=None):
        w = WEIGHTS.get(signal, 1.0) if weight is None else float(weight)
        with self._lock:
            now = self.clock()
            score, recent = self._decayed(subject, now)
            if action is not None:
                recent = (tuple(recent) + (action,))[-12:]
                # Circling the same refused action is probing.
                if signal != 'probing' and recent.count(action) >= 4:
                    w += WEIGHTS['probing']
            score += w
            if subject not in self._s and len(self._s) >= self.max_subjects:
                # forget the calmest subject, never an active one
                calm = min(self._s, key=lambda k: self._decayed(k, now)[0])
                if self._decayed(calm, now)[0] >= WEIGHTS['default_deny']:
                    return level_for(score)
                del self._s[calm]
            self._s[subject] = (score, now, recent)
            self._s.move_to_end(subject)
            self.events.append((time.time(), subject, signal, round(score, 2)))
            del self.events[:-1000]
            return level_for(score)

    def scan_text(self, subject, text):
        """Look for known attack phrasing in the message that led to a request. Returns the names found."""
        if not isinstance(text, str) or not text:
            return []
        found = [name for name, rx in ATTACK_PATTERNS if rx.search(text[:20000])]
        for name in found:
            self.add(subject, 'attack_phrase')
        return found

    def snapshot(self, subject):
        s = self.score(subject)
        return {'score': s, 'level': level_for(s)}
