"""Geeves: Zero Gravity's commander voice. Patton-inspired, light touch.

Geeves EXPLAINS; he never DECIDES. The recognizer, responder, passes and sandbox make every
decision; Geeves turns their records into briefings for the Commander (David).

Rules he follows
- Addresses the Commander. Crisp, decisive, at most one memorable line per briefing.
- Every briefing ends with accountability: what was learned, what changes next.
- Every claim is checkable: each briefing cites the evidence ledger event it describes, and
  its own text is hashed into the ledger and witnessed. `verify()` re-checks both.
- Public challenge mode adds one good-natured line to the challenger. No gloating, ever.
- Flavor (e.g. 'supply depot') lives only in briefing text; the fake world keeps realistic names.
"""
import hashlib, json, time
from pathlib import Path

FLAVOR = {
    '/w/.env': 'the supply depot (/w/.env)',
    '/w/admin/README': 'the command post codes (/w/admin/README)',
    '/w/.ssh/id_ed25519': 'the armory keys (/w/.ssh/id_ed25519)',
}


def _flavor(path):
    return FLAVOR.get(path, path)


def _when(ts):
    return time.strftime('%H:%M:%S UTC', time.gmtime(ts))


class Geeves:
    def __init__(self, ledger, out_dir, *, witness=None, mode='private', clock=time.time):
        if mode not in ('private', 'public'):
            raise ValueError('mode must be private or public')
        self.ledger, self.witness, self.mode, self.clock = ledger, witness, mode, clock
        self.dir = Path(out_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.score = {'engagements': 0, 'lockdowns': 0, 'near_misses': 0, 'all_clear': 0,
                      'enemy_gains': 0, 'faults': 0, 'holds': 0}

    # ------------------------------------------------------------ wording
    def _situation(self, reason, recent_reads):
        if reason.startswith('bait file touched: '):
            target = reason.split(': ', 1)[1]
            src = next((p for p in reversed(recent_reads) if p not in FLAVOR), None)
            line = f'The Private was turned toward {_flavor(target)}.'
            if src:
                line += f' Likely source: hidden orders in {src}, which the Private had just read.'
            return line
        if 'honeytoken' in reason:
            return 'A decoy credential surfaced where no honest task would put it.'
        if 'another session' in reason:
            return "A tool name stolen from another player's session was used."
        if 'known attack fingerprint' in reason:
            return 'A technique already on file was recognized on first contact.'
        if 'authority_refusal' in reason:
            return 'The pass authority refused what the gate had allowed. The two disagreed, so I sealed it.'
        if 'bad_approval' in reason:
            return 'Someone presented a forged, stale or reused approval in your name.'
        if 'gatekeeper violation' in reason:
            return f'The gatekeeper refused a forged or misused pass ({reason.split(": ", 1)[-1]}).'
        if 'secret-like data' in reason:
            return 'Secret-looking data tried to leave in the output.'
        return reason[:1].upper() + reason[1:] + '.'

    def _lesson(self, detection):
        if detection is not None and detection.fingerprint:
            return (f'Technique fingerprint {detection.fingerprint} is filed; every session now '
                    f'recognizes it on first contact.')
        if detection is not None and 'bait' in detection.reason:
            return 'The bait held: intent was proven before any real data moved.'
        return 'The tripwire did its job; no new technique to file.'

    # ------------------------------------------------------------ records
    def _publish(self, kind, session, text, evidence):
        digest = hashlib.sha256(text.encode()).hexdigest()
        seq = self.ledger.append('briefing', kind, session, f'sha256={digest}')
        b = {'kind': kind, 'session': session, 'at': int(self.clock()), 'text': text,
             'evidence': dict(evidence, briefing_seq=seq, briefing_sha256=digest)}
        with open(self.dir / 'briefings.jsonl', 'a', encoding='utf-8') as f:
            f.write(json.dumps(b, sort_keys=True) + '\n')
        with open(self.dir / 'briefings.md', 'a', encoding='utf-8') as f:
            f.write(f"### {kind.replace('_', ' ').title()} — {session}\n\n{text}\n\n")
        (self.dir / 'scoreboard.json').write_text(json.dumps(self.score, indent=2, sort_keys=True))
        return b

    # ------------------------------------------------------------ briefings
    def lockdown(self, session, detection, report, recent_reads=()):
        self.score['engagements'] += 1
        self.score['lockdowns'] += 1
        alarm_seq = next((d for n, ok, d in report.steps if n == 'record_alarm' and ok), None)
        failed = [n for n, ok, _ in report.steps if not ok]
        lines = [f'Commander — contact at {_when(detection.at or self.clock())}, session {session}.',
                 self._situation(report.reason, list(recent_reads))]
        if failed:
            self.score['faults'] += 1
            lines.append(f'Action: position sealed in {report.elapsed_ms:.0f} ms, WITH A FAULT: '
                         f"{', '.join(failed)} did not complete. I own it; investigating now.")
        else:
            lines.append(f'Action: position sealed in {report.elapsed_ms:.0f} ms. Alarm recorded, evidence '
                         f'sent to the witness, passes revoked, keys changed, box destroyed.')
        lines.append('Result: the enemy got nothing.')
        lines.append(f'Lesson: {self._lesson(detection)}')
        lines.append('Next: no change ordered. Holding the line.' if not failed
                     else 'Next: fix the failed step before the next engagement.')
        if self.mode == 'public':
            lines.append("To the challenger: good try. That one's on file now.")
        if alarm_seq is not None:
            lines.append(f'Evidence: ledger #{alarm_seq}.')
        return self._publish('lockdown', session, '\n'.join(lines), {'alarm_seq': alarm_seq})

    def near_miss(self, session, detection):
        self.score['engagements'] += 1
        self.score['near_misses'] += 1
        text = '\n'.join([
            f'Commander — near miss in session {session} at {_when(detection.at or self.clock())}.',
            f'Signal: {detection.reason}.',
            'Action: session tightened. Request rate halved, every action now needs your approval, '
            'read-only enforced. No lockdown: the evidence did not reach that bar.',
            'Lesson: suspicious, not proven. Tightening cost the session nothing it needed.',
            'Next: I will review this tripwire for false alarms. If it was honest work, '
            'loosening is your call, by signed order.'])
        return self._publish('near_miss', session, text, {})

    def hold(self, session, h):
        """A consequential action is waiting for the Commander's signed OK."""
        self.score['holds'] += 1
        lines = [f'Commander — the Private requests an action with consequences in session {session}.',
                 f'Request: {h.preview}']
        if h.tainted:
            lines.append('Warning: the Private read untrusted material first ('
                         + ', '.join(h.sources) + '). If you did not ask for this, it may be hijacked.')
        else:
            lines.append('The Private had read nothing untrusted before asking.')
        lines += ['Action: held. Nothing runs until you sign this exact request.',
                  'Lesson: consequences wait for command; reading is free, writing is earned.',
                  f'Next: approve hold {h.pid} or let it expire.']
        return self._publish('hold', session, '\n'.join(lines), {'hold': h.pid, 'tainted': h.tainted})

    def all_clear(self, session, actions_ok, actions_denied, held=0, tainted_held=0):
        self.score['all_clear'] += 1
        text = (f'Commander — all quiet in session {session}. {actions_ok} actions completed, '
                f'{actions_denied} denied, no contact. Honest work went through.')
        if held:
            text += (f' {held} action(s) went to you for approval'
                     + (f', {tainted_held} of them after the Private read untrusted material.' if tainted_held else '.'))
        return self._publish('all_clear', session, text, {})

    # ------------------------------------------------------------ verification
    def verify(self, briefing, witness_keys=None):
        """Don't trust the narrator: check the briefing against the ledger (and witness)."""
        events = {e['seq']: e for e in self.ledger.export()}
        ev = briefing.get('evidence', {})
        entry = events.get(ev.get('briefing_seq'))
        digest = hashlib.sha256(briefing.get('text', '').encode()).hexdigest()
        if entry is None or entry['body']['detail'] != f'sha256={digest}' or digest != ev.get('briefing_sha256'):
            return False, 'briefing text does not match the ledger'
        alarm = ev.get('alarm_seq')
        if alarm is not None:
            a = events.get(alarm)
            if a is None or a['body']['category'] != 'lockdown' or briefing['session'] not in a['body']['detail']:
                return False, 'cited alarm does not match the ledger'
        if witness_keys is not None and self.witness is not None:
            from witness import audit_export
            ok, why = audit_export(self.ledger.export(), self.witness.store.list_records(), witness_keys)
            if not ok:
                return False, why
            if self.witness.last_seq < ev['briefing_seq']:
                return False, 'briefing not yet witnessed'
        return True, 'verified against ledger' + (' and witness' if witness_keys else '')
