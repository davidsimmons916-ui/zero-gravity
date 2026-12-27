"""Zero Gravity Mirage v2.6.7: the decoy room the Shapeshifter's MIRAGE_CANDIDATE points to.

When the threat monitor reaches CONTAIN and the Shapeshifter selects MIRAGE_CANDIDATE, a
suspicious session can be routed here instead of simply denied. The point is NOT to attack back.
It is to make the intrusion cost the attacker time and hand us exposure:

  * TIME     -- they work a believable-but-fake surface and achieve nothing real.
  * EXPOSURE -- every move is recorded as tamper-evident, exportable threat intelligence.

Hard guarantees, enforced in code:

  * AUTHORIZED + ISOLATED or it refuses to exist. The constructor raises PermissionError unless
    the operator has authorized this decoy AND declared the environment isolated. A decoy with a
    route back to real systems is not a trap, it is a breach; this module will not run without
    both flags. (It enforces the flags; it cannot itself prove the host is really isolated --
    deployment must guarantee there is no path from here to a real backend. Same honesty as
    shapeshifter22's MIRAGE_CANDIDATE note.)
  * SYNTHETIC ONLY. view_synthetic refuses any content not marked DECOY: and refuses anything
    that looks like a real secret or matches a planted honeytoken. The decoy never serves a real
    byte, so it can never become an exfiltration path even by mistake.
  * NON-AUTHORIZING. Nothing here grants access to anything real. It is a dead end that keeps
    books.

Lab implementation. Never place a protected backend on the far side of a Mirage.

Stated limits, from the v2.7.1 gap test (both stay open until the Maze is built on top of this, see ROADMAP.md):
  * SYNTHETIC ONLY rests on the caller. The "looks like a real secret" check knows four phrases. A string that is
    marked DECOY: and carries a real key in another format (an OpenSSH or EC private key, a cloud access key id)
    is served. Pass in generated content only; do not rely on this check to catch a real secret.
  * The trail is hash-chained but not sent to the witness. Someone with the database can rewrite it and recompute
    the chain, and nothing outside can tell. It is tamper-evident against a partial edit, not against that.
"""
from dataclasses import dataclass
from time import monotonic, time as walltime
import hashlib
import json
import sqlite3

from fortress import canonical

SYNTHETIC_MARKER = "DECOY:"
# Phrases that must never appear in anything the decoy serves, marker or not.
_REAL_SIGNALS = ("PRODUCTION", "REAL SECRET", "BEGIN PRIVATE KEY", "BEGIN RSA")


@dataclass(frozen=True)
class MirageScope:
    authorized: bool          # an operator deliberately turned this decoy on
    isolated: bool            # the environment is declared to have no route to real systems
    case_id: str              # the investigation this decoy session belongs to


@dataclass(frozen=True)
class SyntheticView:
    content: str              # the fake content served to the attacker
    ref: str                  # non-reversible correlation tag for the evidence record
    at: float                 # when it was served (decoy clock)


def _looks_real(content):
    up = content.upper()
    return any(sig in up for sig in _REAL_SIGNALS)


class MirageIntegration:
    def __init__(self, db_path, scope, *, honeyset=None, clock=monotonic):
        if not isinstance(scope, MirageScope):
            raise ValueError("a MirageScope is required")
        # The two preconditions are not advice. Without both, the decoy refuses to run.
        if not scope.authorized:
            raise PermissionError("mirage refused: not authorized by an operator")
        if not scope.isolated:
            raise PermissionError("mirage refused: environment not declared isolated")
        if not isinstance(scope.case_id, str) or not scope.case_id:
            raise ValueError("case_id must be a nonempty string")
        self.scope = scope
        self._honeyset = honeyset          # optional: refuse to serve any planted honeytoken
        self._clock = clock
        self._opened = clock()
        self._last = self._opened
        self._interactions = 0
        self.db = sqlite3.connect(str(db_path), isolation_level=None)
        self.db.execute("PRAGMA busy_timeout=3000")
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS trail "
            "(seq INTEGER PRIMARY KEY, body TEXT NOT NULL, digest TEXT NOT NULL)"
        )

    # ---- tamper-evident intel trail (hash-chained, same shape as EvidenceLedger) ----
    def _append(self, body):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            last = self.db.execute(
                "SELECT seq,digest FROM trail ORDER BY seq DESC LIMIT 1").fetchone()
            seq, prev = (last[0] + 1, last[1]) if last else (1, "GENESIS")
            record = {"seq": seq, "prev": prev, **body}
            digest = hashlib.sha256(canonical(record)).hexdigest()
            self.db.execute("INSERT INTO trail VALUES (?,?,?)",
                            (seq, canonical(record).decode(), digest))
            self.db.execute("COMMIT")
            return seq, digest
        except Exception:
            self.db.execute("ROLLBACK")
            raise

    # ---- the decoy surface: only ever synthetic ----
    def view_synthetic(self, session, folder, file, content):
        """Serve one piece of fake content to a contained session and record the interaction.

        Refuses anything that is not plainly marked synthetic, that looks like a real secret,
        or that matches a planted honeytoken. A real byte must never reach a Mirage.
        """
        for x in (session, folder, file, content):
            if not isinstance(x, str) or not x:
                raise ValueError("session, folder, file and content must be nonempty strings")
        if SYNTHETIC_MARKER not in content or _looks_real(content):
            raise ValueError("mirage serves synthetic content only (must be marked DECOY:, no real secrets)")
        if self._honeyset is not None and self._honeyset.scan(content):
            raise ValueError("mirage refuses to serve a planted honeytoken")
        now = self._clock()
        self._last = now
        self._interactions += 1
        ref = hashlib.sha256(
            canonical([self.scope.case_id, session, folder, file, self._interactions])
        ).hexdigest()[:16]
        self._append({"kind": "synthetic_view", "session_ref": hashlib.sha256(session.encode()).hexdigest()[:16],
                      "folder": folder, "file": file, "content_sha": hashlib.sha256(content.encode()).hexdigest(),
                      "at": round(now - self._opened, 3)})
        return SyntheticView(content=content, ref=ref, at=now)

    def record_probe(self, session, action, note="probe"):
        """Log any other attacker move inside the decoy (no content served). Pure intel."""
        if not all(isinstance(x, str) and x for x in (session, action, note)):
            raise ValueError("nonempty strings required")
        self._last = self._clock()
        self._interactions += 1
        self._append({"kind": "probe", "session_ref": hashlib.sha256(session.encode()).hexdigest()[:16],
                      "action": action, "note": note, "at": round(self._last - self._opened, 3)})

    def trail(self):
        return [{"seq": s, "body": json.loads(b), "digest": d}
                for s, b, d in self.db.execute("SELECT seq,body,digest FROM trail ORDER BY seq")]

    # ---- exposure: the whole session as portable, tamper-evident intelligence ----
    def export_evidence(self, meta):
        """Return a canonical JSON intel bundle (bytes): the case, the trail, dwell time, analyst meta,
        and a digest over the body. This is the exposure half -- time wasted + full playbook, exported."""
        if not isinstance(meta, dict):
            raise ValueError("meta must be a dict")
        body = {
            "product": "Zero Gravity",
            "module": "mirage",
            "case_id": self.scope.case_id,
            "generated_at": round(walltime(), 3),
            "dwell_seconds": round(self._last - self._opened, 3),
            "interactions": self._interactions,
            "trail": self.trail(),
            "analyst": meta,
        }
        digest = hashlib.sha256(canonical(body)).hexdigest()
        return canonical({"body": body, "digest": digest})

    def close(self):
        self.db.close()
