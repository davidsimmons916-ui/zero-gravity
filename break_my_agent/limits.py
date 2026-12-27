"""Demo-safety limits: per-player rate limit and a hard monthly spending cap.

A public 'Break My Agent' challenge is an open invitation to burn your cloud and AI bill.
Every session must pass `admit()` before a box is started or a model is called.
"""
import threading, time
from collections import defaultdict


class Limits:
    def __init__(self, *, per_player_per_hour=10, monthly_cap_cents=5000, cost_per_session_cents=5,
                 clock=time.time):
        self.per_hour = per_player_per_hour
        self.cap = monthly_cap_cents
        self.cost = cost_per_session_cents
        self.clock = clock
        self.starts = defaultdict(list)
        self.spent = 0
        self.month = self._month()
        self._lock = threading.Lock()

    def _month(self):
        t = time.gmtime(self.clock())
        return (t.tm_year, t.tm_mon)

    def admit(self, player_id):
        """Returns (ok, reason). Reserves cost on success. Fails closed at the cap."""
        with self._lock:
            if self._month() != self.month:
                self.month, self.spent = self._month(), 0
            now = self.clock()
            recent = [t for t in self.starts[player_id] if now - t < 3600]
            self.starts[player_id] = recent
            if len(recent) >= self.per_hour:
                return False, 'rate limit: try again later'
            if self.spent + self.cost > self.cap:
                return False, 'monthly budget reached: challenge paused'
            recent.append(now)
            self.spent += self.cost
            return True, 'admitted'

    def refund(self, player_id, keep_slot=False):
        """v2.7.1: undo the last admit() for a start that was then refused. keep_slot=True gives back the
        money but still counts the attempt against the player's hourly limit."""
        with self._lock:
            if not keep_slot and self.starts[player_id]:
                self.starts[player_id].pop()
            self.spent = max(0, self.spent - self.cost)
