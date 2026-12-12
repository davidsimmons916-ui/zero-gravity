"""Prototype exact-action, atomic impact budget. Not wired to broker in v1.7.

Units are explicitly configured by the integrator; they are NOT AI predictions.
Every reservation is an irreversible spend until an authorized reconciliation process
is implemented. This conservative choice prevents crash/retry budget bypass.
"""
import hashlib
import json
import sqlite3
import threading

class BudgetError(Exception):
    pass

class ConsequenceBudget:
    def __init__(self, db_path, *, max_units, allowed_action, allowed_resource):
        if type(max_units) is not int or not 0 < max_units <= 10**12:
            raise ValueError('invalid max_units')
        if not isinstance(allowed_action, str) or not allowed_action or not isinstance(allowed_resource, str) or not allowed_resource:
            raise ValueError('invalid scope')
        self.max_units = max_units
        self.action = allowed_action
        self.resource = allowed_resource
        self._lock = threading.RLock()
        self.db = sqlite3.connect(str(db_path), timeout=5, isolation_level=None, check_same_thread=False)
        self.db.execute('PRAGMA busy_timeout=5000')
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.execute('CREATE TABLE IF NOT EXISTS budgets (scope TEXT PRIMARY KEY, limit_units INTEGER NOT NULL, spent_units INTEGER NOT NULL CHECK(spent_units >= 0))')
        self.db.execute('CREATE TABLE IF NOT EXISTS reservations (scope TEXT NOT NULL, request_id TEXT NOT NULL, digest TEXT NOT NULL, units INTEGER NOT NULL, PRIMARY KEY(scope, request_id))')
        self.scope = hashlib.sha256(json.dumps([allowed_action,allowed_resource],separators=(',',':')).encode()).hexdigest()
        with self._lock:
            self.db.execute('BEGIN IMMEDIATE')
            try:
                self.db.execute('INSERT OR IGNORE INTO budgets VALUES (?,?,0)', (self.scope,max_units))
                existing=self.db.execute('SELECT limit_units FROM budgets WHERE scope=?',(self.scope,)).fetchone()
                if existing[0] != max_units:
                    raise BudgetError('limit change requires controlled migration')
                self.db.execute('COMMIT')
            except BaseException:
                self.db.execute('ROLLBACK'); raise

    def reserve(self, *, request_id, action, resource, units, expected_state_hash):
        if action != self.action or resource != self.resource:
            return False
        if type(units) is not int or units <= 0 or units > self.max_units:
            return False
        if not isinstance(request_id,str) or not 1 <= len(request_id) <= 128:
            return False
        if not isinstance(expected_state_hash,str) or len(expected_state_hash)!=64 or any(c not in '0123456789abcdef' for c in expected_state_hash):
            return False
        digest=hashlib.sha256(json.dumps([request_id,action,resource,units,expected_state_hash],separators=(',',':')).encode()).hexdigest()
        with self._lock:
            self.db.execute('BEGIN IMMEDIATE')
            try:
                old=self.db.execute('SELECT digest FROM reservations WHERE scope=? AND request_id=?',(self.scope,request_id)).fetchone()
                if old:
                    self.db.execute('COMMIT')
                    # A duplicate is NOT a second permission to execute.
                    return False
                updated=self.db.execute('UPDATE budgets SET spent_units=spent_units+? WHERE scope=? AND spent_units <= limit_units-?',(units,self.scope,units)).rowcount
                if updated!=1:
                    self.db.execute('ROLLBACK'); return False
                self.db.execute('INSERT INTO reservations VALUES (?,?,?,?)',(self.scope,request_id,digest,units))
                self.db.execute('COMMIT')
                return True
            except BaseException:
                self.db.execute('ROLLBACK'); raise

    def status(self):
        with self._lock:
            row=self.db.execute('SELECT limit_units,spent_units FROM budgets WHERE scope=?',(self.scope,)).fetchone()
            return {'limit':row[0],'spent':row[1],'remaining':row[0]-row[1]}

    def close(self):
        self.db.close()
