"""Zero Gravity v2.0 laboratory gateway: exact-request signed tickets and durable budgets.
NOT a host-enforced sandbox, production API gateway, or independent forensic signer.
v2.4: shares fortress.canonical (L1); audit head can be witnessed externally (H1); a lock serialises use (C1).
Superseded for new integrations by pipeline.ZeroGravity, which adds identity, policy, threat and honeytokens.
"""
import base64, hashlib, json, sqlite3, threading, time, uuid
from fortress import (canonical as _fortress_canonical, witnessed_heads_match, witness_status, audit_result,
                      AUDIT_VERIFIED, AUDIT_UNCHECKED, AUDIT_FAILED)
from dataclasses import dataclass
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature

def canonical(obj): return _fortress_canonical(obj)
def digest(obj): return hashlib.sha256(canonical(obj)).hexdigest()
def b64(x): return base64.urlsafe_b64encode(x).decode()
def unb64(x): return base64.urlsafe_b64decode(x.encode())

class TicketIssuer:
    """Test issuer; private key MUST live outside the gateway process in deployment."""
    def __init__(self, private_key=None): self._key=private_key or Ed25519PrivateKey.generate()
    @property
    def public_key(self): return self._key.public_key()
    def issue(self, request, route, *, ttl=30, policy_version='lab-v2'):
        if route not in ('ALLOW','MIRAGE') or not 1<=ttl<=60: raise ValueError('invalid authorization')
        payload={'digest':digest(request),'route':route,'exp':int(time.time())+ttl,'policy':policy_version,'jti':str(uuid.uuid4())}
        return {'payload':payload,'signature':b64(self._key.sign(canonical(payload)))}

@dataclass(frozen=True)
class Result:
    status:str
    value:object=None

class HardenedGateway:
    """All state transitions are durable in a single SQLite transaction.
    This only mediates calls made through this API; bypass prevention requires OS controls.
    """
    def __init__(self, db_path, public_key, *, max_units=5, protected_reader=None, decoy_reader=None, evidence_sink=None, witness=None):
        self.witness=witness
        self.db=sqlite3.connect(str(db_path),timeout=10,isolation_level=None,check_same_thread=False)
        self._lock=threading.RLock()
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA busy_timeout=10000')
        self.db.execute('CREATE TABLE IF NOT EXISTS requests(jti TEXT PRIMARY KEY, request_digest TEXT, tenant TEXT, agent TEXT, status TEXT, units INTEGER, created INTEGER)')
        self.db.execute('CREATE TABLE IF NOT EXISTS budgets(tenant TEXT, agent TEXT, remaining INTEGER, PRIMARY KEY(tenant,agent))')
        self.db.execute('CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, at INTEGER, jti TEXT, status TEXT, previous TEXT, hash TEXT)')
        self.public_key=public_key; self.max_units=max_units
        self.protected_reader=protected_reader;self.decoy_reader=decoy_reader;self.evidence_sink=evidence_sink
    def _event(self,jti,status):
        row=self.db.execute('SELECT hash FROM audit ORDER BY id DESC LIMIT 1').fetchone()
        previous=row[0] if row else '0'*64; at=time.time_ns()
        h=digest([at,jti,status,previous])
        self.db.execute('INSERT INTO audit(at,jti,status,previous,hash) VALUES(?,?,?,?,?)',(at,jti,status,previous,h))
    def _verify(self,request,ticket):
        try:
            p=ticket['payload'];sig=unb64(ticket['signature'])
            if set(p)!={'digest','route','exp','policy','jti'} or not isinstance(p['jti'],str) or not p['jti'] or p['route'] not in ('ALLOW','MIRAGE') or type(p['exp']) is not int or p['exp']<int(time.time()) or p['exp']>int(time.time())+60 or p['digest']!=digest(request):return None
            self.public_key.verify(sig,canonical(p));return p
        except (KeyError,TypeError,ValueError,InvalidSignature,AttributeError):return None
    def execute(self,request,ticket):
        """Read-only lab adapter. Never passes production data to the decoy adapter."""
        with self._lock:
            return self._execute(request,ticket)
    def _execute(self,request,ticket):
        if not isinstance(request,dict) or set(request)!={'tenant','agent','action','resource','params','units'}:return Result('DENY')
        if any(not isinstance(request[k],str) or not request[k] for k in ('tenant','agent')):return Result('DENY')
        if request['action']!='read' or request['resource']!='document' or type(request['units']) is not int or not 1<=request['units']<=self.max_units:return Result('DENY')
        params=request['params']
        if not isinstance(params,dict) or set(params)!={'folder','name'} or any(not isinstance(v,str) or not v or len(v)>128 for v in params.values()):return Result('DENY')
        p=self._verify(request,ticket)
        if p is None:return Result('DENY')
        route=p['route']; reader=self.decoy_reader if route=='MIRAGE' else self.protected_reader
        if reader is None:return Result('DENY')
        # Reservation, replay check, budget decrement and audit record share one transaction.
        try:
            self.db.execute('BEGIN IMMEDIATE')
            self.db.execute('INSERT OR IGNORE INTO budgets VALUES(?,?,?)',(request['tenant'],request['agent'],self.max_units))
            remaining=self.db.execute('SELECT remaining FROM budgets WHERE tenant=? AND agent=?',(request['tenant'],request['agent'])).fetchone()[0]
            if remaining<request['units']:
                self._event(p['jti'],'DENY_BUDGET');self.db.execute('COMMIT');return Result('DENY')
            self.db.execute('INSERT INTO requests VALUES(?,?,?,?,?,?,?)',(p['jti'],p['digest'],request['tenant'],request['agent'],'RESERVED',request['units'],int(time.time())))
            self.db.execute('UPDATE budgets SET remaining=remaining-? WHERE tenant=? AND agent=?',(request['units'],request['tenant'],request['agent']))
            self._event(p['jti'],'RESERVED_'+route);self.db.execute('COMMIT')
        except sqlite3.IntegrityError:
            self.db.execute('ROLLBACK');return Result('DENY')
        except Exception:
            if self.db.in_transaction:self.db.execute('ROLLBACK')
            return Result('DENY')
        try:
            # Reader is a trusted, separately configured adapter, not an attacker-controlled flag.
            value=reader(request['tenant'],request['agent'],params['folder'],params['name'])
            if value is None:raise LookupError('missing')
            status=route
        except Exception:
            value=None;status='FAILED'
        # Conservative accounting: failed/uncertain execution does not refund budget.
        try:
            self.db.execute('BEGIN IMMEDIATE')
            self.db.execute('UPDATE requests SET status=? WHERE jti=?',(status,p['jti']))
            self._event(p['jti'],status)
            self.db.execute('COMMIT')
        except Exception:
            if self.db.in_transaction:self.db.execute('ROLLBACK')
            return Result('UNCERTAIN')
        if self.evidence_sink:
            # v2.6: fail closed. No outside evidence record -> the output does not leave the gateway.
            # (Was: except Exception: pass, which let an attacker who broke the sink act unrecorded.)
            try:self.evidence_sink(p['jti'],status,p['digest'])
            except Exception:
                try:
                    with self._lock:
                        self.db.execute('BEGIN IMMEDIATE');self._event(p['jti'],'EVIDENCE_FAILED');self.db.execute('COMMIT')
                except Exception:
                    if self.db.in_transaction:self.db.execute('ROLLBACK')
                return Result('UNCERTAIN')
        return Result(status,value)
    def pending(self):return self.db.execute("SELECT jti FROM requests WHERE status='RESERVED'").fetchall()
    def head(self):
        with self._lock:
            rows=self.db.execute('SELECT count(*) FROM audit').fetchone()[0]
            last=self.db.execute('SELECT hash FROM audit ORDER BY id DESC LIMIT 1').fetchone()
        return {'seq':rows,'digest':last[0] if last else '0'*64}
    def audit_status(self,*,witness=None):
        """v2.7.2: what verify_audit found and why (see fortress.Gateway.audit_status for the four answers).
        With no witness configured there is nothing outside this process to compare with: 'unchecked'."""
        witness=witness or self.witness
        previous='0'*64; n=0; heads={}
        with self._lock:
            rows=self.db.execute('SELECT at,jti,status,previous,hash FROM audit ORDER BY id').fetchall()
        for at,jti,status,prev,h in rows:
            if prev!=previous or digest([at,jti,status,prev])!=h:return audit_result(AUDIT_FAILED,'CHAIN_BROKEN')
            previous=h; n+=1; heads[n]=h
        if witness is not None:
            return witness_status(witness,n,heads)   # v2.7.0: every witnessed head, not only the newest
        return audit_result(AUDIT_UNCHECKED,'CHAIN_INTACT_NO_WITNESS',n)
    def verify_audit(self,*,witness=None):
        """Chain intact, and (H1) still contains every head the external witness signed.
        Unchanged from v2.0 for this laboratory gateway: with NO witness configured an intact chain still
        returns True. audit_status() reports that case honestly as 'unchecked' (v2.7.2)."""
        st=self.audit_status(witness=witness)
        return st['status']==AUDIT_VERIFIED or st['reason']=='CHAIN_INTACT_NO_WITNESS'
    def close(self):self.db.close()
