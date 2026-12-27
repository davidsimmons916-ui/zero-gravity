# Failure register — priority order

| Priority | Risk | Acceptance evidence |
|---|---|---|
| P0 | Backend bypasses gateway | direct-backend negative test in isolated deployment |
| P0 | Forged, replayed or mis-scoped approval | adversarial signed-ticket test matrix |
| P0 | Budget double-spend on concurrent calls | multi-process race/crash tests |
| P0 | Untrusted decoy escape into real systems | host isolation + egress-denial tests |
| P1 | Audit rewriting or deletion | external witness or independently signed checkpoints |
| P1 | Shared-lock contention and resource exhaustion | p95/p99 concurrent load profile |
| P1 | Legitimate user lockout | false-denial and recovery SLO tests |
| P1 | Distributed limit inconsistency | multi-instance test and safe degradation |
| P2 | Dynamic decoy sophistication | postpone until core proven |

## Status notes

**v2.7.0**
- P1 *Audit rewriting or deletion*: the witness can now run off-host (`witness_service.py`, `witness_client.py`),
  tested as a separate process over real sockets on one Linux machine. Stays open until it has run on a second
  real machine and on Windows. Verification now checks every witnessed head, which closes a rewrite-then-extend
  hole that was present up to v2.6.7 (see `CHANGELOG.md`).
- New P1 *Witness unreachable*: bounded. The pipeline refuses after `max_unwitnessed` actions in a row with no
  receipt; Break My Agent starts no new session until its evidence ships. Acceptance evidence: the cut-wire
  tests in `security_tests/test_v27_offhost_witness.py`. Actions inside the bound are exposed until witnessed.
- New P1 *Witness service on a network*: Python's built-in HTTP server with size, time and connection limits.
  Not hardened for the open internet. Acceptance evidence still needed: load profile, and a review of the
  transport by someone other than its author.
- New P2 *Witness signs a forked future for bare-head logs*: for the `gateway` and `hardened` logs the witness
  sees heads, not records, so it cannot refuse a fork at a higher sequence number. The fork is caught at
  verification, not at signing. Fix: send the records so every log uses extension proofs.

**v2.7.1** (gap test, see `GAP_REPORT.md`)
- P1 *Shared-lock contention and resource exhaustion*: one part closed. Refused starts no longer write one ledger
  record each (at most 20 a minute, the rest counted), and a witness outage no longer spends the budget.
- P0 *Forged, replayed or mis-scoped approval*: one part closed. Used approvals survive an authority restart when
  the authority has a `state_path`.
- New P2 *Decoy room serves a marked real secret* and *decoy trail is not witnessed*: open, pinned by tests.
- Still needed for every P0: the same attacks run by someone other than the author.

**v2.7.2** (first run on Windows and real Docker, 2026-12-23)
- P1 *Audit rewriting or deletion*: the Windows half of the acceptance evidence is in. The whole suite, off-host
  witness included, passes on Windows 11 (v2.7.2: 689 passed, 0 failed, Docker not running). Still open until the
  witness has run on a second real machine.
- P0 *Untrusted decoy escape into real systems* and *Backend bypasses gateway*: on v2.7.1 all 27 live sandbox
  tests pass against real Docker (Docker Desktop 29.9.3 on Windows 11). v2.7.2 has not been run with Docker yet.
  Not yet run on Windows at all: 3 symlink tests, which need Developer Mode or an administrator shell. gVisor is
  still untested.
- Closed, P2 *Operator misreads the audit answer*: found by an outside functional test of v2.7.1. A system with
  nothing witnessed yet answered False, the same as tampering. `audit_status()` now says `no_receipt_yet`,
  `unchecked` or `failed` with a reason, and a `verified` answer counts the records that have no receipt yet.
  Neither new answer is a pass.
- Noted, not changed: the laboratory gateway (`hardened_gateway20.py`) with NO witness configured still answers
  True from `verify_audit()` for an intact chain, as it has since v2.0. `audit_status()` reports that case as
  `unchecked`. New integrations use `pipeline.ZeroGravity` with a witness.
- Closed: `Run-Tests.cmd` skipped the sandbox tests without saying so unless `ZG_TEST_IMAGE` had been set by hand.

**v2.7.3** (the Docker run v2.7.2 still owed; same code)
- P0 *Untrusted decoy escape into real systems* and *Backend bypasses gateway*: all 27 live sandbox tests pass on
  this code against real Docker (Docker Desktop 29.9.3 on Windows 11), and the whole suite is 716 passed, 0 failed
  there. The live demo locks a turned agent on the bait file and its evidence verifies against the witness.
  Still not run on Windows: 3 symlink tests. gVisor is still untested. Still needed for every P0: the same attacks
  run by someone other than the author.
