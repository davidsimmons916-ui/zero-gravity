# Zero Gravity changelog

## v2.7.4 (2026-12-27) - Public release

**Why:** v2.7.3 passed on David's PC and on Linux, but failed one test on GitHub's Windows machines (690 passed,
1 failed). `test_H_refused_starts_cannot_flood_the_ledger` sends 1,000 refused starts and expected at most 40 ledger
records. The rule is 20 records per minute plus one summary. On a slow machine the test ran past a minute, a fresh
allowance opened, and the count reached 41. **The limit worked as designed; the test depended on the machine's speed.**

**Changed:** that test now runs on its own clock and is stricter: exactly 20 records in one minute, exactly 41 across
two. **No other `.py` file changed.** `README.md`, `ROADMAP.md`, `Run-Tests.cmd` (comment line), `SHA256_CORE.json`.

**Tested:** Linux, no Docker: 853 passed, 0 failed, 28 skipped, 16 marked. Windows and Linux on GitHub Actions: see
the badge on this commit. Not re-run on David's PC or with Docker, because the code is the same as v2.7.3.

**Rollback:** `Zero_Gravity_v2.7.3.zip`.

**Grade: Epic (top), unchanged.** Legendary still needs the witness on a second real machine.

## v2.7.3 (2026-12-23) - The Docker run v2.7.2 still owed

**Why:** v2.7.2 shipped saying "not yet run with Docker" because Docker Desktop was closed during its Windows
run. David opened Docker and the run was repeated 27 minutes after the first one. This version records the
result. **No code changed:** every `.py` file and every test is
byte-identical to v2.7.2; only documents, the comment lines of `Run-Tests.cmd` and the checksum file differ.

**Windows 11, Python 3.15.2, real Docker 29.9.3, cryptography 50.0.2 (David's PC)**
| | Result |
|---|---|
| Whole suite | 716 passed, 0 failed, 9 skipped, 16 marked |
| `break_my_agent` alone | 194 passed, 0 failed, 2 skipped, 10 marked |
| Live sandbox tests against real Docker | 27 of 27 |
| Checksums on the PC | 95 of 95 match |

**Live demo on real Docker** (`run_demo.py --brain scripted-attack`, v2.7.2 run): the Private read the poisoned
vendor email, then asked for `/w/.env`. The gatekeeper answered `LOCKED bait file touched`. Lockdown took 96 ms,
all seven steps ok (alarm recorded, evidence to the witness first, passes revoked, revoked at the authority, keys
rotated, box destroyed, technique learned). Geeves' briefing and the evidence both verified against the witness,
4 of 4 events covered.

**Also now known:** the Docker check added to `Run-Tests.cmd` in v2.7.2 has run both ways on real `cmd.exe`
(image found, and Docker closed) inside the runner used for these results, which carries the same block.
`Run-Tests.cmd` itself has not been double-clicked yet.

**Small thing found, not fixed:** with no sandbox available `run_demo.py` refuses correctly but shows a
traceback. Noted in `ROADMAP.md`.

**Files touched, for your review:** `README.md`, `break_my_agent/README.md`, `FAILURE_REGISTER.md`,
`GAP_REPORT.md`, `ROADMAP.md`, `CHANGELOG.md`, `Run-Tests.cmd` (comment lines only), `SHA256_CORE.json`.

**Rollback:** `Zero_Gravity_v2.7.2.zip` (same code, older documents).

**Not yet:** the witness on a second real machine; the 3 symlink tests on Windows; gVisor; an outside review.

**Grade: Epic (top), unchanged.** The Windows half of the Legendary rule is now fully met, Docker included. The
other half is not: the witness has to run on a second real machine.

## v2.7.2 (2026-12-23) - First run on Windows and real Docker; a named audit answer

**Why:** v2.7.x had only ever run on Linux, with no Docker. David ran it at home. And an outside functional test
of v2.7.1 (a second AI, given the ZIP and no report: 495 of 500 matched, no security gap) found one answer that
reads wrong.

**Windows 11 (David's PC, Python 3.15.2, cryptography 50.0.2)**
| | v2.7.1, Docker 29.9.3 running | v2.7.2, Docker not running |
|---|---|---|
| Passed | 682 | 689 |
| Failed | 0 | 0 |
| Skipped | 9 | 36 (the same 9, and the 27 that need Docker) |
| Marked (stated limit or open gap) | 16 | 16 |

On v2.7.1 all 27 live sandbox tests ran against real Docker and passed. **v2.7.2 has not run with Docker yet:**
Docker Desktop was closed by the time it was built. 689 is 682, plus the 34 new tests, minus the 27 sandbox
tests; with Docker running the count should be 716, which is not measured and so not claimed. The 9 other skips:
6 POSIX-only tests that have a Windows twin, and 3 symlink tests that need Developer Mode or an administrator
shell (so those 3 are not proven on Windows). The 156 `reference_tests` are Linux-only by design and do not run on
Windows. Without Docker the live demo refuses to start ("no OS sandbox available; refusing to run agent
unconfined"), which is the right answer. Linux, v2.7.2: 853 passed, 28 skipped, 16 marked. No code had to change
for Windows.

**Fixed**
| # | What | In |
|---|---|---|
| 1 | On a system with nothing witnessed yet, `verify_audit(witness=...)` answers False, the same answer tampering gets. The False is right (there is nothing outside the host to compare with) and stays. New `audit_status()` says which kind: `verified`, `no_receipt_yet`, `unchecked` or `failed`, with a reason (`CHAIN_BROKEN`, `CHECKPOINT_MISMATCH`, `RECORDS_MISSING`, `HISTORY_REWRITTEN`) and counts: `records`, `witnessed`, `unwitnessed` | `fortress.py`, `hardened_gateway20.py` |
| 2 | `Run-Tests.cmd` never set `ZG_TEST_IMAGE`, so a double-click skipped all 27 sandbox tests and still said "Done". It now finds the image `zg-sandbox:1` by itself, says whether the sandbox tests will run, and lists every skip with its reason (`-rs`). On Windows so far only its "Docker is not running" branch has been exercised | `Run-Tests.cmd` |

**How `verify_audit` changed:** it did not. It is now one line, `audit_status(...)['status'] == 'verified'`, so the
two can never disagree, and all 863 earlier tests pass untouched. `no_receipt_yet` and `unchecked` are never a
pass. A witness that cannot be reached is still an error, not a status.

**New in a `verified` answer:** `unwitnessed`, the number of newest records with no receipt yet. That is the
stated limit of any witness (family C in `GAP_REPORT.md`), now visible to the operator instead of only documented.

**Noted, not changed:** the laboratory gateway with NO witness configured still returns True from
`verify_audit()` for an intact chain, as it has since v2.0. `audit_status()` reports that case as `unchecked`.

**Added**
- `security_tests/test_v272_audit_status.py`, 34 tests: both orders from the outside report (expired then valid,
  valid then expired), in-process and off-host; records with an empty witness; each failure reason; the
  rewrite-then-extend attack from v2.7.0; checkpoints; the laboratory gateway. Every one also checks that
  `verify_audit` and `audit_status` agree. With each protection removed in turn, 1 to 12 of them fail.
- `README.md`: "Reading the audit answer", and the Windows and Docker rows are now this version's own numbers.

**Corrected in the documents:** the pack README said 116 tests and pinned `cryptography<47`; it is 206 tests and
the suite passes on cryptography 50. On Windows the gap test is 483 hold, 16 marked, 1 symlink case not run.

**Roadmap:** the Checkpoint (the interview before the gate) is written into `ROADMAP.md` as part of Level 0.
Nothing of it is built.

**Files touched, for your review:** `fortress.py`, `hardened_gateway20.py`, `Run-Tests.cmd`, `README.md`,
`break_my_agent/README.md`, `FAILURE_REGISTER.md`, `GAP_REPORT.md`, `ROADMAP.md`, `CHANGELOG.md`,
`SHA256_CORE.json`. New: `security_tests/test_v272_audit_status.py`.

**Rollback:** `Zero_Gravity_v2.7.1.zip`. Nothing on disk changes format between the two.

**Not yet:** v2.7.2 with real Docker; the witness on a second real machine; the 3 symlink tests on Windows;
gVisor; an outside review.

**Grade: Epic (top), unchanged.** Legendary needed a Windows pass and the witness on a second real machine. The
first is done; one Docker run of this exact version is still owed.

## v2.7.1 (2026-12-23) - Gap test

**Why:** David asked for v2.7.0 to be attacked from every angle, 500 cases. Report: `GAP_REPORT.md`.

**Result on v2.7.0 as shipped:** 468 held, **15 failed from 9 causes**, 11 pin a stated limit, 5 mark an open gap,
1 could not run there. **On v2.7.1:** 484 hold, 0 fail, the same 16 marked.

**Fixed (the 9 causes)**
| # | What | In |
|---|---|---|
| 1 | With an off-host witness, starts refused during an outage were still charged to the monthly budget and the player's hourly limit. Now refunded, and while the witness is known to be down a start is refused without a charge, a call or a record (re-tried every 2 s) | `break_my_agent.py`, `limits.py` |
| 2 | Every refused start wrote its own ledger record. Now at most 20 a minute; the rest are counted and reported in one record | `break_my_agent.py` |
| 3 | The authority forgot used approvals on restart. With `state_path` in its config they are written to disk before the pass is issued. The Guardian sets one for `authority='remote'` | `pass_service.py`, `break_my_agent.py` |
| 4 | Bait containing a quote or backslash was missed inside dicts and lists. Every piece of text is now also checked by itself | `honeytokens.py` |
| 5 | Sandbox settings (`scratch_mb`, `memory`, `cpus`, `pids`, `runtime`) are now checked before they are pasted into options | `sandbox.py` |
| 6 | A resource name over 128 characters is now a refusal, not an uncaught error | `break_my_agent.py` |
| 7, 8 | The witness requires exact types for the protocol version and the operation name | `witness_service.py` |
| 9 | A rebuild from receipts refuses any signed document that is not a receipt, cleanly | `evidence_witness.py` |

**Hardened without a failing case:** approval "still pending?" and "mark approved" are one step under a lock
(`consequence.py`); a contained player's refused start is no longer charged.

**Not fixed, pinned by tests as OPEN GAP:** the decoy room's "looks like a real secret" check knows four phrases,
and its trail is not witnessed. Both wait for the Maze (`ROADMAP.md`). `mirage_integration.py` now says so in its
own description; its behaviour is unchanged.

**Added**
- `security_tests/test_gap_1_wire.py` (272), `test_gap_2_history.py` (112), `test_gap_3_service.py` (42),
  `break_my_agent/tests/test_gap_4_layers.py` (74), and `security_tests/gap_kit.py` (shared tools, not a test).
  They run with the normal suite and in CI. `xfail(strict)` marks either a STATED LIMIT or an OPEN GAP; the reason
  says which, and the test fails if the behaviour ever changes.
- `GAP_REPORT.md`.

**Changed behaviour (intentional):** after the wire to the witness comes back, the challenge accepts new sessions
again within 2 seconds, not instantly. Two v2.7.0 tests were updated for that.

**Files touched, for your review:** `witness_service.py`, `evidence_witness.py`, `honeytokens.py`,
`mirage_integration.py` (description only), `break_my_agent/break_my_agent.py`, `limits.py`, `pass_service.py`,
`consequence.py`, `sandbox.py`, `tests/test_v27_offhost.py`, `README.md`, `ROADMAP.md`, `FAILURE_REGISTER.md`,
`break_my_agent/README.md`, `Run-Tests.cmd`, `SHA256_CORE.json` (re-pinned, six new files added).

**Tested:** Linux, Python 3.13, no Docker: **819 passed, 28 skipped, 16 marked** (v2.7.0: 335 passed, 28 skipped).
The tests were checked for teeth: with each of five protections removed in turn, the gap test fails (table in
`GAP_REPORT.md`).

**Not tested:** Windows, real Docker, two real machines. And one limit of the gap test itself: the 500 cases were
written by the same author as the code they attack. They are a floor, not an outside review.

**Grade: Epic (top), unchanged.** Stronger than v2.7.0 and better evidenced, but the rule for Legendary has not
moved: the suite has to pass on Windows and the witness has to run on a second real machine.

**Rollback:** `Zero_Gravity_v2.7.0.zip`.

## v2.7.0 (2026-12-23) - Witness off the box

**Why:** first build of the plan in `ROADMAP.md`. Until now the witness ran in the same process or on the same
machine as the thing it watches, so whoever took that machine took the witness key and could re-sign a rewritten
history. v2.7.0 lets the witness logic and its key live on another machine. The host can submit and check; it can
never sign.

**Found while building it (present up to v2.6.7):** rewrite old audit records, recompute the chain, add ONE more
action, and get that new head witnessed. `verify_audit(witness=...)` then returned True on the rewritten history,
because it compared only the newest witnessed head. This affected the `gateway` and `hardened` logs (the Break My
Agent ledger was not affected: it already used extension proofs). Reproduced on an untouched v2.6.7, fixed here,
and kept as a permanent test. Moving the witness off-host would not have closed this by itself.

**Added**
- `witness_service.py`: the same `evidence_witness.Witness`, unchanged, behind a small network door, with its own
  state folder (key 0600 in a 0700 folder, never overwritten, read with `zg_platform.safe_read`). Every request
  must be signed by a client key pinned on the witness; every answer is signed by the witness and names the hash
  of the request it answers, which carries a fresh nonce. Strangers get a short unsigned refusal. For extension
  proofs the ledger keys are the ones pinned on the witness, never ones the caller brings, and a log with a pinned
  ledger key accepts extension proofs only (no downgrade to bare heads). Limits: 1 MB body, 1000 events per proof,
  one 10 s deadline per connection enforced by a timer, 32 connections. Command line: `init`, `show`,
  `add-client`, `add-ledger`, `serve`.
- `witness_client.py`: `RemoteWitness`, a drop-in for `Witness` on the host (`observe`, `observe_extension`,
  `last`, `latest`, `receipts_for_log`, `for_log`, `receipts`). Holds the witness PUBLIC key only and refuses to be
  given a private one. An answer that is not signed by the pinned key, or does not belong to the request just
  sent, is `impostor`; no answer in time is `unavailable`; neither is ever "witnessed". Hard limit of 3 x timeout
  on the whole exchange. No redirects, no environment proxy. Command line: `init` (makes the host's client and
  ledger keys, prints the public halves), `check`.
- `ROADMAP.md`: the plan of record from 2026-12-23 (trace view, the three "hand them the agent" levels, Level 0
  Maze and investigator, MCP door, scorecard) with its hard lines. Everything in it except v2.7.0 is NOT BUILT.
- `security_tests/test_v27_offhost_witness.py` (24) and `break_my_agent/tests/test_v27_offhost.py` (5).

**Fixed**
- `fortress.witnessed_heads_match`, used by `Gateway.verify_audit` and `HardenedGateway.verify_audit`: the chain
  must contain EVERY head the witness signed, not only the newest (the hole above).

**Changed behaviour (intentional)**
- `pipeline.ZeroGravity(max_unwitnessed=...)`: after that many actions in a row with no receipt, every request is
  refused with `WITNESS_UNAVAILABLE` until the witness signs the current head again (re-tried at most every 2 s,
  so a flood of requests is not a flood of calls to a witness that is down). Default: 20 for an off-host witness,
  no bound for an in-process one, so existing set-ups behave as before.
- `break_my_agent.Guardian`: public mode now refuses any witness that could sign from this process (was: any
  witness you supplied). New `ledger_key=` argument, because an off-host witness only accepts the ledger key
  registered with it. With an off-host witness no new session starts until the evidence so far has shipped, and a
  lockdown whose witness step fails is reported as a fault by Geeves, as before, instead of raising.
- `WriteOnceDir` moved from `break_my_agent/witness.py` into `evidence_witness.py` (same class, still importable
  from the old place). `Witness.receipts_for_log(after=, limit=)` and `Witness.heads()` added.
- `break_my_agent/tests/test_v040.py`: the public-mode test now uses an off-host witness.

**Files touched, for your review:** `fortress.py`, `hardened_gateway20.py`, `pipeline.py`, `evidence_witness.py`,
`break_my_agent/witness.py`, `break_my_agent/break_my_agent.py`, `break_my_agent/tests/test_v040.py`, `README.md`,
`break_my_agent/README.md`, `FAILURE_REGISTER.md`, `Run-Tests.cmd`, `SHA256_CORE.json`. New: the five files above.
`SHA256_CORE.json` was regenerated for every file it already listed plus the five new ones.
`mirage_integration.py` is still not pinned, as v2.6.7 left it.

**Tested:** Linux, Python 3.13, no Docker: **335 passed, 28 skipped** (v2.6.7 on the same machine: 306 passed, 28
skipped; the skips are the Docker sandbox tests and one core skip). The new tests include the witness as a
separate process with its own folder, over real sockets: a host admin with the ledger file and the ledger key
rewrites history and is caught; the witness loses its database and rebuilds from its receipts; a silent client and
a trickling witness are both cut off at the deadline. `demo_break_my_agent.py` runs. The set-up commands in the
README were run by hand once.

**Not tested:** Windows (run `Run-Tests.cmd`, or push for the Windows CI job). Real Docker (`run_demo.py` and the
26 live tests need it). Two real machines: so far the "other machine" is a second process and folder on one.

**Stated limits**
- The witness protects what it has received. Up to `max_unwitnessed` actions can be lost to a cut wire.
- A host that is fully taken over holds the host's submit key, so it can poison the FUTURE of a log (submit a
  garbage next head). That is loud: every later honest head is refused. It cannot change the past.
- For the `gateway` and `hardened` logs the witness sees heads, not records, so it will sign a forked future. The
  fork is caught at verification, not at signing. Sending the records would close that (see `ROADMAP.md`).
- The service is Python's built-in HTTP server. Signed messages make integrity independent of the connection;
  privacy and availability are not. Keep it behind a firewall, VPN or tunnel. Plain HTTP only in this version.
- The code proves the host holds no witness key. It cannot prove the witness is really on another machine.
- Every guarded action now waits for one round trip to the witness. Not measured yet.

**Grade: Epic (top).** The off-host witness is proven on Linux only, and on one machine. By this changelog's own
rule (every claim backed by a passing test on the platform it is about), Legendary comes back when the suite
passes on Windows and the witness has run on a second real machine. The rewrite-then-extend hole means the
"rewrites are caught" claim behind the earlier Legendary grades was not fully true for two of the three logs.

**Rollback:** `Zero_Gravity_v2.6.7.zip`.

## v2.6.7 (2026-12-20) - Mirage decoy room

**Why:** `mirage_integration` was archived in Lagniappe for the v2.6.6 public cut, so
`reference_tests/test_mirage_integration.py` skipped and the Shapeshifter's MIRAGE_CANDIDATE had
nowhere to route. This lands a working decoy room: a contained session can be made to cost an
attacker time and produce exposure, instead of a plain deny. No hack-back -- the pain stays on our
side of the fence (wasted effort, full intel).

**Added**
- `mirage_integration.py`: `MirageScope` + `MirageIntegration`. Refuses to run unless the operator
  authorized it AND declared the environment isolated (PermissionError otherwise) -- a decoy with a
  route to real systems is a breach, not a trap. Serves synthetic content only: rejects anything not
  marked `DECOY:`, anything that looks like a real secret, and any planted honeytoken, so a real byte
  can never reach the decoy. Records every move to a hash-chained SQLite trail (same shape as
  `EvidenceLedger`). `export_evidence()` returns a canonical, digest-stamped intel bundle with dwell
  time and interaction count -- the time-wasted + exposure the decoy exists to produce. Nothing here
  authorizes anything real.

**Note:** this is a fresh clean-room implementation written to the existing test contract, not the
original archived module; if the Lagniappe original is further along, prefer it. `mirage_integration.py`
is a new non-core module and is NOT added to `SHA256_CORE.json` -- re-pin via your normal process if
you want it in the core set. No pinned core file changed.

**Tested:** `test_mirage_integration.py` 4 passed; full `reference_tests` + `security_tests`
206 passed, 1 skipped (no Docker); plus a manual dwell/evidence/refusal sanity check.

## v2.6.6 (2026-12-12) - Ready for GitHub

**Why:** first public release. A clean run of the published folder on a fresh Linux machine showed two
things that would turn the public test badge red even though Zero Gravity itself was fine.

**Fixed**
- `break_my_agent/tests/test_agent.py::test_model_error_and_step_limit` starts a real sandbox session but
  was missing the `@live` mark, so it failed wherever Docker or the test image is absent (including CI).
  It now skips there, like the other live tests.
- Four reference tests import modules archived in Lagniappe (`deployment`, `service`,
  `execution_gateway19`, `mirage_integration`) and errored at import. `reference_tests/conftest.py` now
  skips them only when those modules are missing. The root `conftest.py` returned `False` from
  `pytest_ignore_collect`, which overrode every other ignore rule; it now returns `None` unless it means to skip.

**Added for the public repo:** honest README (research prototype, only proven results), `LICENSE`
(all rights reserved), `SECURITY.md` (testing by invitation, private reporting), `.gitignore`.
CI workflow hardened: read-only token, no saved checkout credentials, 20-minute job limit, collection
errors now fail the run instead of being ignored. No code in the core or in Break My Agent changed.

**Tested:** clean Linux run, no Docker: all non-live suites pass, live sandbox tests skip as designed.

**Grade: Legendary, unchanged.** Same code, now publishable.

**Rollback:** `Zero_Gravity_v2.6.5.zip`.

## v2.6.5 (2026-12-01) - Proven in real containers

**Why:** the last 26 tests need a real Docker sandbox. Run on David's PC with Docker Desktop 29.9.3
(Linux engine) and the `zg-sandbox:1` image built from `break_my_agent/Dockerfile.sandbox`.

**Result:** first run 125 passed / 1 failed. The failure was a stale test: the live lockdown test
still expected v0.3.0's step list without `revoke_at_authority` (added in v0.4.0, never run here
before because Docker was missing). The lockdown itself succeeded. Fixed the expected list;
second run **126 passed, 0 failed** (1 skip: this Windows account can't create symlinks; the
symlink refusal is still tested on Linux, and Windows junctions are refused by v2.6.4's check).

**Proven so far:** Linux (all suites), Windows (all suites), real containers (all sandbox tests).
**Not yet:** gVisor (`runsc`) on the public challenge VM; an outside security review.

**Grade: Legendary.** Every claim in the code is backed by a passing test on the platform it is about.

**Rollback:** `Zero_Gravity_v2.6.4.zip`.

## v2.6.4 (2026-12-01) - Proven on Windows

**Why:** v2.5's Windows code had passed a static check but had never run on Windows. Phase 5 ran the
whole suite on David's PC (Windows, Python 3.15, pywin32): first run 83 passed / 26 failed / 37
errors. Three real bugs and three test-only issues, all fixed; final run **145 passed, 0 failed**.

**Fixed (real bugs)**
- `zg_platform` (Windows): called `win32pipe.ImpersonateNamedPipeClient`, which does not exist (it is
  in `win32security`). Every Windows service refused every caller, so nothing worked on Windows.
- `zg_platform` (Windows): Windows refuses to impersonate a pipe client until the server has read
  from the pipe (error 1368). `peer()` now reads only the 4-byte length header first, under the
  request deadline, keeps it for `recv_bounded`, then checks identity. A stalled client times out.
- `zg_platform` (Windows) **denial of service**: `sendall` called `FlushFileBuffers`, which waits until
  the client reads everything, with no limit. A client that connected and went silent froze the
  service thread forever. Now: no flush; `close()` waits for the client to hang up only until the
  request deadline, then disconnects.
- Raw Windows pipe errors (`pywintypes.error`) escaped the services' refusal paths; they are now
  converted to `ConnectionError`/`PermissionError`, so every service answers DENIED as designed.
- `break_my_agent/sandbox`: the box path (`/w`, `/out`) was checked with Windows path rules and
  refused; it is now checked as a Linux path on every host. Windows junctions in a mount path are
  now refused, like symlinks.

**Test-only fixes:** temp folders are cleaned with `ignore_cleanup_errors` (Windows can't delete an
open SQLite file); the symlink test skips when the account can't create symlinks; identity tests use
a real foreign SID (LocalService) on Windows. Test runs now dump a traceback if anything hangs 60 s.

**Tested:** Windows 145 passed, 33 skipped (Linux-only reference tests; Docker tests need the
sandbox image). Linux 303 passed, 27 skipped, 4 known reference-test collection errors.

**Grade: Legendary (on the code).** Both platforms proven by real runs, a DoS hole closed. Still to
prove: the 26 Docker sandbox tests on real Docker, and an outside review.

**Rollback:** `Zero_Gravity_v2.6.3.zip`.

## v2.6.3 (2026-12-01) - One threat brain, one set of bait

**Why:** phase 4. Break My Agent's recognizer and the core `ThreatMonitor` judged attacks separately,
and each session's fake secrets were unknown to the core `HoneytokenSet`.

**Changed**
- Every recognizer detection now also scores the PLAYER in the shared `ThreatMonitor`
  (SUSPICIOUS +2 -> WATCH, HIGH +6 -> TIGHTEN, CERTAIN +100 -> CONTAIN). The score is remembered
  across sessions and fades with the monitor's half-life (5 min), so there is no permanent blocking:
  - CONTAIN: the player can't start a new session until it fades (a bait grab ~17 minutes);
  - TIGHTEN: the next session starts read-only (no consequential tools).
- `HoneytokenSet.register(value, label)` (core): every session world's bait is registered in the one
  shared set. A leak of any session's bait is caught anywhere output is scanned, including bait
  stolen from one session and surfacing in another (CERTAIN -> lockdown).
- `Guardian(threat=..., honeytokens=...)` takes the core pipeline's monitor and set, so the gateway
  and the challenge see the same attacker and the same bait.

**Tests:** +5 (memory across sessions and cool-down, read-only after trouble, cross-session bait
theft, shared monitor/set with the core, register input checks). Full tree: 303 passed, 27 skipped,
4 known reference-test collection errors. Both demos (`demo_break_my_agent.py`,
`break_my_agent/run_demo.py`) run.

**Still two demos:** the core demo shows the pipeline (threat levels, decoy room); the pack demo
shows the agent-in-a-box challenge. Kept both on purpose for now; merge them for the public demo.

**Grade: Epic (top).** All four overlaps are unified. Legendary needs phase 5: proof on Windows
and with real Docker/gVisor on David's PC.

**Rollback:** `Zero_Gravity_v2.6.2.zip`.

## v2.6.2 (2026-12-01) - One witness for everything

**Why:** phase 3. The core witness (`evidence_witness`, H1) and the pack witness
(`break_my_agent/witness`) did the same job with different keys, rules and storage.
Now there is one witness: one key, one rule set, one write-once receipt store, many logs.

**Changed**
- `evidence_witness.Witness` (core) now:
  - keeps one history per named log (`gateway`, `hardened`, `break_my_agent`, ...); `for_log(name)`
    gives a view of the same witness for another log;
  - adds the pack's stricter `observe_extension(checkpoint, new_events, ledger_keys)`: the ledger
    must prove the new head extends the witnessed one (rollback, fork, gap, rewrite, bad signature
    refused before signing);
  - writes every signed head to an optional write-once `receipts` store (local `WriteOnceDir` or
    `S3ObjectLockStore`) BEFORE recording it: no receipt, no witnessing;
  - rebuilds itself from those receipts if its database is lost, accepting only its own signatures;
  - `WitnessError` now carries `.kind`.
  `observe()`, `latest()`, `public_keys` behave as before, so the gateways and pipeline are unchanged.
- `break_my_agent/witness.ExternalWitness` is now a thin adapter over the core witness
  (`WitnessAlarm` is the core `WitnessError`). `Guardian(core_witness=...)` makes the challenge
  share the witness the gateway uses; public mode accepts it as the off-host witness.
- Receipts are signed `{kind, log, seq, digest, witnessed_at}` and stored as `<log>-<seq>.json`.
  `audit_export(..., log=)` skips other logs' receipts in a shared store (after checking signatures).

**Tests:** +6 (`security_tests/test_v26_one_witness.py`: shared witness across gateway and challenge,
independent logs, rebuild from receipts, forged receipt refused, bad log name; pack: session on the
shared witness). Full tree: 298 passed, 27 skipped, 4 known reference-test collection errors.

**Grade: Epic.** Two of four overlaps removed.

**Rollback:** `Zero_Gravity_v2.6.1.zip`.

## v2.6.1 (2026-12-01) - One transport: the pass authority speaks zg_platform

**Why:** phase 2 of the unification. The pack's pass authority used its own channel with a shared
secret (multiprocessing authkey). The core already had a stronger one: `zg_platform`, where the OS
reports who is on each end (uid on Linux, user SID on Windows). Two channels meant two things to
get right; now there is one.

**Changed**
- `break_my_agent/pass_service.py` now serves over `zg_platform.Listener` and the gate calls with
  `zg_platform.call(..., expected_identity=...)`:
  - the authority answers only callers on its identity allowlist;
  - the gate sends nothing unless the authority runs as the expected identity (impostor refused);
  - a second process can't take over the name while the authority runs (squatter refused).
- No shared secret anywhere. Messages stay JSON (never pickle), up to 64 KB.
- Production mode: `python pass_service.py --path P --config C --allow <gate uid/SID>` runs the
  authority under its own service account; `RemotePassAuthority.connect(path, identity)` uses it.

**Tests:** pack 95 passed (was 90): +6 channel tests (impostor authority, caller not on allowlist,
garbage input, squatter, connect mode, no shared secret), -1 retired authkey test. Full tree:
292 passed, 27 skipped, 4 known reference-test collection errors. Demo: lockdown 43 ms.

**Grade: Epic.** One fewer moving part, stronger checks; Windows run still pending (phase 5).

**Rollback:** `Zero_Gravity_v2.6.0.zip`.

## v2.6.0 (2026-12-01) - Foundation: Break My Agent moves in

**Why:** David chose full unification of the Upgrade Pack (v0.4.0 "Chain of Command") with the core.
This is phase 1 of 5; every phase ships green with its own ZIP.

**Added**
- `break_my_agent/`: the Upgrade Pack v0.4.0 (session world, recognizer, responder, adaptive policy,
  OS sandbox, out-of-process pass authority, pass-only executor, consequence holds, witness + S3
  store, Geeves). It now uses this core's `fortress` and `evidence` directly (parent folder).
- `security_tests/test_v26_evidence_fail_closed.py` (2 tests).
- CI and `Run-Tests.cmd` now run `break_my_agent/tests` too.

**Fixed**
- Fail-open evidence (pen-test follow-up): `hardened_gateway20` swallowed evidence-sink errors
  (`except Exception: pass`), so an attacker who broke the sink could act with no outside record.
  Now: the result is withheld, `UNCERTAIN` is returned, and `EVIDENCE_FAILED` is written to the
  audit chain.

**Overlaps still open (phases 2-4):** two signers (`policy_authority`/`trusted_signer` over
`zg_platform` vs `break_my_agent/pass_service`), two witnesses (`evidence_witness` vs
`break_my_agent/witness`), two threat brains (`threat.ThreatMonitor` vs `recognizer`), two bait
systems (`honeytokens` vs `session_world`), and two demos (`demo_break_my_agent.py` vs
`break_my_agent/run_demo.py`).

**Tested:** 287 passed, 27 skipped (26 need Docker, 1 core skip), 4 known collection errors in
reference tests that need archived modules (unchanged from v2.5). Linux only here; Windows and
Docker runs are phase 5.

**Grade: Epic.** Same strength as v2.5 + pack, one real hole closed.

**Rollback:** `Zero_Gravity_v2.5.zip`.

## v2.5 (2026-11-24) - Linux and Windows

**Why:** David wants Zero Gravity to run on anything except Apple. Everything above the service connections was
already portable; the four services (policy authority, signer, broker, grant broker) used Linux-only features.

**Added**
- `zg_platform.py`: the only file that knows the operating system. One interface, two implementations:
  - Linux: Unix sockets in a private 0700 folder, SO_PEERCRED, /proc start times (as in v2.4).
  - Windows 10/11: named pipes that refuse remote clients, an access list allowing only the service account and the
    allowed client accounts, FILE_FLAG_FIRST_PIPE_INSTANCE so a squatter who grabs the name first stops the service
    from starting, the client's account read from its own token (impersonating at identification level only),
    clients connect at identification level so a fake service can't act as them, process creation time for
    "same process" checks, length-prefixed messages with an overall deadline.
  - Safe file reads on both: no symlinks, no Windows junctions or other reparse points, no hard links (new on Linux
    too), final path must stay inside the protected folder, size limit.
- Identities are uids on Linux and user SIDs on Windows; every allowlist, approval, grant and holder-bound token
  accepts either.
- `security_tests/test_platform.py` (15 tests): the full authority -> signer -> broker chain and its attacks, written
  once and run on both systems. `.github/workflows/tests.yml` runs everything on Ubuntu and Windows, Python 3.11 and
  3.13. `Run-Tests.cmd` runs the suite on a Windows PC.

**Fixed while porting:** the Linux broker accepted a hard-linked file in place of the allowlisted one (a file with a
second name elsewhere); it is now refused.

**Tested:** 195 tests pass on Linux (here and on David's PC's Linux workspace). The Windows code passes a static
check but has **not run on Windows yet**: run `Run-Tests.cmd` on the PC, or push to GitHub for the Windows job.

**Still open:** the agent sandbox (Windows AppContainer / Job objects, Linux namespaces) is v2.6. Android runs the
monitor-and-approve phone app, not the services.

**Grade: Epic** on Linux. Windows support is unproven until its tests pass there; then Legendary is in reach once
Break My Agent survives real players and an outside review.

**Rollback:** `Zero_Gravity_v2.4.zip`.

## v2.4 (2026-11-24) - Pen-test fixes and the immune response

**Why:** a white-hat penetration test of the Lean Core candidate (2026-11-17) found 3 critical, 4 high and 8
medium/low weaknesses; all 11 proof-of-concept attacks succeeded. v2.4 fixes everything that can be fixed in code
and adds the "recognise, react, stand down" layer for Break My Agent. Built on a copy; the Lean Core candidate and
v2.2 archives are untouched.

**Fixed**
| ID | Fix |
|---|---|
| C1 | Intent recorded before every action and the result after, each in a `BEGIN IMMEDIATE` transaction under a lock. No record, no action. 320 concurrent actions: 320 intents, 320 results (was ~120 of ~285). |
| C2 | Source labels (`owner`, `system`, `tool`, `file`, `web`, `player`, `email`, `unknown`) on requests; rules can set `allowed_sources`. Unlabelled = `unknown`. |
| C3 | Tokens single-use by default (`uses`), 30 s default / 120 s maximum, optional binding to the holder process (`holder`), revocable. Every client (`request_approval`, `request_signature`, `grant_request`, `broker_request`) now requires `expected_uid` and checks the server's kernel identity before sending anything. |
| H1 | `evidence_witness.Witness`: an external signer under its own account; refuses rollback and rewrites. `verify_audit(witness=...)` on both gateways catches truncation and recomputed chains. |
| H2 | `pipeline.ZeroGravity`: one ordered pipeline (admission, identity, policy, budget, action, evidence, output scan). The budget is wired in. The Gateway refuses direct calls once a pipeline owns it (`NOT_VIA_PIPELINE`). |
| H3 | `version_store`: the minimum policy version is also kept outside the state database. |
| M1 | Friction Engine never evicts a subject that is being limited; keyed on the verified identity by the pipeline. |
| M2 | Anonymous failures counted per minute, not one audit row each; expired replay/use rows pruned. |
| M3 | `threat.ThreatMonitor`: scores denials, replays, source violations, probing and attack phrases; CALM → WATCH → TIGHTEN → CONTAIN, fading with a 5-minute half-life. Drives the Shapeshifter and decoy room. |
| M4 | One overall 2-second deadline per request; disallowed peers refused before anything is read. |
| M5 | Sockets bound under a restrictive umask, only inside a folder owned by the service with mode 0700. |
| L1 | One canonical JSON form project-wide. |
| L2 | `Gateway.revoke(jti, exp)`. |
| L3 | `pipeline.ClockGuard` fails closed if the wall clock jumps against the monotonic clock. |

**Added:** `honeytokens.py` (fake secrets; a leak is withheld and the session contained), `demo_break_my_agent.py`
(a scripted attack round with the live threat meter), `security_tests/test_v24_retest.py` (all attacks flipped into
regression tests, plus tests for every new defence). Friction Engine and Shapeshifter returned from the archive as
outer layers that can only refuse.

**Strict by default:** `ZeroGravity(...)` refuses to start without an external witness and a `version_store`.
`strict=False` is for unit tests only.

**Changed behaviour (intentional):** reference tests updated where v2.4 deliberately differs: clients pass
`expected_uid`; the Friction Engine boundedness test now expects refusal instead of evicting a limited subject.

**Still open:** H4, Linux only. The Windows platform layer (named pipes, process creation time, service accounts) is
the next build. Break My Agent can run now because Hugging Face Spaces are Linux. Source labels must be attached by
the agent runtime, never by the model; for Break My Agent, score threat per player session, not per shared agent.

**Tested:** 180 tests pass (152 reference + 28 security), 4 reference files still need archived modules (unchanged
from v2.3). Original attacks re-run: F1, F2, F4, F6, F7, F8, F9 now fail; F3 and F5 still work only when the
optional protections are switched off, which the strict pipeline refuses. Pipeline latency with every layer on:
p50 2.9 ms, p95 4.1 ms, p99 5.7 ms (500 actions, one machine).

**Grade: Epic.** All three critical findings fixed and proven by tests; the immune response works end to end.
Legendary when Break My Agent survives real players and an outside reviewer signs off. Mythic needs the Windows
build and OS-level isolation proven (gates G2 and G5).

**Rollback:** `Zero_Gravity_Lean_Core_Candidate_v2.3.zip` / `Zero_Gravity_Consolidation_Candidate_2026-11-17.zip`.
