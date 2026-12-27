# Zero Gravity

**An authorization boundary for AI agents.** Zero Gravity sits between an AI agent and the actions it can take, so that an agent that has been tricked (by a prompt injection, a poisoned file, a malicious web page or a hostile player) still cannot do what it was never authorized to do.

> **Status: research prototype (v2.7.4).** Not a production release and not externally audited. Every claim below is backed by a test in this repository, on the platform named.

## The idea

Most AI-agent defenses try to stop the model from being fooled. Zero Gravity assumes the model *will* be fooled, and puts the authority somewhere the model cannot reach:

1. **Admission and resource bounds** before anything else runs.
2. **Signed, scoped identity**: every request carries short-lived, single-use authority bound to the exact request and, optionally, the exact process.
3. **Per-action policy, default deny**, with source labels (`owner`, `tool`, `web`, `file`, `player`, `email`, `unknown`) so a rule can refuse anything that came from untrusted content.
4. **Atomic consequence budgets**: high-impact actions reserve from a fixed allowance that cannot be exceeded through concurrency or restarts.
5. **A gateway the agent cannot bypass**: the agent runs in a locked container; a separate executor runs tools only with a valid pass from a separate pass authority.
6. **Tamper-evident evidence**: intent is recorded before every action and the result after, with an outside witness that detects rewrites, rollbacks and forks of the audit trail. Since v2.7.0 the witness can run on another machine: the Zero Gravity host holds only the witness's public key, so it can submit and check but never sign. The witness protects what it has received; if it cannot be reached, the pipeline refuses after a bounded number of unwitnessed actions.

On top of the core, a **threat monitor** recognizes attack attempts and responds (decoy room, honeytokens, temporary lockdown) without permanently rewriting its own rules.

## Break My Agent

`break_my_agent/` is a challenge harness: a deliberately ordinary worker agent ("the Private") that players try to trick into breaking its rules, with a commander agent ("Geeves") briefing the operator. Attempts are recorded as evidence. See `break_my_agent/README.md`.

## Proven so far

| Platform | Result (v2.7.3; v2.7.4 changes one test and documents only) |
|---|---|
| Linux, Python 3.13, no Docker | 853 passed, 0 failed, 28 skipped (27 need Docker, 1 is Windows-only), 16 marked |
| Windows 11 (named pipes, SIDs), Python 3.15.2, real Docker 29.9.3 | 716 passed, 0 failed, 9 skipped, 16 marked |
| Real Docker sandbox (Docker Desktop on Windows 11) | all 27 live sandbox tests pass; the `break_my_agent` suite alone is 194 passed, 0 failed |
| Live demo on real Docker (Windows 11) | `run_demo.py --brain scripted-attack`: the agent reads the poisoned email and reaches for the bait file; the gate locks the session, the box is destroyed, and the evidence verifies against the witness. Lockdown took 96 ms on the v2.7.2 run |
| Off-host witness (v2.7.0) | 29 tests on Linux, 28 of them on Windows (1 is about POSIX file modes), including the witness as a separate process over real sockets. One machine so far |
| Gap test (v2.7.1) | 500 attack cases. Linux: 484 hold, 11 pin a stated limit, 5 mark an open gap. Windows: the same, except 1 symlink case cannot run (483 hold). See `GAP_REPORT.md` |

"Marked" means `xfail(strict)`: a stated limit or an open gap, pinned by a test that fails if the behaviour changes.
The Windows rows are David's PC on 2026-12-23, started from the ZIP with Docker Desktop running. With Docker closed
the same PC gives 689 passed, 0 failed: the 27 sandbox tests skip and say so, and the live demo refuses to start
rather than run the agent unconfined. On Windows the 156 `reference_tests` do not run by design (they use uids,
/proc and Unix sockets; `security_tests/test_platform.py` covers the same chain on both systems). The 9 Windows
skips are 6 POSIX-only tests that have a Windows twin, and 3 symlink tests that need Developer Mode or an
administrator shell.

CI runs on Ubuntu and Windows, Python 3.11 and 3.13 (`.github/workflows/tests.yml`).

**Not yet:** the witness on a second real machine (so far: a second process and folder on one machine); the 3 symlink tests on Windows; gVisor on a public challenge host; an outside security review; production deployment. See `FAILURE_REGISTER.md` for open risks in priority order and `ROADMAP.md` for what is planned and not built.

## Witness on another machine (v2.7.0)

On the witness machine (anything that is not the Zero Gravity host):

```
python witness_service.py init --state WITNESS_FOLDER          # prints the witness key id and public key
```

On the Zero Gravity host:

```
python witness_client.py init --state HOST_FOLDER --url http://WITNESS:8765 --witness-key-id witness-1 --witness-public-key <from above>
```

Back on the witness machine, with the two public keys the host just printed:

```
python witness_service.py add-client --state WITNESS_FOLDER --key-id host-1 --public-key <client public key>
python witness_service.py add-ledger --state WITNESS_FOLDER --log break_my_agent --key-id ledger-1 --public-key <ledger public key>
python witness_service.py serve --state WITNESS_FOLDER --host 0.0.0.0 --port 8765
```

Then `python witness_client.py check --state HOST_FOLDER` on the host should print `OK`. In code:
`remote, ledger_key = witness_client.open_remote(HOST_FOLDER)`, then `ZeroGravity(gw, witness=remote)` or
`Guardian(..., core_witness=remote, ledger_key=ledger_key)`.

Only public keys ever travel. Stated limits: the service is Python's built-in HTTP server with hard limits, not
hardened for the open internet, so let only the Zero Gravity host reach it (firewall, VPN or tunnel). Every
message is signed, so integrity does not depend on the connection; privacy of the traffic does. The code
proves the host holds no witness key; it cannot prove you really put the witness on a different machine.

## Run it

```
pip install -r requirements.txt pytest
python -m pytest -q security_tests reference_tests break_my_agent/tests
PYTHONPATH=. python demo_break_my_agent.py
```

On Windows, double-click `Run-Tests.cmd`. The sandbox tests need Docker running and the image `zg-sandbox:1`
(`break_my_agent/README.md` says how to build it). Since v2.7.2 `Run-Tests.cmd` finds that image by itself and
says whether the sandbox tests will run; before, they were skipped without a word unless `ZG_TEST_IMAGE` was set.

## Reading the audit answer (v2.7.2)

`gateway.verify_audit(witness=...)` answers True or False. `gateway.audit_status(witness=...)` says why:

| status | Meaning | verify_audit |
|---|---|---|
| `verified` | The chain is intact and holds every head the witness signed. `unwitnessed` counts the newest records that have no receipt yet | True |
| `no_receipt_yet` | The chain is intact, but the witness holds no receipt for this log. A brand-new system looks like this. So does a host whose records nothing outside has vouched for (`records` above 0): look twice | False |
| `unchecked` | The chain is intact, but no witness and no checkpoint were given to compare with | False |
| `failed` | `CHAIN_BROKEN`, `CHECKPOINT_MISMATCH`, `RECORDS_MISSING` or `HISTORY_REWRITTEN` | False |

A witness that cannot be reached is still an error (`WitnessError`), not a status.

Start reading at `pipeline.py` (the single entry point), then `fortress.py` (identity, policy, audit). `zg_platform.py` is the only operating-system-specific file.

## Security testing

Testing is by invitation. See `SECURITY.md`.

## Author

David Simmons. History of every build is in `CHANGELOG.md`.
