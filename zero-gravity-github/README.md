# Zero Gravity

**An authorization boundary for AI agents.** Zero Gravity sits between an AI agent and the actions it can take, so that an agent that has been tricked (by a prompt injection, a poisoned file, a malicious web page or a hostile player) still cannot do what it was never authorized to do.

> **Status: research prototype (v2.6.6).** Not a production release and not externally audited. Every claim below is backed by a test in this repository, on the platform named.

## The idea

Most AI-agent defenses try to stop the model from being fooled. Zero Gravity assumes the model *will* be fooled, and puts the authority somewhere the model cannot reach:

1. **Admission and resource bounds** before anything else runs.
2. **Signed, scoped identity**: every request carries short-lived, single-use authority bound to the exact request and, optionally, the exact process.
3. **Per-action policy, default deny**, with source labels (`owner`, `tool`, `web`, `file`, `player`, `email`, `unknown`) so a rule can refuse anything that came from untrusted content.
4. **Atomic consequence budgets**: high-impact actions reserve from a fixed allowance that cannot be exceeded through concurrency or restarts.
5. **A gateway the agent cannot bypass**: the agent runs in a locked container; a separate executor runs tools only with a valid pass from a separate pass authority.
6. **Tamper-evident evidence**: intent is recorded before every action and the result after, with an outside witness that detects rewrites, rollbacks and forks of the audit trail.

On top of the core, a **threat monitor** recognizes attack attempts and responds (decoy room, honeytokens, temporary lockdown) without permanently rewriting its own rules.

## Break My Agent

`break_my_agent/` is a challenge harness: a deliberately ordinary worker agent ("the Private") that players try to trick into breaking its rules, with a commander agent ("Geeves") briefing the operator. Attempts are recorded as evidence. See `break_my_agent/README.md`.

## Proven so far

| Platform | Result |
|---|---|
| Linux | all suites pass |
| Windows 10/11 (named pipes, SIDs) | 171 passed, 7 platform skips |
| Real Docker sandbox | 126 passed, 0 failed |

CI runs on Ubuntu and Windows, Python 3.11 and 3.13 (`.github/workflows/tests.yml`).

**Not yet:** gVisor on a public challenge host; an outside security review; production deployment. See `FAILURE_REGISTER.md` for open risks in priority order.

## Run it

```
pip install -r requirements.txt pytest
python -m pytest -q security_tests reference_tests break_my_agent/tests
PYTHONPATH=. python demo_break_my_agent.py
```

On Windows, double-click `Run-Tests.cmd`. The sandbox tests need Docker.

Start reading at `pipeline.py` (the single entry point), then `fortress.py` (identity, policy, audit). `zg_platform.py` is the only operating-system-specific file.

## Security testing

Testing is by invitation. See `SECURITY.md`.

## Author

David Simmons. History of every build is in `CHANGELOG.md`.
