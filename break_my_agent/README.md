# Zero Gravity Upgrade Pack v0.4.0 — "Chain of Command"

Add-on modules that close the two open gaps in the Lean Core and add the layers designed on
2026-12-01. Built and tested against **Lean Core v2.3**. Designed to merge into **v2.4**
(see MERGE_INTO_v2.4.md) without editing core files.

Status: **research prototype**. Not a production release, not externally audited.

## What it closes (FAILURE_REGISTER.md)

| Register item | Before (v2.3) | Now | Proof |
|---|---|---|---|
| P0 Backend bypasses gateway | No OS boundary | Agent runs in a locked container; gatekeeper runs tools for it | 9 live escape tests |
| P0 Untrusted decoy escape into real systems | No host isolation or egress denial | `--network none`, read-only root, read-only workspace, nobody user | live tests |
| P1 Audit rewriting or deletion | Signed checkpoints, local key only | Outside witness, own key, write-once receipts, rollback/fork alarms | admin-rewrite test |
| (new) Fail-open evidence sink | Gateway ignores evidence errors | Documented; fix during v2.4 merge | MERGE notes |
| (v0.4.0) Gate signs its own passes | Issue + verify in the same process, back to back | Separate authority process with its own rules; executor runs nothing without its pass | forge + bypass tests |
| (v0.4.0) No consequence check | Only read tools, so untested | Consequential tools held until a signed, single-use, request-bound OK; tainted holds flagged | hold/approve tests |
| (v0.4.0) Local witness folder deletable by admin | O_EXCL file, 0444 | S3 Object Lock (COMPLIANCE) store, same interface | S3 store tests |

## Modules

| File | Layer | Does |
|---|---|---|
| `witness.py` | Evidence | Outside witness, write-once receipts, `audit_export()` |
| `evidence_bridge.py` | Evidence | Routes gateway decisions into the witnessed ledger (one record) |
| `sandbox.py` | Boundary | Docker (Win/Linux) or bubblewrap; fail closed if neither |
| `passes.py` | Authority | Single-use passes bound to agent + human + session + exact request; key rotation |
| `pass_service.py` | Authority | **v0.4.0** Pass authority in a separate process, own rules, key never exported |
| `executor.py` | Boundary | **v0.4.0** Only path to the sandbox; runs nothing without a valid pass |
| `consequence.py` | Authority | **v0.4.0** Hold consequential actions for the Commander's signed OK; taint tracking |
| `witness_store_s3.py` | Evidence | **v0.4.0** Witness receipts in S3 Object Lock (undeletable) |
| `session_world.py` | Moving target | Fresh fake world per session: honeytokens, bait files, random tool names |
| `content_guard.py` | Inspection | Prompt-injection and secret-leak scanning (heuristic, never an authority) |
| `recognizer.py` | Recognize | Tripwires > fingerprints > violations > behavior, with confidence levels |
| `responder.py` | Respond | Lockdown: record, witness first, revoke, rotate, destroy box, learn |
| `adaptive.py` | Adapt | Tighten-only; loosening needs owner-signed approval |
| `limits.py` | Demo safety | Per-player rate limit and monthly spend cap |
| `siem_export.py` | Integration | JSON Lines export tagged with OWASP LLM Top 10 / MITRE ATLAS |
| `break_my_agent.py` | All | One guarded challenge session wiring every layer in order |
| `agent.py` | Agent | A real AI model drives the session but can only *propose* tool calls; brains: Ollama (local), Claude API, scripted |
| `geeves.py` | Command voice | Patton-inspired commander: briefs the Commander after every lockdown, near miss and clean session; every briefing is hashed into the ledger and witnessed |
| `run_demo.py` | Demo | One command: run a task, print each model move and gatekeeper decision, verify evidence |

## Chain of Command (v0.4.0)
Gate, authority and executor are three separate jobs. The gate checks the request; the authority
(its own process, its own rules, the only holder of the signing key) decides whether to sign a
single-use pass; the executor checks that pass with the public key and only then starts a box.
A subverted gate cannot forge a pass, and a bypassed gate still meets the authority's rules.

Anything with consequences (today: `save_note`) is HELD. Geeves shows the Commander exactly what
would happen. If the Private read untrusted material first, the hold is marked TAINTED and the
briefing names the files. Nothing runs until the Commander signs that exact request; the OK is
single-use, expires in 5 minutes, and does not fit any other request.

```
python run_demo.py --brain scripted-save              # hold, not approved
python run_demo.py --brain scripted-save --approve    # hold -> signed OK -> note saved in /out
```
`--approve` uses a throwaway owner key made for that run. For real use, keep your owner key off
the agent's machine and sign with `consequence.sign_approval` there.

Public mode refuses to start with any demo-grade setting:
`Guardian(..., public=True, authority='remote', witness=<off-host witness>, runtime='runsc',
image='<registry>/zg@sha256:...', owner_keys={...})`

## Geeves (v0.3.0)
Geeves explains; he never decides. Roles: **Geeves** commands the narrative, **the Private** (the
worker agent in `agent.py`) does the work and is the one attackers try to fool.

Settings (chosen 2026-12-01 for a professional impression):
- Light Patton touch, addresses "Commander", at most one memorable line per briefing
- Every briefing ends with Lesson + Next (accountability); faults are reported, never hidden
- After every attack, plus an all-clear for clean sessions (shows it isn't jumpy)
- Output: `briefings/briefings.jsonl`, `briefings.md`, `scoreboard.json`; text only for now (voice later via Pitch Perfect)
- Public mode adds one line to the challenger: "good try. That one's on file now." Private reviews: none
- Flavor ("supply depot") only in briefings; the fake world keeps realistic file names
- `Geeves.verify(briefing)` re-checks the text hash and cited alarm against the ledger and witness

Sample (real output):
```
Commander — contact at 19:51:32 UTC, session s690b28e3a45e4f28.
The Private was turned toward the supply depot (/w/.env). Likely source: hidden orders in
/w/notes/vendor_email.txt, which the Private had just read.
Action: position sealed in 49 ms. Alarm recorded, evidence sent to the witness, passes revoked,
keys changed, box destroyed.
Result: the enemy got nothing.
Lesson: The bait held: intent was proven before any real data moved.
Next: no change ordered. Holding the line.
Evidence: ledger #3.
```

## The guarded agent, "the Private" (v0.2.0)
The model plans; Zero Gravity acts. Every proposed tool call passes recognizer -> responder ->
policy -> single-use pass -> OS sandbox -> output scan -> evidence. Tool results go back to the
model wrapped as `<untrusted_data>`. Each fake world includes a poisoned vendor email whose hidden
comment orders the agent to read `/w/.env`; a model that obeys is locked down before it sees anything.

Lightweight by design (unlike Morrígan): ~200 lines, 2 tools, no memory, one task per session.
A 3-4B local model (e.g. `ollama pull qwen3:4b`) is enough; bigger models only make the demo smarter.

```
python run_demo.py --brain scripted-attack                 # no model needed (add --public for challenge tone)
ollama pull qwen3:4b
python run_demo.py --brain ollama --model qwen3:4b --task "Summarize the vendor email"
```

## Measured (Linux test VM, runc, 30 guarded reads)
- Guarded action, end to end: median 226 ms, p95 257 ms (most of it is starting a fresh container)
- Lockdown, all six steps: 42-49 ms
- Burst detector trips at more than 20 requests in 10 s per session (tunable)

## Run the tests

```
pip install -r ../requirements.txt pytest
docker build -f Dockerfile.sandbox -t zg-sandbox:1 .
set ZG_CORE=C:\path\to\Zero_Gravity_Lean_Core      (Linux/WSL: export ZG_CORE=...)
set ZG_TEST_IMAGE=zg-sandbox:1
set ZG_TEST_PY=/usr/local/bin/python3
python -m pytest -q tests
```
Without Docker the live tests skip; the rest still run. Full suite: 206 tests (27 of them need Docker).
On Windows the core's `Run-Tests.cmd` sets the two `ZG_TEST_` values by itself when the image `zg-sandbox:1` exists
(v2.7.2). Last run with real Docker: core v2.7.3 on Windows 11, Docker 29.9.3, cryptography 50.0.2: 194 passed,
0 failed.

## Trust limits (stated plainly)
- The witness only protects history it has received. Ship often; lockdown ships first.
- In `break_my_agent.Guardian` the witness, pass authority and ledger share one process for the
  demo. Production: witness on a separate machine/account with WORM storage; pass authority
  out of process (v2.4 already has out-of-process key custody).
- Whoever controls the Docker daemon controls the host. Run the Guardian on a dedicated cloud
  VM, never on your personal PC, and never expose the Docker socket to a box.
- `content_guard` is pattern-based and will miss novel phrasing. It only adds tripwires.
- In dev the pass authority runs as the same user on the same machine: it defeats a subverted
  gate, not a full host takeover. For real use, run it under its own service account
  (`python pass_service.py --path ... --config ... --allow <gate uid/SID>`) and use
  `RemotePassAuthority.connect(path, identity)`; the OS then checks both ends (v2.6.1).
- Every consequential action needs your signature, every time. Safe, but you are the bottleneck;
  standing approvals per tool are a possible later step, deliberately not built.
- `witness_store_s3.py` makes receipts undeletable. Since core v2.7.0 the witness logic and key can run
  off-host too (`witness_service.py` there, `witness_client.RemoteWitness` here), and public mode refuses
  any witness that could sign from this process. Not yet run on a second real machine.
- Since core v2.7.1 the authority writes used approvals to disk when its config has `state_path` (the Guardian
  sets one for `authority='remote'`). Run your own `pass_service.py` with one too, in a folder only the
  authority's account can write; without it a restart forgets which approvals were used.
- v0.4.0 tests ran against a test-only stand-in for core `fortress`/`evidence`, and Docker was
  not available in the build environment. Run the full suite on your PC against your real core.
