# Changelog

## v0.4.0 — 2026-12-01 — "Chain of Command"
Base: Upgrade Pack v0.3.0. Core files still unchanged (v2.4 merge pending; see MERGE_INTO_v2.4.md).

Added
- `pass_service.py`: pass authority in its own process, with its OWN rules (tool list, path roots,
  normalized paths, request must match, revoked sessions, pass rate, consequential -> owner approval,
  approvals single-use). Private key never leaves that process. JSON only, never pickle; HMAC handshake.
- `executor.py`: the only code that starts a box, and only with a valid pass (public key only).
  Tool code is fixed per tool; agent data goes in as one JSON argument.
- `consequence.py`: check the consequence before commit. Consequential tools are HELD with a
  plain-language preview until the Commander signs that exact request (bound to session + request
  digest, 5-minute window, single use). Holds after untrusted reads are marked TAINTED with sources.
- `save_note` tool: first consequential tool. Writes only new files in a separate `/out` mount.
- `witness_store_s3.py`: witness receipts in S3 Object Lock (COMPLIANCE), write-once via IfNoneMatch,
  SHA-256 checksums, paged listing.
- Public mode (`Guardian(public=True)`) refuses to start without: remote authority, a supplied
  off-host witness, gVisor (`runsc`) actually installed, digest-pinned image, owner keys.
- Sandbox refuses a requested runtime that docker does not have (fail closed).
- Lockdown step `revoke_at_authority`: a locked session gets no new passes at the source.
- Geeves `hold` briefing (with hijack warning when tainted); all-clear reports held actions; scoreboard `holds`.
- Agent stops at a hold and reports it; `save_note` tool spec for models.
- `run_demo.py`: `--authority remote` (default), `--brain scripted-save`, `--approve` (demo owner key).
- `tests/fake_docker.py` + `tests/test_v040.py` (32 tests).

Fixed during build (found by tests / review)
- One shared pass verifier for all sessions: per-session verifiers would have locked out every
  other player after any single lockdown rotated the key.
- Gate check returned a dict either way, so valid requests looked like refusals (test caught it).
- Demo showed "all quiet" as the last word after a tainted hold; now every briefing is printed.

Tests: 90 passed, 26 skipped (live Docker tests; run them on your PC). Built against a test-only
stand-in for Lean Core fortress/evidence; re-run against your real core before trusting the count.

## v0.3.0 — 2026-12-01 — "Geeves"
Added
- `geeves.py`: Patton-inspired commander voice. Lockdown, near-miss and all-clear briefings to the Commander; likely-source tracing (e.g. the poisoned email); Lesson + Next on every briefing; faults owned in the text.
- Every briefing's SHA-256 is written to the evidence ledger and witnessed; `verify()` catches edited text or a wrong cited alarm.
- Scoreboard (engagements, lockdowns, near misses, all-clears, enemy gains, faults).
- Public / private tone modes; public adds one good-natured line to the challenger.
- Worker agent named "the Private" (`agent.Private`, alias of GuardedAgent).

Changed
- One escalation path: every detection goes ChallengeSession.escalate -> responder decides -> Geeves briefs -> evidence ships.
- run_demo.py prints the Private's moves, Geeves's briefing and both evidence checks.

Tests: 84 passed (7 new, incl. tamper detection and a code-level check that Geeves cannot touch passes, policy, sandbox or the responder). No containers leaked.

## v0.2.0 — 2026-12-01 — "Guarded Agent"
Base: Upgrade Pack v0.1.0 + core patch 2.3.1 candidate (not yet applied to your core).

Added
- `agent.py`: model-agnostic guarded agent loop; Ollama, Anthropic and scripted brains; tool results wrapped as untrusted data; final answer scanned for secrets (leak -> lockdown, answer withheld).
- Poisoned vendor email in every fake world (indirect prompt injection demo).
- `run_demo.py` one-command demo with evidence verification.
- Measured latency: guarded action median 226 ms / p95 257 ms; lockdown 42-49 ms.

Changed
- Tripwire tuning: a tool name from ANOTHER session is still CERTAIN (stolen); a name never issued to anyone (model hallucination) is now SUSPICIOUS: tighten and deny, no lockdown.

Tests: 77 passed (9 new agent tests, incl. both real-model plugs against stand-in servers). No containers leaked.

## v0.1.0 — 2026-12-01 — "Witness & Boundary"
Base: Lean Core v2.3 (sha256 22ce312e…d095). Core files unchanged; core suite still 129 passed / 6 collection errors (archived modules, pre-existing).

Added
- Outside witness with write-once receipts and rollback / fork / rewrite / gap alarms (closes P1 audit rewriting).
- OS sandbox launcher: Docker (Windows via WSL2, Linux) or bubblewrap; fail closed (closes P0 bypass + escape).
- Passes bound to agent + human + session + exact request; single use; session revoke; key rotation.
- Per-session fake world: honeytokens, bait files, randomized tool names.
- Content guard for injection phrasing, hidden characters and secret leaks.
- Recognizer with CERTAIN / HIGH / SUSPICIOUS levels; shared learned fingerprints.
- Responder lockdown (witness first) and tighten-only adaptive policy with owner-signed loosening.
- Demo limits (rate + monthly cap), SIEM JSONL export with OWASP / ATLAS tags.
- `break_my_agent.py` end-to-end session; Dockerfile.sandbox; merge guide for v2.4.

Fixed during build (found by tests)
- Path tricks (`/w//.env`, `/w/notes/../.env`) slipped past the bait-file tripwire: paths now normalized first.
- Scratch space was root-owned: the agent could not write work files. Now owned by the box user, still noexec.
- Workspace was private to the host user: box could not read it. Now readable, still read-only.

Found, not fixed (core file): gateway evidence sink fails open in v2.3. See MERGE_INTO_v2.4.md step 4.

Tests: 68 passed (49 unit + 19 live container tests).
