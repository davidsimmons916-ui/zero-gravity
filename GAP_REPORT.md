# Gap test report: v2.7.0 attacked, v2.7.1 fixed

2026-12-23. 500 attack cases against Zero Gravity v2.7.0, written to break it rather than to confirm it.
Every case states one rule; a case that fails is a gap. The cases now run with the normal suite.

## Result

| | v2.7.0 as shipped | v2.7.1 |
|---|---|---|
| Held | 468 | 484 |
| **Failed (a gap)** | **15, from 9 causes** | **0** |
| Marked: stated limit | 11 | 11 |
| Marked: open gap, not fixed | 5 | 5 |
| Could not run (uses a setting added in v2.7.1) | 1 | 0 |
| Total | 500 | 500 |

**On Windows 11 (2026-12-23, v2.7.1 to v2.7.3, with Docker running and with it closed):** 483 hold, 0 fail, the same 16 marked, and
1 case cannot run (a symlink case in part 4; creating symlinks needs Developer Mode or an administrator shell).

## Where the 500 went

| | Family | Rule | Cases | Gaps found |
|---|---|---|---|---|
| A | Hostile requests to the witness | Never raises, never signs for a caller it cannot verify, never says ok to a malformed request, history unchanged | 128 | 2 |
| B | Hostile answers to the host | The host gets exactly what the real witness said, or an error. Nothing else | 96 | 0 |
| G | Who may do what | Known key, right role, kept log, right mode. Everything else changes nothing | 48 | 0 |
| C | Rewriting history | Any edit to something the witness signed fails verification, whatever the attacker does next | 102 | 0 |
| D | Receipts | Only receipts the pinned witness signed count; a store that was interfered with is refused | 10 | 1 |
| E | Hostile HTTP | Nothing but a signed request gets a 200; nothing holds the service past its deadline | 26 | 0 |
| F | The wire going up and down at random | Never more unwitnessed actions than the bound; nothing happens while refusing; recovers alone | 16 | 0 |
| H | A challenge session with the wire cut at each step | Never raises, never loses evidence, costs players and budget nothing | 9 | 2 |
| P | Passes | Works once, for exactly one request, while its key is trusted | 17 | 0 |
| Q | Owner approvals | A consequential action runs only on the owner's signature for that request, once | 12 | 1 |
| S | Sandbox command line | Fully locked down, or not built at all | 14 | 1 |
| T | Honeytokens | A planted secret in anything leaving is noticed | 10 | 1 |
| M | Decoy room | Refuses to exist unflagged; serves only synthetic content; its trail can be trusted | 8 | (2 open) |
| R | Hostile resources | A refusal, never an exception, never the content | 4 | 1 |

Of the 102 history cases, 96 edit something the witness had signed: three logs, a witness in-process and off-host,
four kinds of edit (change, delete, insert, swap) at three positions, plus cutting the log short and editing
between two witnessed heads, each followed by the attacker carrying on and getting the new head witnessed. All 96
held. With the v2.7.0 fix removed, 56 of them fail. The other 6 edit the unwitnessed tail, which is the stated limit.

## The 9 causes, all fixed in v2.7.1

| # | What | Where it came from | How bad |
|---|---|---|---|
| 1 | With an off-host witness, every start refused during an outage was still charged to the monthly budget and to the player's hourly limit. Cutting the wire could pause the challenge for the month | v2.7.0 | Medium |
| 2 | Every refused start wrote its own ledger record. Anyone who kept knocking could grow the ledger without limit | before v2.7.0 | Medium |
| 3 | The authority kept used approvals in memory only. After a restart inside an approval's 5 minutes it accepted the same approval again (needs a subverted gate as well) | before v2.7.0 | Medium to low |
| 4 | Bait containing a quote or a backslash was missed whenever it sat inside a dict or list. Today's bait has neither | before v2.7.0 | Low, latent |
| 5 | Sandbox settings were pasted into option strings unchecked; `scratch_mb='64m,exec'` would have undone `noexec`. Operator setting, not agent input | before v2.7.0 | Low |
| 6 | A resource name over 128 characters raised an uncaught error with the in-process authority instead of a refusal | before v2.7.0 | Low |
| 7 | The witness accepted `true` as protocol version 1 | v2.7.0 | Low |
| 8 | A request whose operation was a list got an internal error instead of a clean refusal | v2.7.0 | Low |
| 9 | A genuinely signed witness answer planted in the receipt store stopped a rebuild with the wrong error. It was refused either way | v2.7.0 | Low |

Also hardened, though no case could make it fail: "is this approval still pending" and "mark it approved" are
now one step under a lock, and a contained player's refused start is no longer charged.

## Open gaps, not fixed (both in the decoy room, both wait for the Maze)

- **The "looks like a real secret" check knows four phrases.** A string marked `DECOY:` that carries a real key in
  another format (OpenSSH or EC private key, cloud access key id, a GitHub token) is served. The guarantee rests on
  the caller passing only generated content. The module's own description now says so. (4 cases)
- **The decoy's trail is not witnessed.** A host admin can rewrite it and recompute the chain. (1 case)

## Stated limits (by design, and the tests pin them so they cannot move unnoticed)

- **A witness protects only what it has received.** Records written after the last witnessed head can be
  rewritten. The pipeline bounds how many that can be. (6 cases)
- **Honeytokens are matched as exact text.** A leak that has been base64'd, hex'd, reversed, spaced out or split
  is not noticed. No current tool can transform a secret; one that could would need its own answer. (5 cases)

## Do the tests have teeth?

Each protection was removed from the final code in turn, and the gap test re-run:

| Protection removed | Cases that then fail |
|---|---|
| Check every witnessed head | 56 |
| An answer must name the request it answers | 3 |
| Role check at the witness | 8 |
| Bound on unwitnessed actions | 16 |
| Ledger keys pinned at the witness | 1 |

## What this did not test

- **Windows.** Nothing in v2.7.x has run there yet.
- **A real container escape.** The sandbox cases check the command that is built, not Docker or gVisor themselves.
- **The model.** Whether a model can be talked into something is not the question Zero Gravity asks.
- **Two real machines, load, or the open internet.**
- **The cryptography itself**, and the three older local services (covered by `security_tests/test_platform.py`).
- **Anyone else's imagination.** These 500 cases were written by the same author as the code they attack. They
  find what that author can think of. They are a floor, not a substitute for an outside tester.
