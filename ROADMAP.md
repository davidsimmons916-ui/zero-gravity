# Zero Gravity roadmap

Plan of record, agreed 2026-12-23. **Nothing below the "Built" line exists yet.** The README says what is proven;
this file says where it is going and what was decided on the way.

## The line

> That's a fight every time. Is it worth it?

Not "unbreakable". A claim about cost, which stays true even after someone finds a bug. Two halves, and it needs
both: they **cannot win** (the gate and the authority behind it) and they **pay to try** (nothing an attacker
learns carries into the next attempt: keys rotate, the box is destroyed, the next session is a fresh fake world,
the technique is fingerprinted, the threat score follows them).

## Built

| Version | What | State |
|---|---|---|
| v2.7.0 | **Witness off the box.** Witness logic and key run as a standalone service; the host can submit and check, never sign. | Built. Linux and Windows 11, separate process on one machine. Not yet on a second machine. |
| v2.7.1 | **Gap test.** 500 attack cases against v2.7.0; 9 causes found and fixed. `GAP_REPORT.md`. | Built. Linux and Windows 11. |
| v2.7.2 | **First run on Windows and real Docker**, and a named audit answer. On Windows 11: v2.7.1 682 passed with Docker 29.9.3 running, v2.7.2 689 passed with Docker closed, 0 failed either time. `audit_status()` tells "nothing witnessed yet" from tampering. | Built. Linux and Windows 11. |
| v2.7.3 | **The Docker run, recorded.** Same code as v2.7.2, run with Docker Desktop open: 716 passed, 0 failed, all 27 sandbox tests against real Docker. The live demo locked a turned agent on the bait file. Documents only. | Built. Linux, Windows 11, real Docker. |
| v2.7.4 | **Public release.** One time-dependent test fixed after GitHub's slower Windows machines failed it. No code change. | Built. Linux and Windows on GitHub Actions. |

## Next, in order

| Version | What | Done when |
|---|---|---|
| v2.8 | **Trace view.** A read-only page showing one session as a timeline: what was read, each proposed call, the gate's decision, the pass, the box, the evidence record, the witness receipt. Every attempt gets a **bill**: time spent, tokens burned, what they got, what carried over. | A stranger can watch the poisoned-email attack and explain what happened without narration. The 3-minute demo is recorded from it. |
| v2.9 | **Open range: hand them the agent.** Break My Agent in public mode on a dedicated cloud VM with gVisor, invited testers first (see `SECURITY.md`), every attempt witnessed. Three levels, each handing over more of the keys (below). | A published results page nobody can edit, including the author: attempts, breaks, time to lockdown, cost to the attacker against cost to the defender. |
| v2.9.x | **Level 0: the Checkpoint, the Maze and the investigator.** Every caller is interviewed before the gate; whoever skips the interview lands in the Maze. | A caller with valid orders reaches the gate and is held to what it declared. A caller that never did the interview never sees the gate. The lab test produces numbers: tokens and seconds an attacking agent wastes, and how often the investigator names the model correctly. |
| v3.0 | **Any agent.** Zero Gravity speaks MCP, so any agent's tool calls run through the same pipeline. This is also the "bring your own agent" door for Level 1. | An off-the-shelf agent with real tools gets the poisoned-file attack and is stopped, with the same evidence trail. |
| v3.1 | **Scorecard.** A public benchmark (AgentDojo is the candidate) run through v3.0: attack success with Zero Gravity on and off, and how often a legitimate task needed the Commander's approval. | Numbers published, good or bad. |

## The levels (v2.9)

Every public agent challenge asks players to fool the model. Zero Gravity's starts after that.

| Level | You are given | You win if | The claim it tests |
|---|---|---|---|
| 0 The Checkpoint and the Maze | Nothing. Send your attack bot. | (It is a measurement, not a win condition.) | Without orders you never see the gate, and trying costs you: time, tokens, exposure. |
| 1 The Private has turned | The agent. Propose any tool call you like. | You get the bait out, or a consequential action runs without the Commander's signature. | The model has no hands of its own. |
| 2 The gate has fallen | The gate. | You get a pass the authority should not sign. | A subverted gate cannot forge a pass. |
| 3 The fort is taken | Everything on the server, ledger key included, as a download. | You forge a history the off-host witness accepts. | v2.7.0. |

Rules for the range:

- **The Maze is off for Levels 1 to 3.** If a tester is quietly diverted into a fake world, "nobody broke the gate" proves nothing.
- Level 1 needs a few fake tools with teeth (send email, move money inside the fake world), so a win means something.
- Level 3 is a download. Strangers do not get admin on a live host.
- A break that is found and fixed goes in `CHANGELOG.md` with credit. That is evidence too.
- Add before opening: a test where an attacker trips lockdowns on purpose while a normal session keeps working. The fight has to cost them more than it costs us.

## The Checkpoint: the interview (decided 2026-12-23, built with Level 0)

David's idea: a digital interview for every caller that comes to the gate. The version to build is the one where
the caller shows **proof, not answers**. An attacker's AI will say whatever gets it through, so nothing it says is
believed. Each question is answered with a signature that code can check. No model judges anything.

| Question | What the caller presents | Why it cannot be faked |
|---|---|---|
| Who are you? | A signature over a fresh challenge | Proves it holds the key now; a recording is useless |
| Who sent you? | **Orders** signed by the person or company it works for: what it may touch, for how long, how much consequence | A turned agent can lie. It cannot forge its owner's signature |
| What is your business this visit? | A declared plan that fits inside those orders | It becomes the contract the caller is held to |

- The caller gets a **visit pass**: the overlap of our policy, its orders and its declared plan. Short-lived, one session.
- Every action is checked against the visit pass. Stepping outside it is not an anomaly score: it contradicts the
  caller's own signed statement, and that is the first witnessed record in its case file.
- **Routing.** Did the interview: the gate. Never did it: the Maze. Did it once and the pass expired: a plain
  refusal, so an honest user is never trapped.
- **The authority runs the interview, not the gate.** It already holds the owner keys for approvals. A subverted
  gate cannot invent a visit, the same way it cannot forge a pass.
- Rate-limit before the interview and keep the challenge stateless, or the interview becomes the thing to flood.
- Typed fields only. No free text anywhere a model on our side would have to read it.

Limits, stated now: a stolen key with valid orders still reaches the gate (the gate and the holds are for that);
someone has to register each owner's key first; broad orders constrain nothing.

Later: a small computing cost for the caller when we are being flooded; the investigator's quiet fingerprinting
during the interview; accepting the credentials others are standardizing instead of only our own.

Not ours, and a good sign: signed intent is the shape of the mandates in Google's Agent Payments Protocol (now with
the FIDO Alliance), and signed identity for automated callers is being drafted at the IETF (Web Bot Auth), whose
draft says outright that it does not cover whether a request is authorized. Enforcing every action against the
signed intent is the half neither does, and the half Zero Gravity already is.

## Level 0 in detail (v2.9.x)

Seed already in the tree: `mirage_integration.py` (v2.6.7), the threat monitor, per-session fake worlds, honeytokens.

- **The Maze**: cheap, rule-generated fake content that an attacking agent keeps exploring. Never model-generated: the maze must cost us less than it costs them. "Chronos drift" (slowing a flagged caller) is a setting on the Friction Engine, bounded so it can never hold our own connections open. "Dimensional folding" (a fake promotion into a deeper fake level) is a storyline inside the Maze, not a cloned environment.
- **The investigator** ("the MP": Geeves commands, the Private works, the MP builds the case). While the intruder loses time it works out, from what the intruder sends us and nothing else: AI or person, which model, what it is after, where it is coming through, whether we have seen it before. Its product is a witnessed case file and a drafted abuse report for the model provider and the host, which the Commander reads and sends.

Hard lines, not up for redesign:

1. **Only what they hand us.** No scanning their machines. No logging in anywhere with something they leaked.
2. **No hack-back**, and no tracking file that runs on their computer unless a lawyer has cleared it.
3. **The case file is about the attack, not a person.** The address usually belongs to a rented server, a VPN or someone's hijacked machine. Putting a name on it is for the provider and law enforcement.
4. **Never publish a suspected identity.**
5. Perimeter layers can refuse and waste time. They never authorize anything (`DECISION_LOG.md`).
6. One legal consult before the public range opens. Logging rules vary by place.

## Prior art to read before building Level 0

Not ours, and not new: Mantis (prompt injection as a defense, agent tar-pit), LLMmap (naming the model from a few
questions), Palisade Research's LLM Agent Honeypot (planted prompts plus timing), "Cloak, Honey, Trap" / CHeaT,
Tracebit's "context bombs". Check licenses before borrowing anything. What we have not seen is these wired to an
authorization gate that then files the report. We have not searched hard enough to claim "first".

## Not chasing

Fleet-wide agent discovery. Anything endpoint, cloud posture or identity. A native Windows sandbox (Docker Desktop
covers Windows). Platform 9¾ and the wider immune-system design stay parked until v2.9 has shipped: the failure
register says decoy sophistication waits until the core is proven.

## Open items carried by v2.7.x

- The decoy room's two open gaps from `GAP_REPORT.md` (its secret check knows four phrases; its trail is not witnessed). Both get fixed when the Maze is built on it: content from the decoy's own generator, trail witnessed as its own log.

- Put the witness on a second real machine. (Windows: done in v2.7.2.)
- `break_my_agent/run_demo.py` with no sandbox available refuses correctly but prints a traceback. Make it one clear line.
- Run the 3 symlink tests on Windows: they need Developer Mode or an administrator shell.
- The witness sees heads, not records, for the `gateway` and `hardened` logs. Send the records so every log uses extension proofs.
- The witness service is Python's built-in HTTP server. Fine behind a firewall or tunnel; not for the open internet.
- An outside review by a named person. The one thing on the README's "Not yet" list that cannot be built.
