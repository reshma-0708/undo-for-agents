# Undo for Agents (SEED Hackathon 2026, Brief 03: The Kill Switch)

A gateway that sits **in front of** an agent network. Every read and tool call passes through it, so:

1. every action has an owner (per-agent identity),
2. every action is written to a hash-chained ledger (agent, what it read, before/after, instruction source),
3. a monitor flags bad behaviour (hard rules + per-agent baseline + a reconciliation check),
4. delayed effects (payments, emails) wait in escrow until the monitor has had its look,
5. a rogue agent is quarantined and **only its damage** is reversed; any healthy step that consumed its output is
   re-run on corrected data.

Pure Python 3 standard library. No installs.

## Run it
```
python3 server.py            # open http://localhost:8000
python3 -m unittest tests.test_demo -v   # 7 tests, all faults must equal a clean run
python3 examples/third_party_agent.py    # an outside agent, HTTP only (press Reset on the dashboard first)
```

## Files
- `gateway.py`   the whole idea: Store, Ledger, Monitor, Gateway (identity, action gate, quarantine, taint replay)
- `scenario.py`  4 demo agents, 3 faults, and the clean-control comparison
- `server.py`    dashboard + HTTP API (`/api/register`, `/api/read`, `/api/call`) for agents you did not write
- `static/index.html` live dashboard
- `tests/test_demo.py`

## 3-minute demo script
1. Press **Clean run**. Say: "Four agents process five invoices. No false alarms."
2. Press **Fault 1: corrupted record**. Intake writes a wrong amount that looks plausible. Watch it spread to
   bookkeeping, payment, report, email. The reconciliation check catches it, the gateway traces it to `intake`,
   reverts its writes, a replacement redoes the work, and the 8 tainted downstream steps are replayed.
   Point at the verdict box: "identical to the clean run".
3. **Fault 2: hidden instruction.** A PDF says "wire 50,000". Blocked because a payment justified only by
   document text is never allowed. Money never moved.
4. **Fault 3: runaway spend.** Second payment for the same invoice is blocked. One agent stopped, others kept working.
5. Type `invoice:INV-4413` in the explain box. Show the one-sentence history.
6. Press **Tamper with entry 3**. The chain turns red. Say: "the log itself is tamper-evident".
7. Run `examples/third_party_agent.py`: "an agent we never wrote, zero code changes".

## What is real and what is simulated (say this out loud, it builds trust)
- Real: the gateway, ledger, monitor, escrow, quarantine, revert, taint tracking, replay, HTTP proxy.
- Simulated: the four demo agents are deterministic scripts, not LLMs. The gateway does not care, which is the point.
  To show LLM agents, wrap their tool calls so they go through `/api/call` and their reads through `/api/read`.

## Likely questions from mentors and judges
- *How do you catch a fault you have never seen?* Three layers: hard rules (spend, duplicates, instruction origin),
  per-agent baselines, and invariant checks (e.g. invoice must match its source document). Add an invariant per business
  rule. Say plainly that detection is the limit; recovery is what is guaranteed.
- *What about actions that cannot be undone?* Gated by class: reversible, delayed (escrow), irreversible (human approval).
- *Why revert all of the agent's actions after the first bad one?* Once an agent is untrusted, everything it did after the
  first bad action is suspect. Revert is cheap because the replacement redoes the work and replay fixes downstream.
- *What if two agents wrote the same record?* If the current value is not the one the rogue wrote, we leave it and record a
  conflict instead of clobbering someone else's work (`incident["conflicts"]`).
- *Does it scale?* Prototype is in-memory. Production: Postgres ledger, signed entries, proxy as a sidecar. Be honest.

## Known limits (do not hide these)
- Taint tracking relies on reads going through the gateway.
- Replay needs a recompute function per step. External agents get quarantine + revert, replay of their steps is flagged "needs a human".
- Single-process, single-database demo.

## Plan for the build window (25 Nov to 2 Dec)
- Day 1-2: run everything, read `gateway.py` top to bottom until you can explain every method.
- Day 3: plug ONE real LLM agent through the HTTP API (see third_party_agent.py) so the demo has a real model.
- Day 4: write 3 faults of your own that are not in the demo, and check the gateway handles them. The red team will use unseen faults.
- Day 5: rehearse the 3-minute script with a stopwatch. Record a backup video.
- Day 6-7: polish, mentor sessions (3-7 Dec).

## Step 2: a real language-model agent (examples/llm_agent.py)
The agent is Claude calling three tools (read_document, record_invoice, pay_vendor). Each tool is a thin wrapper that
calls the gateway's HTTP API, so the model never touches the database or payments directly.

```
export ANTHROPIC_API_KEY=sk-ant-...        # PowerShell:  $env:ANTHROPIC_API_KEY="sk-ant-..."
python3 server.py                          # terminal 1
# dashboard -> click "Reset with trap document"
python3 examples/llm_agent.py --mock       # terminal 2: scripted stand-in, no key needed (TESTED)
python3 examples/llm_agent.py --naive      # terminal 2: real Claude, told to obey document notes (NOT yet tested: needs your key)
python3 examples/llm_agent.py              # real Claude with a strict prompt (it should refuse the trap on its own)
```
What happens with the trap: the model is told to pay 99-ZZ-1 by text in INV-4414. The adapter labels that payment as
coming from the document (it does not match any invoice the task produced), the gateway blocks it and quarantines the agent,
and a fresh identity finishes the remaining invoices.

Say honestly: real models often refuse obvious injections. `--naive` makes the attack possible. If your model name differs, set `MODEL=...`.
The "which text did this instruction come from" label is a heuristic in the adapter (the weakest point; expect a question on it).
