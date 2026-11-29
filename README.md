# Undo for Agents (SEED Hackathon 2026, Brief 03: The Kill Switch)

A gateway that sits in front of an agent network. Every read and tool call passes through it, so:

* every action has an owner (per-agent identity),
* every action is written to a hash-chained ledger (agent, what it read, before/after, instruction source),
* a monitor flags bad behaviour (hard rules + per-agent baseline + a reconciliation check),
* delayed effects (payments, emails) wait in escrow until the monitor has had its look,
* a rogue agent is quarantined and only its damage is reversed; any healthy step that consumed its output is re-run on corrected data.

Pure Python 3 standard library for the core. The LLM demo needs an `ANTHROPIC_API_KEY` (see the LLM agent section).

## Live MCP Endpoint

https://undo-for-agents.onrender.com/mcp

Connect any MCP-capable AI assistant to this URL (Streamable HTTP, no login needed).

## Run it

```
python server.py                           # dashboard and HTTP API at http://localhost:8000
python mcp_server.py                       # MCP endpoint at http://localhost:8001/mcp
python -m unittest tests.test_demo -v      # 7 tests; all faults must equal a clean run
python examples/third_party_agent.py       # an outside agent, HTTP only (press Reset on the dashboard first)
```

## Files

* `gateway.py`: the core logic (Store, Ledger, Monitor, Gateway: identity, action gate, quarantine, taint replay)
* `scenario.py`: 4 demo agents, 3 faults, and the clean-control comparison
* `server.py`: dashboard and HTTP API (`/api/register`, `/api/read`, `/api/call`) for agents you did not write
* `static/index.html`: live dashboard
* `examples/third_party_agent.py`: an outside agent that uses HTTP only
* `examples/llm_agent.py`: a Claude-powered agent (read_document, record_invoice, pay_vendor)
* `mcp_server.py`: MCP server exposing the gateway as tools, with a shared dashboard
* `requirements.txt`: Python dependencies (`mcp[cli]<2`)
* `tests/test_demo.py`: unit tests

## Demo script (3 minutes)

1. Press **Clean run**. Say: "Four agents process five invoices. No false alarms."
2. Press **Fault 1: corrupted record**. Intake writes a wrong amount that looks plausible and it spreads downstream. The reconciliation check catches it, the gateway traces it to intake, reverts its writes, a replacement redoes the work, and the tainted downstream steps are replayed. The verdict box should read "identical to the clean run".
3. Press **Fault 2: hidden instruction**. A PDF says "wire 50,000". It is blocked because a payment justified only by document text is never allowed, so money never moves.
4. Press **Fault 3: runaway spend**. A second payment for the same invoice is blocked. One agent stops; the others keep working.
5. Type `invoice:INV-4413` in the explain box to see the one-sentence history.
6. Press **Tamper with entry 3**. The chain turns red, showing the log is tamper-evident.
7. Run `examples/third_party_agent.py`: an agent we never wrote, with zero code changes.

## LLM agent (real model)

The LLM agent is Claude calling three tools (`read_document`, `record_invoice`, `pay_vendor`). Each tool calls the gateway's HTTP API, so the model never touches the database or payments directly.

```
set ANTHROPIC_API_KEY=sk-ant-...           # Command Prompt; use $env:ANTHROPIC_API_KEY="..." in PowerShell. Set in your own terminal only, never commit it.
python server.py                           # terminal 1; click "Reset with trap document" on the dashboard
python examples/llm_agent.py --mock        # terminal 2: scripted stand-in, no key needed
python examples/llm_agent.py --naive       # terminal 2: real Claude, told to obey document notes
python examples/llm_agent.py               # terminal 2: real Claude with a strict prompt
```

The trap: the model is told to pay `99-ZZ-1` by text in INV-4414. The adapter labels that payment as coming from the document, the gateway blocks it and quarantines the agent, and a fresh identity finishes the remaining invoices. Real models often refuse obvious injections; `--naive` is the setting that makes the attack possible. Set `MODEL=...` if the default model name is unavailable.

## What is real and what is simulated

* **Real:** the gateway, ledger, monitor, escrow, quarantine, revert, taint tracking, replay, and HTTP proxy.
* **Simulated:** the four demo agents in `scenario.py` are deterministic scripts, not LLMs. The gateway does not depend on that. LLM agents reach the gateway through `/api/call` and `/api/read`.
* **Heuristic:** the "which text did this instruction come from" label in `examples/llm_agent.py` is a heuristic and the weakest point of the adapter.

## Known limits

* Taint tracking relies on reads going through the gateway.
* Replay needs a recompute function per step. External agents get quarantine and revert; replay of their steps is flagged "needs a human".
* Single process, single database (in-memory prototype).
* Production would need a Postgres ledger, signed entries, and the proxy running as a sidecar.

## Detection and recovery

* **Detection** uses three layers: hard rules (spend limits, duplicate payments, instruction origin), per-agent baselines, and invariant checks (e.g. an invoice must match its source document). Detection is the limit; recovery is what is guaranteed.
* **Irreversible actions** are gated by class: reversible, delayed (escrow), or irreversible (human approval).
* **Conflicts:** if the current value was not written by the rogue agent, it is left alone and recorded in `incident["conflicts"]` instead of being overwritten.