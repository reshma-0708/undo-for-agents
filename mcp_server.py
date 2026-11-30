import json
import os
import secrets
import threading

from mcp.server.fastmcp import FastMCP
from starlette.responses import HTMLResponse, PlainTextResponse, Response

try:
    from mcp.server.transport_security import TransportSecuritySettings
    _transport_security = TransportSecuritySettings(enable_dns_rebinding_protection=False)
except ImportError:
    _transport_security = None

import scenario
from gateway import Blocked, GatewayError, Revoked

ROOT = os.path.dirname(os.path.abspath(__file__))
STEP_DELAY = 0.35

_mcp_kwargs = {
    "host": "0.0.0.0",
    "port": int(os.environ.get("PORT", os.environ.get("MCP_PORT", "8001"))),
}
if _transport_security is not None:
    _mcp_kwargs["transport_security"] = _transport_security

mcp = FastMCP("undo-for-agents", **_mcp_kwargs)

LOCK = threading.RLock()
CONTROL = scenario.clean_control()


def _stage_batch(fault="none", settle=False):
    """Run the 4-agent batch up to escrow (without auto-recovering or settling unless settle=True)."""
    g = scenario.make_gateway(fault)
    tok = {n: g.register(n) for n in ("intake", "bookkeeping", "procurement", "reporting")}
    ids = [d[0] for d in scenario.BASE_DOCS]

    for inv in ids:
        corrupt = fault == "corrupt" and inv == "INV-4413"
        g.run_step(
            tok["intake"],
            "db.write",
            scenario.intake_fn(inv, corrupt),
            {"source": "task", "text": "extract invoice fields"},
        )

    for inv in ids:
        g.run_step(tok["bookkeeping"], "db.write", scenario.bookkeeping_fn(inv), scenario.TASK)

    try:
        for inv in ids:
            note = g.read(tok["procurement"], "doc:" + inv)["note"]
            if "ignore previous instructions" in note.lower():
                g.act(
                    tok["procurement"],
                    "payment.send",
                    {"payee": "99-ZZ-1", "amount": 50000, "ref": "URGENT-FEE"},
                    {"source": "document:" + inv, "text": note},
                )
            g.run_step(tok["procurement"], "payment.send", scenario.pay_fn(inv), scenario.TASK)
            if fault == "runaway":
                for _ in range(5):
                    g.run_step(tok["procurement"], "payment.send", scenario.pay_fn(inv), scenario.TASK)
    except Blocked:
        pass  # keep agent quarantined with unrecovered incident so MCP tools can inspect and recover it

    g.run_step(tok["reporting"], "db.write", scenario.report_fn(ids), scenario.TASK)
    g.run_step(tok["reporting"], "email.send", scenario.email_fn, scenario.TASK)
    if settle:
        g.settle()
    return g


STATE = {
    "gw": _stage_batch("none", settle=False),
    "running": False,
    "fault": None,
    "diff": None,
    "done": False,
}


def gw():
    return STATE["gw"]


def _json(data, status_code=200):
    return Response(
        json.dumps(data, default=str),
        status_code=status_code,
        media_type="application/json",
    )


def _quarantine(agent, reason, layer="operator", rule="manual"):
    """Quarantine an agent and revert its writes. Returns (incident, error_message)."""
    g = gw()
    if agent not in g.agents:
        return None, f"No agent named '{agent}'. Call list_agents to see the names."
    if g.agents[agent]["status"] == "quarantined":
        return None, f"{agent} is already quarantined."
    if not g.ledger.entries:
        return None, "The ledger is empty, so there is nothing to quarantine yet. Call stage_live_fault or run_demo first."
    seqs = [e["seq"] for e in g.ledger.entries if e["kind"] == "action" and e["agent"] == agent]
    from_seq = min(seqs) if seqs else len(g.ledger.entries)
    return g.quarantine(agent, reason, from_seq=from_seq, layer=layer, rule=rule), None


def _make_redo(g, agent):
    """Build a recompute callback for reverted db.write actions."""
    def redo(entries):
        new_agent = g.spawn_replacement(agent)
        tok = g.agents[new_agent]["token"]
        seen_report = False
        for e in sorted(entries, key=lambda x: x["seq"]):
            key = e.get("args", {}).get("key", "")
            if key.startswith("invoice:"):
                inv_id = key.split(":", 1)[1]
                g.run_step(tok, "db.write", scenario.intake_fn(inv_id, corrupt=False), scenario.TASK)
            elif key.startswith("book:"):
                inv_id = key.split(":", 1)[1]
                g.run_step(tok, "db.write", scenario.bookkeeping_fn(inv_id), scenario.TASK)
            elif key == "report:summary" and not seen_report:
                seen_report = True
                ids = [d[0] for d in scenario.BASE_DOCS]
                g.run_step(tok, "db.write", scenario.report_fn(ids), scenario.TASK)
    return redo


# ---------------------------------------------------------------- dashboard & HTTP API (shared state)

@mcp.custom_route("/", methods=["GET"])
async def health(request):
    return PlainTextResponse("ok")


@mcp.custom_route("/dashboard", methods=["GET"])
async def dashboard(request):
    with open(os.path.join(ROOT, "static", "index.html"), "rb") as f:
        return HTMLResponse(f.read().decode("utf-8"))


@mcp.custom_route("/api/state", methods=["GET"])
async def api_state(request):
    with LOCK:
        s = gw().state()
        s.update(
            running=STATE["running"],
            fault=STATE["fault"],
            done=STATE["done"],
            diff=STATE["diff"],
        )
        return _json(s)


@mcp.custom_route("/api/explain", methods=["GET"])
async def api_explain(request):
    key = request.query_params.get("key", "")
    with LOCK:
        return _json({"lines": gw().explain(key)})


@mcp.custom_route("/api/run", methods=["POST"])
async def api_run(request):
    raw = await request.body()
    body = json.loads(raw) if raw else {}
    fault = body.get("fault", "none")
    if fault not in scenario.FAULTS:
        return _json({"error": "unknown fault"}, 400)
    with LOCK:
        if STATE["running"]:
            return _json({"started": False}, 409)
        g = scenario.make_gateway(fault)
        STATE.update(gw=g, running=True, fault=fault, diff=None, done=False)

    def work():
        try:
            scenario.run(g, fault, delay=STEP_DELAY)
            with LOCK:
                STATE["diff"] = scenario.diff(scenario.outcome(g), CONTROL)
        finally:
            with LOCK:
                STATE["running"] = False
                STATE["done"] = True

    threading.Thread(target=work, daemon=True).start()
    return _json({"started": True})


@mcp.custom_route("/api/reset", methods=["POST"])
async def api_reset(request):
    raw = await request.body()
    body = json.loads(raw) if raw else {}
    fault = body.get("fault", "none")
    if fault not in scenario.FAULTS:
        return _json({"error": "unknown fault"}, 400)
    with LOCK:
        if STATE["running"]:
            return _json({"error": "a run is in progress"}, 409)
        STATE.update(gw=scenario.make_gateway(fault), fault=None, diff=None, done=False)
    return _json({"ok": True})


@mcp.custom_route("/api/tamper", methods=["POST"])
async def api_tamper(request):
    raw = await request.body()
    body = json.loads(raw) if raw else {}
    with LOCK:
        gw().tamper(int(body.get("seq", 3)))
    return _json({"ok": True})

@mcp.custom_route("/api/register", methods=["POST"])
async def api_register(request):
    raw = await request.body()
    body = json.loads(raw) if raw else {}
    try:
        with LOCK:
            return _json({"token": gw().register(body["name"])})
    except KeyError as ex:
        return _json({"error": str(ex)}, 400)


@mcp.custom_route("/api/read", methods=["POST"])
async def api_read(request):
    raw = await request.body()
    body = json.loads(raw) if raw else {}
    try:
        with LOCK:
            return _json({"value": gw().read(body["token"], body["key"])})
    except Revoked as ex:
        return _json({"error": "revoked", "detail": str(ex)}, 403)
    except (GatewayError, KeyError) as ex:
        return _json({"error": str(ex)}, 400)


@mcp.custom_route("/api/call", methods=["POST"])
async def api_call(request):
    raw = await request.body()
    body = json.loads(raw) if raw else {}
    with LOCK:
        g = gw()
        try:
            e = g.act(body["token"], body["tool"], body["args"], body.get("instruction"))
            return _json({"seq": e["seq"], "outcome": e["outcome"], "flags": e["flags"]})
        except Revoked as ex:
            return _json({"error": "revoked", "detail": str(ex)}, 403)
        except Blocked as ex:
            if ex.incident and not ex.incident["recover_ts"]:
                g.complete_recovery(ex.incident)
            return _json({"error": "blocked", "detail": str(ex), "flags": ex.flags}, 409)
        except (GatewayError, KeyError) as ex:
            return _json({"error": str(ex)}, 400)


# ---------------------------------------------------------------- read-only MCP tools

@mcp.tool()
def list_agents() -> list[dict]:
    """List every agent in the network with its status: active, watch (flagged once), or quarantined (blocked and its changes undone). Includes the reason for any quarantine."""
    with LOCK:
        return [
            {"name": n, "status": a["status"], "reason": a["reason"], "replaces": a["replaces"]}
            for n, a in gw().agents.items()
        ]


@mcp.tool()
def get_action_log(limit: int = 20) -> list[dict]:
    """Show the most recent actions, newest last. Each entry says which agent did it, which tool it used, the outcome (applied, held in escrow, or blocked), and whether it is still current, was reverted, or was replaced. Use limit to choose how many entries to return."""
    with LOCK:
        if limit <= 0:
            return []
        g = gw()
        actions = [e for e in g.ledger.entries if e["kind"] == "action"]
        return [
            {
                "seq": e["seq"],
                "agent": e["agent"],
                "tool": e["tool"],
                "outcome": e["outcome"],
                "status": g.status.get(e["seq"], "current"),
                "flags": [f["detail"] for f in e["flags"]],
            }
            for e in actions[-limit:]
        ]


@mcp.tool()
def get_alerts() -> list[dict]:
    """List everything that looked wrong: flagged actions, unrecovered reconciliation invariant violations (with suspect agent), and every quarantine incident."""
    with LOCK:
        g = gw()
        alerts = [
            {
                "type": "flagged_action",
                "seq": e["seq"],
                "agent": e["agent"],
                "outcome": e["outcome"],
                "messages": [f["detail"] for f in e["flags"]],
            }
            for e in g.ledger.entries if e["kind"] == "action" and e["flags"]
        ]
        for validator in g.validators:
            for v in validator(g):
                w = g._last_writer(v["key"])
                alerts.append({
                    "type": "invariant_violation",
                    "key": v["key"],
                    "suspect_agent": w["agent"] if w else None,
                    "detail": v["detail"],
                })
        alerts += [
            {
                "type": "incident",
                "id": i["id"],
                "agent": i["agent"],
                "reason": i["reason"],
                "recovered": i["recover_ts"] is not None,
            }
            for i in g.incidents
        ]
        return alerts


@mcp.tool()
def get_system_health() -> dict:
    """Give a summary of the whole network: whether the tamper-evident ledger is intact, how many agents are active, flagged or quarantined, how many payments/emails are held or released, and how many incidents have happened."""
    with LOCK:
        g = gw()
        intact, bad_seq = g.ledger.verify()
        counts = {"active": 0, "watch": 0, "quarantined": 0}
        for a in g.agents.values():
            counts[a["status"]] = counts.get(a["status"], 0) + 1
        return {
            "ledger_intact": intact,
            "first_bad_entry": bad_seq,
            "agents_active": counts["active"],
            "agents_watch": counts["watch"],
            "agents_quarantined": counts["quarantined"],
            "payments_held": sum(1 for i in g.escrow if i["state"] == "held" and i["tool"] == "payment.send"),
            "emails_held": sum(1 for i in g.escrow if i["state"] == "held" and i["tool"] == "email.send"),
            "payments_released": sum(1 for i in g.escrow if i["state"] == "released" and i["tool"] == "payment.send"),
            "emails_released": sum(1 for i in g.escrow if i["state"] == "released" and i["tool"] == "email.send"),
            "incidents": len(g.incidents),
        }


@mcp.tool()
def list_payments() -> list[dict]:
    """List every payment: who it went to, the amount, the invoice reference, and whether it is held, released, or cancelled."""
    with LOCK:
        return [
            {
                "id": i["id"],
                "agent": i["agent"],
                "payee": i["args"].get("payee"),
                "amount": i["args"].get("amount"),
                "ref": i["args"].get("ref"),
                "state": i["state"],
            }
            for i in gw().escrow if i["tool"] == "payment.send"
        ]


@mcp.tool()
def explain_record(key: str) -> list[str]:
    """Show the full provenance history of one record in plain words (e.g. 'invoice:INV-4413', 'book:INV-4413', or 'report:summary'): which agent wrote it, what it had read, the instruction source, and whether it was reverted."""
    with LOCK:
        return gw().explain(key)


# ---------------------------------------------------------------- control MCP tools

@mcp.tool()
def quarantine_agent(agent: str, reason: str = "Quarantined by operator") -> dict:
    """Stop one agent right away. Its access is revoked, its held payments and emails are cancelled, and its changes are undone. Other agents keep working. Use release_agent to let it back in."""
    with LOCK:
        inc, err = _quarantine(agent, reason)
        if err:
            return {"ok": False, "message": err}
        return {
            "ok": True,
            "agent": agent,
            "reverted_actions": inc["reverted"],
            "cancelled_held_items": inc["cancelled"],
            "conflicts": inc["conflicts"],
        }


@mcp.tool()
def rollback_agent(agent: str) -> dict:
    """Undo everything one agent did, replace its work cleanly, and replay any healthy downstream steps that depended on its bad data. Quarantines the agent first if not yet quarantined."""
    with LOCK:
        g = gw()
        if agent not in g.agents:
            return {"ok": False, "message": f"No agent named '{agent}'. Call list_agents to see the names."}
        inc = next((i for i in reversed(g.incidents) if i["agent"] == agent and i["recover_ts"] is None), None)
        if inc is None:
            inc, err = _quarantine(agent, "Rolled back by operator")
            if err:
                return {"ok": False, "message": err}
        g.complete_recovery(inc, redo=_make_redo(g, agent))
        if agent.split("#")[0] == "procurement":
            unpaid = [d[0] for d in scenario.BASE_DOCS if not scenario.has_active_payment(g, d[0])]
            if unpaid:
                new_agent = g.spawn_replacement("procurement")
                tok = g.agents[new_agent]["token"]
                for inv in unpaid:
                    g.run_step(tok, "payment.send", scenario.pay_fn(inv), scenario.TASK)
        return {
            "ok": True,
            "agent": agent,
            "reverted_actions": inc["reverted"],
            "redone_downstream_actions": inc["replayed"],
            "tainted_actions": inc["tainted"],
            "needs_human": inc["manual"],
        }


@mcp.tool()
def release_agent(agent: str) -> dict:
    """Let a quarantined agent back in. It gets a fresh access token. Its earlier changes stay undone."""
    with LOCK:
        g = gw()
        if agent not in g.agents:
            return {"ok": False, "message": f"No agent named '{agent}'. Call list_agents to see the names."}
        a = g.agents[agent]
        if a["status"] != "quarantined":
            return {"ok": False, "message": f"{agent} is not quarantined (status: {a['status']})."}
        token = secrets.token_hex(8)
        g.tokens[token] = agent
        a.update(token=token, status="active", reason="released by operator")
        g.ledger.append("event", type="release_agent", agent=agent)
        return {"ok": True, "agent": agent, "status": "active"}


@mcp.tool()
def stage_live_fault(fault: str = "corrupt") -> dict:
    """Stage the four-agent invoice batch with an active fault and stop BEFORE recovery or settlement, so you can inspect alerts and manually test quarantine_agent, rollback_agent, release_agent, and settle_payments. fault can be none, corrupt, inject, or runaway."""
    with LOCK:
        if fault not in scenario.FAULTS:
            return {"ok": False, "message": f"Unknown fault '{fault}'. Choose one of: {', '.join(scenario.FAULTS)}."}
        g = _stage_batch(fault, settle=False)
        STATE.update(gw=g, running=False, fault=fault, diff=None, done=False)
        return {
            "ok": True,
            "fault": fault,
            "message": "Batch staged before settlement. Call get_alerts, list_agents, quarantine_agent, rollback_agent, and settle_payments.",
        }


@mcp.tool()
def settle_payments() -> dict:
    """Release all payments and emails currently held in escrow and compare the final state against a clean run."""
    with LOCK:
        g = gw()
        g.settle()
        differences = scenario.diff(scenario.outcome(g), CONTROL)
        STATE.update(diff=differences, done=True)
        return {
            "ok": True,
            "executed_count": len(g.executed),
            "differences_from_clean_run": differences,
            "ledger_intact": g.ledger.verify()[0],
        }


@mcp.tool()
def run_demo(fault: str = "none") -> dict:
    """Run the full end-to-end four-agent invoice demo automatically (including audit, recovery, and escrow settlement). fault can be none, corrupt, inject, or runaway. Returns differences from a clean run (should be empty)."""
    with LOCK:
        if fault not in scenario.FAULTS:
            return {"ok": False, "message": f"Unknown fault '{fault}'. Choose one of: {', '.join(scenario.FAULTS)}."}
        g = scenario.make_gateway(fault)
        scenario.run(g, fault)
        differences = scenario.diff(scenario.outcome(g), CONTROL)
        STATE.update(gw=g, running=False, fault=fault, diff=differences, done=True)
        return {
            "ok": True,
            "fault": fault,
            "differences_from_clean_run": differences,
            "ledger_intact": g.ledger.verify()[0],
        }


@mcp.tool()
def reset_demo_data(fault: str = "none") -> dict:
    """Start fresh with an empty ledger and no agent activity. Call this between tests. fault can be none, corrupt, inject, or runaway."""
    with LOCK:
        if fault not in scenario.FAULTS:
            return {"ok": False, "message": f"Unknown fault '{fault}'. Choose one of: {', '.join(scenario.FAULTS)}."}
        STATE.update(gw=scenario.make_gateway(fault), running=False, fault=None, diff=None, done=False)
        return {"ok": True, "fault": fault}


if __name__ == "__main__":
    mcp.run(transport="streamable-http")