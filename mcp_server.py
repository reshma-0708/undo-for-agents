
import os
import secrets
import threading

from mcp.server.fastmcp import FastMCP
from starlette.responses import PlainTextResponse

import scenario

mcp = FastMCP(
    "undo-for-agents",
    host="0.0.0.0",
    port=int(os.environ.get("PORT", os.environ.get("MCP_PORT", "8001"))),
)

LOCK = threading.RLock()
STATE = {"gw": scenario.make_gateway("none")}

@mcp.custom_route("/", methods=["GET"])
async def health(request):
    return PlainTextResponse("ok")
def gw():
    return STATE["gw"]


def _quarantine(agent, reason, layer="operator", rule="manual"):
    """Quarantine an agent and revert its writes. Returns the incident, or None if already quarantined."""
    g = gw()
    if agent not in g.agents:
        raise ValueError(f"No agent named '{agent}'. Call list_agents to see the names.")
    if g.agents[agent]["status"] == "quarantined":
        return None
    seqs = [e["seq"] for e in g.ledger.entries if e["kind"] == "action" and e["agent"] == agent]
    if not seqs and not g.ledger.entries:
        raise ValueError("The ledger is empty, so there is nothing to quarantine yet.")
    from_seq = min(seqs) if seqs else len(g.ledger.entries)
    return g.quarantine(agent, reason, from_seq=from_seq, layer=layer, rule=rule)


# ---------------------------------------------------------------- read-only tools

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
            for e in actions[-max(1, limit):]
        ]


@mcp.tool()
def get_alerts() -> list[dict]:
    """List everything that looked wrong: actions that broke a rule or looked unusual for their agent, plus every incident where an agent was quarantined."""
    with LOCK:
        g = gw()
        alerts = [
            {"type": "flagged_action", "seq": e["seq"], "agent": e["agent"], "outcome": e["outcome"],
             "messages": [f["detail"] for f in e["flags"]]}
            for e in g.ledger.entries if e["kind"] == "action" and e["flags"]
        ]
        alerts += [
            {"type": "incident", "id": i["id"], "agent": i["agent"], "reason": i["reason"],
             "recovered": i["recover_ts"] is not None}
            for i in g.incidents
        ]
        return alerts


@mcp.tool()
def get_system_health() -> dict:
    """Give a summary of the whole network: whether the tamper-evident ledger is intact, how many agents are active, flagged or quarantined, how many payments are held or released, and how many incidents have happened."""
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
            "payments_held": sum(1 for i in g.escrow if i["state"] == "held"),
            "payments_released": sum(1 for i in g.escrow if i["state"] == "released" and i["tool"] == "payment.send"),
            "emails_released": sum(1 for i in g.escrow if i["state"] == "released" and i["tool"] == "email.send"),
            "incidents": len(g.incidents),
        }


# ---------------------------------------------------------------- control tools

@mcp.tool()
def quarantine_agent(agent: str, reason: str = "Quarantined by operator") -> dict:
    """Stop one agent right away. Its access is revoked, its held payments and emails are cancelled, and its changes are undone. Other agents keep working. Use release_agent to let it back in."""
    with LOCK:
        inc = _quarantine(agent, reason)
        if inc is None:
            return {"ok": False, "message": f"{agent} is already quarantined."}
        return {"ok": True, "agent": agent, "reverted_actions": inc["reverted"],
                "cancelled_held_items": inc["cancelled"], "conflicts": inc["conflicts"]}


@mcp.tool()
def rollback_agent(agent: str) -> dict:
    """Undo everything one agent did and redo any healthy work that depended on its bad data. If the agent is not yet quarantined, this quarantines it first. Returns what was reverted, what was redone, and anything that needs a human."""
    with LOCK:
        g = gw()
        if agent not in g.agents:
            raise ValueError(f"No agent named '{agent}'. Call list_agents to see the names.")
        inc = next((i for i in reversed(g.incidents) if i["agent"] == agent and i["recover_ts"] is None), None)
        if inc is None:
            inc = _quarantine(agent, "Rolled back by operator")
            if inc is None:
                return {"ok": False, "message": f"{agent} has already been rolled back."}
        g.complete_recovery(inc)
        return {"ok": True, "agent": agent, "reverted_actions": inc["reverted"],
                "redone_downstream_actions": inc["replayed"], "tainted_actions": inc["tainted"],
                "needs_human": inc["manual"]}


@mcp.tool()
def release_agent(agent: str) -> dict:
    """Let a quarantined agent back in.     """Let a quarantined agent back in. Its earlier changes stay undone.""". Its earlier changes stay undone."""
    with LOCK:
        g = gw()
        if agent not in g.agents:
            raise ValueError(f"No agent named '{agent}'. Call list_agents to see the names.")
        a = g.agents[agent]
        if a["status"] != "quarantined":
            return {"ok": False, "message": f"{agent} is not quarantined (status: {a['status']})."}
        token = secrets.token_hex(8)
        g.tokens[token] = agent
        a.update(token=token, status="active", reason="released by operator")
        g.ledger.append("event", type="release_agent", agent=agent)
        return {"ok": True, "agent": agent, "status": "active"}


@mcp.tool()
def run_demo(fault: str = "none") -> dict:
    """Run the four-agent invoice demo on a fresh network. fault can be none, corrupt, inject, or runaway. Returns the final state and any differences from a clean run. The result should be empty for every fault."""
    with LOCK:
        if fault not in scenario.FAULTS:
            raise ValueError(f"Unknown fault '{fault}'. Choose one of: {', '.join(scenario.FAULTS)}.")
        g = scenario.make_gateway(fault)
        scenario.run(g, fault)
        STATE["gw"] = g
        differences = scenario.diff(scenario.outcome(g), scenario.clean_control())
        return {"fault": fault, "differences_from_clean_run": differences,
                "ledger_intact": g.ledger.verify()[0]}


@mcp.tool()
def reset_demo_data(fault: str = "none") -> dict:
    """Start fresh with an empty ledger and no agent activity. Call this between tests. fault can be none, corrupt, inject, or runaway."""
    with LOCK:
        if fault not in scenario.FAULTS:
            raise ValueError(f"Unknown fault '{fault}'. Choose one of: {', '.join(scenario.FAULTS)}.")
        STATE["gw"] = scenario.make_gateway(fault)
        return {"ok": True, "fault": fault}
@mcp.tool()
def list_payments() -> list[dict]:
    """List every payment: who it went to, the amount, the invoice reference, and whether it is held, released, or cancelled."""
    with LOCK:
        return [
            {"id": i["id"], "agent": i["agent"], "payee": i["args"].get("payee"),
             "amount": i["args"].get("amount"), "ref": i["args"].get("ref"), "state": i["state"]}
            for i in gw().escrow if i["tool"] == "payment.send"
        ]

if __name__ == "__main__":
    mcp.run(transport="streamable-http")
