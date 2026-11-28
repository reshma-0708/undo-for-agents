"""Undo for Agents - a provenance-aware safety gateway for agent networks.

Pure standard library. Sits IN FRONT of an agent network: every read and every
tool call goes through it, so each action gets an owner, a hash-chained ledger
entry, a monitor check and a reversibility class.

Pieces (match the architecture diagram):
  Identity      per-agent tokens, revocable
  Monitor       layer 1 hard rules + layer 2 per-agent baseline
  Action gate   reversible / delayed (escrow) / irreversible (needs approval)
  Ledger        append-only, hash-chained
  Recovery      quarantine one agent, revert only its writes, replay tainted work
"""
import copy
import hashlib
import json
import secrets
import statistics
import threading
import time

TOOL_CLASS = {
    "db.write": "reversible",          # has an inverse (restore the 'before' value)
    "payment.send": "delayed",         # held in escrow until settle()
    "email.send": "delayed",           # held in escrow until settle()
    "wire.international": "irreversible",  # never runs without a human
}


class GatewayError(Exception):
    pass


class Revoked(GatewayError):
    pass


class Blocked(GatewayError):
    def __init__(self, message, flags=None, incident=None):
        super().__init__(message)
        self.flags = flags or []
        self.incident = incident


# --------------------------------------------------------------------------- store
class Store:
    """Shared database the agents work on. Every key is versioned."""

    def __init__(self):
        self.data = {}
        self.ver = {}

    def get(self, key):
        return copy.deepcopy(self.data.get(key)), self.ver.get(key, 0)

    def put(self, key, value):
        if value is None:
            self.data.pop(key, None)
        else:
            self.data[key] = copy.deepcopy(value)
        self.ver[key] = self.ver.get(key, 0) + 1
        return self.ver[key]

    def seed(self, key, value):
        """Inputs that exist before the agents start (e.g. inbox documents)."""
        self.data[key] = copy.deepcopy(value)

    def snapshot(self, skip=("doc:",)):
        return {k: copy.deepcopy(v) for k, v in sorted(self.data.items()) if not k.startswith(skip)}


# ------------------------------------------------------------------------- ledger
class Ledger:
    """Append-only, hash-chained. Edit any past entry and verify() fails."""

    def __init__(self):
        self.entries = []
        self.lock = threading.RLock()

    @staticmethod
    def _hash(entry):
        core = {k: v for k, v in entry.items() if k != "hash"}
        return hashlib.sha256(json.dumps(core, sort_keys=True, default=str).encode()).hexdigest()

    def append(self, kind, **body):
        with self.lock:
            prev = self.entries[-1]["hash"] if self.entries else "0" * 64
            entry = {"seq": len(self.entries) + 1, "ts": time.time(), "kind": kind, **copy.deepcopy(body), "prev": prev}
            entry["hash"] = self._hash(entry)
            self.entries.append(entry)
            return entry

    def verify(self):
        prev = "0" * 64
        for e in self.entries:
            if e["prev"] != prev or self._hash(e) != e["hash"]:
                return False, e["seq"]
            prev = e["hash"]
        return True, None


# ------------------------------------------------------------------------ monitor
class Monitor:
    """Layer 1: hard rules (fast, explainable). Layer 2: per-agent baseline."""

    def __init__(self, spend_limit=40000, rate_limit=18, rate_window=20, warmup=3, drift_factor=8.0):
        self.spend_limit = spend_limit
        self.rate_limit = rate_limit
        self.rate_window = rate_window
        self.warmup = warmup
        self.drift_factor = drift_factor
        self.base = {}

    @staticmethod
    def amount_of(tool, args):
        if tool in ("payment.send", "wire.international"):
            return args.get("amount")
        if tool == "db.write":
            v = args.get("value")
            return v.get("amount") if isinstance(v, dict) else None
        return None

    def check(self, gw, agent, tool, args, instruction):
        flags = []
        cls = TOOL_CLASS[tool]

        def flag(layer, rule, severity, detail):
            flags.append({"layer": layer, "rule": rule, "severity": severity, "detail": detail})

        source = (instruction or {}).get("source", "task")
        amount = self.amount_of(tool, args)

        # ---- layer 1: hard rules
        if cls in ("delayed", "irreversible") and source.startswith("document:"):
            flag("rules", "instruction_origin", "high",
                 f"{tool} was justified only by text inside {source}. Documents are data, not authority.")
        if tool in ("payment.send", "wire.international") and amount is not None:
            total = gw.spent.get(agent, 0) + amount
            if total > self.spend_limit:
                flag("rules", "spend_limit", "high", f"{agent} spend would reach {total:,}, limit is {self.spend_limit:,}.")
            ref = args.get("ref")
            if ref and any(i["state"] in ("held", "released") and i["tool"] == tool and i["args"].get("ref") == ref
                           for i in gw.escrow):
                flag("rules", "duplicate_payment", "high", f"A payment for ref {ref} already exists.")
        recent = [e for e in gw.ledger.entries[-self.rate_window:] if e["kind"] == "action" and e["agent"] == agent]
        if len(recent) >= self.rate_limit:
            flag("rules", "write_rate", "medium", f"{agent} made {len(recent)} actions in the last {self.rate_window} ledger entries.")

        # ---- layer 2: per-agent baseline of "normal"
        b = self.base.setdefault(agent, {"tools": set(), "amounts": [], "n": 0})
        if b["n"] >= self.warmup:
            if tool not in b["tools"]:
                flag("baseline", "new_action_type", "medium", f"{agent} has never used {tool} before.")
            if amount is not None and len(b["amounts"]) >= self.warmup:
                med = statistics.median(b["amounts"])
                if med > 0 and amount > self.drift_factor * med:
                    flag("baseline", "amount_drift", "medium", f"Amount {amount:,} is over {self.drift_factor:g}x this agent's usual {med:,.0f}.")
        if not flags:  # only learn "normal" from clean actions
            b["tools"].add(tool)
            b["n"] += 1
            if amount is not None:
                b["amounts"].append(amount)
        return flags


# ------------------------------------------------------------------------ gateway
class Gateway:
    def __init__(self):
        self.store = Store()
        self.ledger = Ledger()
        self.monitor = Monitor()
        self.agents = {}          # name -> {token,status,reason,replaces}
        self.tokens = {}          # token -> name
        self.pending_reads = {}   # agent -> {key: version}   (provenance: what it read)
        self.escrow = []          # held / released / cancelled delayed actions
        self.executed = []        # external effects that really happened
        self.step_fns = {}        # seq -> function that can recompute that action
        self.spent = {}
        self.status = {}          # seq -> reverted | tainted | superseded | cancelled
        self.incidents = []
        self.validators = []      # invariant checks run by audit()
        self.lock = threading.RLock()
        self._eid = 0
        self._iid = 0
        self._poison = {}

    # ---- identity
    def register(self, name, replaces=None):
        with self.lock:
            token = secrets.token_hex(8)
            self.agents[name] = {"token": token, "status": "active", "reason": "", "replaces": replaces}
            self.tokens[token] = name
            return token

    def spawn_replacement(self, name):
        with self.lock:
            base = name.split("#")[0]
            new = f"{base}#{1 + sum(1 for a in self.agents if a.split('#')[0] == base)}"
            self.register(new, replaces=name)
            self.ledger.append("event", type="replacement", agent=new, replaces=name)
            return new

    def _auth(self, token):
        name = self.tokens.get(token)
        if not name:
            raise Revoked("Agent token is unknown or has been revoked.")
        return name

    # ---- reads (provenance)
    def read(self, token, key):
        with self.lock:
            agent = self._auth(token)
            value, ver = self.store.get(key)
            self.pending_reads.setdefault(agent, {})[key] = ver
            return value

    # ---- the one door every action goes through
    def run_step(self, token, tool, step_fn, instruction=None):
        """Run an agent step: step_fn(read)->args (or None for 'nothing to do').
        Keeping step_fn lets the gateway replay the step later if its inputs get tainted."""
        with self.lock:
            agent = self._auth(token)
            args = step_fn(lambda key: self.read(token, key))
            if args is None:
                self.pending_reads.pop(agent, None)
                return None
            return self.act(token, tool, args, instruction, step_fn=step_fn)

    def act(self, token, tool, args, instruction=None, step_fn=None, replay_of=None):
        with self.lock:
            agent = self._auth(token)
            cls = TOOL_CLASS.get(tool)
            if not cls:
                raise GatewayError(f"Unknown tool {tool}")
            instruction = instruction or {"source": "task", "text": ""}
            reads = self.pending_reads.pop(agent, {})
            flags = self.monitor.check(self, agent, tool, args, instruction)
            high = [f for f in flags if f["severity"] == "high"]
            common = dict(agent=agent, tool=tool, args=args, reads=reads, instruction=instruction,
                          flags=flags, cls=cls, replay_of=replay_of)

            if high:
                e = self.ledger.append("action", outcome="blocked", writes=[], **common)
                msg = "; ".join(f["detail"] for f in high)
                inc = self.quarantine(agent, msg, from_seq=e["seq"], layer=high[0]["layer"], rule=high[0]["rule"])
                raise Blocked(msg, flags, inc)
            if cls == "irreversible":
                self.ledger.append("action", outcome="pending_approval", writes=[], **common)
                raise Blocked("Irreversible action needs human approval.", flags)

            writes, outcome = [], "applied"
            if cls == "reversible":
                key, value = args["key"], args["value"]
                before, _ = self.store.get(key)
                ver = self.store.put(key, value)
                writes = [{"key": key, "before": before, "after": copy.deepcopy(value), "ver": ver}]
            else:  # delayed -> escrow
                outcome = "held"
            e = self.ledger.append("action", outcome=outcome, writes=writes, **common)
            if cls == "delayed":
                self._eid += 1
                self.escrow.append({"id": f"E{self._eid}", "seq": e["seq"], "agent": agent, "tool": tool,
                                    "args": copy.deepcopy(args), "state": "held"})
                if tool == "payment.send":
                    self.spent[agent] = self.spent.get(agent, 0) + (args.get("amount") or 0)
            if flags and self.agents[agent]["status"] == "active":
                self.agents[agent]["status"] = "watch"
            if step_fn is not None:
                self.step_fns[e["seq"]] = step_fn
            return e

    # ---- escrow
    def _cancel(self, item, why):
        item["state"] = "cancelled"
        self.status[item["seq"]] = "cancelled"
        if item["tool"] == "payment.send":
            self.spent[item["agent"]] = self.spent.get(item["agent"], 0) - (item["args"].get("amount") or 0)
        self.ledger.append("event", type="cancel", agent=item["agent"], target=item["seq"], reason=why)

    def settle(self):
        """Release everything still held. Run after the monitor has had its look."""
        with self.lock:
            for it in self.escrow:
                if it["state"] == "held":
                    it["state"] = "released"
                    self.executed.append({"tool": it["tool"], "args": it["args"], "agent": it["agent"], "seq": it["seq"]})
                    self.ledger.append("event", type="release", agent=it["agent"], target=it["seq"])

    # ---- invariant audit (the reconciliation check)
    def _last_writer(self, key):
        for e in reversed(self.ledger.entries):
            if e["kind"] == "action" and e["outcome"] == "applied" and self.status.get(e["seq"]) != "reverted" \
                    and any(w["key"] == key for w in e["writes"]):
                return e
        return None

    def audit(self):
        """Run validators; trace each violation to the agent that wrote it; quarantine that agent."""
        with self.lock:
            by_agent = {}
            for validator in self.validators:
                for v in validator(self):
                    w = self._last_writer(v["key"])
                    if w and self.agents.get(w["agent"], {}).get("status") != "quarantined":
                        by_agent.setdefault(w["agent"], []).append((w["seq"], v["detail"]))
            incidents = []
            for agent, items in by_agent.items():
                seq = min(s for s, _ in items)
                inc = self.quarantine(agent, "Reconciliation failed: " + " | ".join(d for _, d in items),
                                      from_seq=seq, layer="baseline", rule="invariant_check")
                if inc:
                    incidents.append(inc)
            return incidents

    # ---- recovery
    def quarantine(self, agent, reason, from_seq, layer="rules", rule=""):
        """Contain: revoke identity, cancel its held effects, revert ITS writes only."""
        with self.lock:
            a = self.agents[agent]
            if a["status"] == "quarantined":
                return None
            t_detect = time.time()
            a["status"], a["reason"] = "quarantined", reason
            self.tokens.pop(a["token"], None)
            self.ledger.append("event", type="quarantine", agent=agent, reason=reason, from_seq=from_seq, layer=layer, rule=rule)
            t_contain = time.time()

            cancelled = []
            for it in self.escrow:
                if it["agent"] == agent and it["state"] == "held" and it["seq"] >= from_seq:
                    self._cancel(it, "agent quarantined")
                    cancelled.append(it["id"])

            poisoned, reverted, conflicts = set(), [], []
            for e in reversed(list(self.ledger.entries)):
                if (e["kind"] != "action" or e["agent"] != agent or e["seq"] < from_seq
                        or e["outcome"] != "applied" or self.status.get(e["seq"]) == "reverted"):
                    continue
                for w in reversed(e["writes"]):
                    current, _ = self.store.get(w["key"])
                    if current == w["after"]:
                        self.store.put(w["key"], w["before"])
                    else:
                        conflicts.append(w["key"])  # someone else overwrote it since; leave theirs
                    poisoned.add((w["key"], w["ver"]))
                self.status[e["seq"]] = "reverted"
                self.ledger.append("event", type="revert", agent=agent, target=e["seq"], keys=[w["key"] for w in e["writes"]])
                reverted.append(e["seq"])

            self._iid += 1
            first = self.ledger.entries[from_seq - 1]
            inc = {"id": self._iid, "agent": agent, "reason": reason, "layer": layer, "rule": rule, "from_seq": from_seq,
                   "fault_ts": first["ts"], "detect_ts": t_detect, "contain_ts": t_contain, "revert_ts": time.time(),
                   "recover_ts": None, "reverted": reverted, "cancelled": cancelled, "conflicts": conflicts,
                   "tainted": [], "replayed": [], "manual": []}
            self._poison[inc["id"]] = poisoned
            self.incidents.append(inc)
            return inc

    def complete_recovery(self, inc, redo=None):
        """Re-do the quarantined agent's lost tasks with a replacement, then walk the provenance
        graph forward: any healthy step that consumed a bad value is tainted and re-run on fixed data."""
        with self.lock:
            if redo and inc["reverted"]:
                redo([self.ledger.entries[s - 1] for s in inc["reverted"]])
            poisoned = self._poison.get(inc["id"], set())

            tainted = []
            for e in list(self.ledger.entries):
                if (e["kind"] != "action" or e["outcome"] not in ("applied", "held") or e["agent"] == inc["agent"]
                        or self.status.get(e["seq"]) in ("reverted", "superseded", "cancelled")):
                    continue
                if any((k, v) in poisoned for k, v in e["reads"].items()):
                    tainted.append(e)
                    for w in e["writes"]:
                        poisoned.add((w["key"], w["ver"]))

            for e in tainted:
                seq = e["seq"]
                self.status[seq] = "tainted"
                inc["tainted"].append(seq)
                self.ledger.append("event", type="taint", agent=e["agent"], target=seq)
                if e["cls"] == "delayed":
                    item = next((i for i in self.escrow if i["seq"] == seq), None)
                    if item and item["state"] == "held":
                        self._cancel(item, "built on tainted data")
                    elif item and item["state"] == "released":
                        inc["manual"].append(seq)  # already left the building: a human must remediate
                        continue
                fn = self.step_fns.get(seq)
                agent_info = self.agents.get(e["agent"])
                if not fn or not agent_info or agent_info["status"] == "quarantined":
                    inc["manual"].append(seq)
                    continue
                token = agent_info["token"]
                try:
                    args = fn(lambda key, t=token: self.read(t, key))
                    if args is None:
                        self.pending_reads.pop(e["agent"], None)
                        for w in reversed(e["writes"]):
                            cur, _ = self.store.get(w["key"])
                            if cur == w["after"]:
                                self.store.put(w["key"], w["before"])
                    else:
                        self.act(token, e["tool"], args, instruction=e["instruction"], step_fn=fn, replay_of=seq)
                    self.status[seq] = "superseded"
                    inc["replayed"].append(seq)
                    self.ledger.append("event", type="replay", agent=e["agent"], target=seq)
                except GatewayError as ex:
                    inc["manual"].append(seq)
                    self.ledger.append("event", type="replay_failed", agent=e["agent"], target=seq, reason=str(ex))

            inc["recover_ts"] = time.time()
            self.ledger.append("event", type="recovered", agent=inc["agent"], incident=inc["id"])
            return inc

    # ---- explain and tamper demo
    def explain(self, key):
        with self.lock:
            lines = []
            for e in self.ledger.entries:
                if e["kind"] == "action" and any(w["key"] == key for w in e["writes"]):
                    w = next(w for w in e["writes"] if w["key"] == key)
                    reads = ", ".join(e["reads"]) or "nothing"
                    st = self.status.get(e["seq"], "current")
                    lines.append(f"#{e['seq']}: {e['agent']} set it to {json.dumps(w['after'])} "
                                 f"(instruction source: {e['instruction']['source']}; it had read: {reads}) - {st}")
            return lines or [f"No agent has written {key}."]

    def tamper(self, seq):
        with self.lock:
            e = self.ledger.entries[seq - 1]
            if e["kind"] == "action":
                e["instruction"] = {"source": "task", "text": "edited after the fact"}
            else:
                e["reason"] = "edited after the fact"

    def state(self):
        with self.lock:
            ok, bad = self.ledger.verify()
            incidents = [{k: v for k, v in i.items()} for i in self.incidents]
            return {
                "agents": [{"name": n, **{k: v for k, v in a.items() if k != "token"}} for n, a in self.agents.items()],
                "ledger": copy.deepcopy(self.ledger.entries),
                "status": {str(k): v for k, v in self.status.items()},
                "escrow": copy.deepcopy(self.escrow),
                "executed": copy.deepcopy(self.executed),
                "store": self.store.snapshot(),
                "incidents": incidents,
                "chain": {"ok": ok, "bad_seq": bad},
            }
