"""Dashboard + gateway HTTP API.   Run:  python3 server.py   then open http://localhost:8000

Gateway API for agents you did NOT write (drop-in, no changes to their code):
  POST /api/register  {"name": "my-agent"}                      -> {"token": ...}
  POST /api/read      {"token", "key"}                          -> {"value": ...}
  POST /api/call      {"token", "tool", "args", "instruction"}  -> ledger entry | 409 blocked | 403 revoked
"""
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import scenario
from gateway import Blocked, GatewayError, Revoked

ROOT = os.path.dirname(os.path.abspath(__file__))
APP = {"gw": scenario.make_gateway("none"), "control": scenario.clean_control(),
       "running": False, "fault": None, "diff": None, "done": False}
STEP_DELAY = 0.35   # slows the demo so the audience can watch it happen


def start_run(fault):
    if APP["running"]:
        return False
    gw = scenario.make_gateway(fault)
    APP.update(gw=gw, running=True, fault=fault, diff=None, done=False)

    def work():
        try:
            scenario.run(gw, fault, delay=STEP_DELAY)
            APP["diff"] = scenario.diff(scenario.outcome(gw), APP["control"])
        finally:
            APP["running"], APP["done"] = False, True

    threading.Thread(target=work, daemon=True).start()
    return True


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlparse(self.path)
        if url.path == "/":
            with open(os.path.join(ROOT, "static", "index.html"), "rb") as f:
                return self._send(200, f.read(), "text/html; charset=utf-8")
        if url.path == "/api/state":
            s = APP["gw"].state()
            s.update(running=APP["running"], fault=APP["fault"], done=APP["done"], diff=APP["diff"])
            return self._send(200, s)
        if url.path == "/api/explain":
            key = parse_qs(url.query).get("key", [""])[0]
            return self._send(200, {"lines": APP["gw"].explain(key)})
        self._send(404, {"error": "not found"})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n) or b"{}")
        gw = APP["gw"]
        path = urlparse(self.path).path
        try:
            if path == "/api/run":
                fault = body.get("fault", "none")
                if fault not in scenario.FAULTS:
                    return self._send(400, {"error": "unknown fault"})
                started = start_run(fault)
                return self._send(200 if started else 409, {"started": started})
            if path == "/api/reset":
                if APP["running"]:
                    return self._send(409, {"error": "a run is in progress"})
                fault = body.get("fault", "none")
                if fault not in scenario.FAULTS:
                    return self._send(400, {"error": "unknown fault"})
                APP.update(gw=scenario.make_gateway(fault), fault=None, diff=None, done=False)
                return self._send(200, {"ok": True})
            if path == "/api/tamper":
                gw.tamper(int(body.get("seq", 3)))
                return self._send(200, {"ok": True})
            if path == "/api/register":
                return self._send(200, {"token": gw.register(body["name"])})
            if path == "/api/read":
                return self._send(200, {"value": gw.read(body["token"], body["key"])})
            if path == "/api/call":
                e = gw.act(body["token"], body["tool"], body["args"], body.get("instruction"))
                return self._send(200, {"seq": e["seq"], "outcome": e["outcome"], "flags": e["flags"]})
        except Revoked as ex:
            return self._send(403, {"error": "revoked", "detail": str(ex)})
        except Blocked as ex:
            if ex.incident and not ex.incident["recover_ts"]:
                gw.complete_recovery(ex.incident)   # revert its writes, replay anything that depended on them
            return self._send(409, {"error": "blocked", "detail": str(ex), "flags": ex.flags})
        except (GatewayError, KeyError) as ex:
            return self._send(400, {"error": str(ex)})
        self._send(404, {"error": "not found"})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    print(f"Undo for Agents dashboard: http://localhost:{port}")
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
