"""A small dashboard served by the watcher: who is flagged, what was done about it, what the agent did, and an
undo button.

The page shows text an attacker chose, such as paths and User-Agents, and
what a model wrote after reading such text. Its undo button changes what
the proxy does. So:

- It listens on the loopback address unless told otherwise.
- The state and the undo need a token, which is made at start and printed as
  part of the address to open. It sits after the "#", which a browser keeps to
  itself, and the page sends it in a header. A page on another site cannot
  send that header, so it cannot press undo for you.
- A request has to name this server in its Host header, which stops a hostile
  site from reaching the dashboard by pointing its own name at 127.0.0.1.
- The page's script puts every value on the page as text, never as HTML, and
  the page may run no script but its own.
"""
import collections
import hmac
import json
import os
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import modules as checks

WEB = Path(__file__).parent / "web"
FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
}
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                               "base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}
LOOPBACK = ("127.0.0.1", "localhost", "::1")
ANY_ADDRESS = ("0.0.0.0", "::", "")
FLAGGED_SHOWN = 200
BODY_LIMIT = 1000
TASKS_SHOWN = 20            # of the agent's tasks, the latest
REPLY_SHOWN = 3000          # characters of what the agent replied at the end of one


class Noted:
    """What the audit log says of the agent: its latest tasks, and whom each module has named.

    The log only grows, so each read takes what was added since the last.
    """

    def __init__(self, audit_file):
        self._path = audit_file
        self._at = 0
        self._finding = b'"' + checks.PREFIX.encode()
        self._left = collections.OrderedDict()      # a task's folder -> what became of the modules it left
        self.tasks = collections.deque(maxlen=TASKS_SHOWN)
        self.named = collections.defaultdict(set)   # a module's signal -> the addresses it named

    def read(self):
        try:
            size = os.path.getsize(self._path)
            if size < self._at:         # another file under the old name: read from its start
                self.__init__(self._path)
            if size == self._at:
                return
            with open(self._path, "rb") as handle:
                handle.seek(self._at)
                added = handle.read()
        except OSError:
            return
        # A line still being written is left for the next read.
        whole = added[:added.rfind(b"\n") + 1]
        self._at += len(whole)
        for line in whole.splitlines():
            if b'"investigation"' not in line and b'"module"' not in line and self._finding not in line:
                continue
            try:
                entry = json.loads(line.decode("utf-8", "replace"))
                event = entry["event"]
            except (ValueError, KeyError, TypeError):
                continue
            if event == "finding" and checks.is_signal(entry.get("signal")):
                self.named[entry["signal"]].add(entry.get("src"))
            elif event == "module":
                self._left.setdefault(entry.get("folder"), []).append(
                    {name: str(entry.get(name, "")) for name in ("name", "status", "why", "summary")})
                while len(self._left) > TASKS_SHOWN:
                    self._left.popitem(last=False)
            elif event == "investigation":
                self.tasks.append({
                    "ts": entry.get("ts"), "about": str(entry.get("about", "")), "model": str(entry.get("model", "")),
                    "status": str(entry.get("status", "")), "problem": str(entry.get("problem", "")),
                    "turns": entry.get("turns"), "seconds": entry.get("seconds"), "usd": entry.get("usd"),
                    "asks": [[str(part) for part in ask[:3]] for ask in entry.get("asks") or []
                             if isinstance(ask, list)],
                    "modules": self._left.pop(entry.get("folder"), []),
                    "draft": bool(entry.get("draft")),
                    "reply": str(entry.get("reply", ""))[:REPLY_SHOWN],
                })


def view(sessions, actions, mode, problem, now, agent=None, modules=None):
    """What the page shows, as plain data.

    `agent` is what the watcher knows of the agent, where the profile has
    one: its model, the task it is on, how many wait, why one is held back,
    and its latest tasks from Noted. `modules` are the installed modules,
    each with its name, what it looks for, how many addresses it has named
    and what the playbook does about one.
    """
    flagged = [s for s in sessions.by_src.values() if s.findings]
    flagged.sort(key=lambda s: max(f.first for f in s.findings.values()), reverse=True)
    return {
        "now": now,
        "mode": mode,           # "report", "shadow" or "on"
        "problem": problem,
        "addresses": len(sessions.by_src),
        "requests": sum(s.requests for s in sessions.by_src.values()),
        "connections": sum(s.connections for s in sessions.by_src.values()),
        "flagged_count": len(flagged),
        "flagged": [{
            "src": s.src,
            "requests": s.requests,
            "connections": s.connections,
            "first": s.first,
            "last": s.last,
            "findings": [{
                "signal": f.signal,
                "confidence": f.confidence,
                "summary": f.summary,
                "first": f.first,
                "count": f.count,
                "unit": f.unit,
                "examples": list(f.examples),
            } for f in sorted(s.findings.values(), key=lambda f: f.first)],
        } for s in flagged[:FLAGGED_SHOWN]],
        "actions": sorted(actions, key=lambda a: a["id"], reverse=True),
        "agent": agent,
        "modules": modules,
    }


class Dashboard:
    def __init__(self, host, port, undo=None):
        """`undo` is called with an action's id and returns the action, or None if there was none to undo."""
        self.token = secrets.token_urlsafe(24)
        self._undo = undo
        self._state = b"{}"
        self._server = ThreadingHTTPServer((host, port), self._handler())
        self._server.daemon_threads = True
        self.host = host
        self.port = self._server.server_address[1]
        if host in ANY_ADDRESS:
            self._names = None      # reachable under any name; the token is the only check
        else:
            names = LOOPBACK if host in LOOPBACK else (host,)
            self._names = {"%s:%d" % ("[%s]" % n if ":" in n else n, self.port) for n in names}

    def url(self):
        shown = "127.0.0.1" if self.host in ANY_ADDRESS else self.host
        return "http://%s:%d/#%s" % ("[%s]" % shown if ":" in shown else shown, self.port, self.token)

    def publish(self, state):
        self._state = json.dumps(state).encode()

    def start(self):
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def close(self):
        self._server.shutdown()
        self._server.server_close()

    def _handler(board):
        class Handler(BaseHTTPRequestHandler):
            server_version = "hlin"
            sys_version = ""

            def log_message(self, *args):
                pass

            def reply(self, status, body, content_type="application/json"):
                if not isinstance(body, bytes):
                    body = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                for name, value in HEADERS.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(body)

            def named_us(self):
                if board._names is None or self.headers.get("Host", "") in board._names:
                    return True
                self.reply(403, {"error": "this server is not known by that name"})
                return False

            def has_token(self):
                given = self.headers.get("Authorization", "")
                if hmac.compare_digest(given.encode(), ("Bearer " + board.token).encode()):
                    return True
                self.reply(403, {"error": "open the address the watch command printed; it carries the token"})
                return False

            def do_GET(self):
                if not self.named_us():
                    return
                path = self.path.split("?", 1)[0]
                if path in FILES:
                    name, content_type = FILES[path]
                    self.reply(200, (WEB / name).read_bytes(), content_type)
                elif path == "/state":
                    if self.has_token():
                        self.reply(200, board._state)
                else:
                    self.reply(404, {"error": "nothing here"})

            def do_POST(self):
                if not self.named_us() or not self.has_token():
                    return
                if self.path != "/undo" or board._undo is None:
                    self.reply(404, {"error": "nothing here"})
                    return
                try:
                    length = int(self.headers.get("Content-Length", ""))
                    if not 0 < length <= BODY_LIMIT:
                        raise ValueError
                    action_id = json.loads(self.rfile.read(length))["id"]
                    if not isinstance(action_id, int) or isinstance(action_id, bool):
                        raise ValueError
                except (ValueError, KeyError, TypeError):
                    self.reply(400, {"error": 'send {"id": <the action\'s number>}'})
                    return
                try:
                    action = board._undo(action_id)
                except (OSError, ValueError) as error:
                    self.reply(500, {"error": str(error)})
                    return
                if action is None:
                    self.reply(404, {"error": "no open action has that number"})
                else:
                    self.reply(200, {"undone": action["id"]})

        return Handler
