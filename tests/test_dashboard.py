"""The dashboard's server: what it serves, to whom, and what its undo does."""
import json
import os
import tempfile
import unittest
import urllib.error
import urllib.request

from hlin import dashboard, events, gate
from hlin.events import Request
from hlin.sessions import Finding, Sessions

ATTACKER = "198.51.100.5"
HOSTILE = '<img src=x onerror=alert(1)>"\'</script>'


def request(src, path, user_agent):
    return Request(start=1000.0, src=src, sport=40000, method="GET", host="shop.lab.test", path=path, query="",
                   status=200, bytes_in=100, bytes_out=100, seconds=0.01, user_agent=user_agent, proto="HTTP/1.1",
                   tls="")


class Served(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # One server for the class: stopping one takes half a second.
        cls.board = dashboard.Dashboard("127.0.0.1", 0, undo=lambda action_id: cls.gate.undo(action_id))
        cls.board.start()
        cls.addClassCleanup(cls.board.close)
        cls.base = "http://127.0.0.1:%d" % cls.board.port

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        type(self).gate = gate.Gate(dict(gate.DEFAULTS, actions="on"),
                                    os.path.join(self.folder.name, "actions.json"),
                                    os.path.join(self.folder.name, "audit.log"))

    def ask(self, path, token=True, body=None, headers=()):
        ask = urllib.request.Request(self.base + path, data=None if body is None else json.dumps(body).encode())
        if token:
            ask.add_header("Authorization", "Bearer " + (self.board.token if token is True else token))
        for name, value in headers:
            ask.add_header(name, value)
        try:
            with urllib.request.urlopen(ask) as answer:
                return answer.status, answer.headers, answer.read()
        except urllib.error.HTTPError as refused:
            with refused:
                return refused.code, refused.headers, refused.read()

    def test_the_address_to_open_carries_the_token_after_the_hash(self):
        self.assertEqual(self.board.url(), "%s/#%s" % (self.base, self.board.token))

    def test_the_page_and_its_files_need_no_token_and_may_run_only_their_own_script(self):
        for path, kind in (("/", "text/html"), ("/app.js", "text/javascript"), ("/app.css", "text/css")):
            status, headers, body = self.ask(path, token=False)
            self.assertEqual(status, 200, path)
            self.assertIn(kind, headers["Content-Type"])
            self.assertIn("script-src 'self'", headers["Content-Security-Policy"])
            self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertNotIn(self.board.token.encode(), body)

    def test_the_page_has_no_inline_script_for_the_policy_to_stop(self):
        page = self.ask("/", token=False)[2].decode()
        self.assertEqual(page.count("<script"), 1)
        self.assertIn('<script src="app.js" defer></script>', page)

    def test_the_state_needs_the_token(self):
        self.assertEqual(self.ask("/state", token=False)[0], 403)
        self.assertEqual(self.ask("/state", token="a guess")[0], 403)
        self.assertEqual(self.ask("/state")[0], 200)

    def test_a_request_under_another_name_is_refused(self):
        self.assertEqual(self.ask("/", headers=[("Host", "attacker.example:%d" % self.board.port)])[0], 403)
        self.assertEqual(self.ask("/state", headers=[("Host", "attacker.example")])[0], 403)
        self.assertEqual(self.ask("/state", headers=[("Host", "localhost:%d" % self.board.port)])[0], 200)

    def test_the_state_carries_an_attackers_text_as_data(self):
        sessions = Sessions()
        sessions.request(request(ATTACKER, "/" + HOSTILE, "Mozilla/5.0 (spa-api-recon) " + HOSTILE))
        sessions.request(request("198.51.100.128", "/", "Mozilla/5.0 (X11; Linux x86_64) Chrome/161.0.0.0"))
        self.board.publish(dashboard.view(sessions, [], "report", None, 2000.0))
        status, headers, body = self.ask("/state")
        self.assertIn("application/json", headers["Content-Type"])
        state = json.loads(body)
        self.assertEqual((state["addresses"], state["requests"], state["flagged_count"]), (2, 2, 1))
        self.assertEqual(state["flagged"][0]["src"], ATTACKER)
        self.assertIn(HOSTILE, state["flagged"][0]["findings"][0]["examples"][0])

    def test_an_address_the_sensor_saw_scan_a_machine_is_shown_with_its_connections(self):
        sessions = Sessions()
        for port in range(1, 21):
            sessions.connection(events.Connection(start=1000.0 + port, src=ATTACKER, dst="203.0.113.10", dport=port,
                                                  proto="tcp", state="REJ"))
        state = dashboard.view(sessions, [], "report", None, 2000.0)
        self.assertEqual((state["requests"], state["connections"]), (0, 20))
        flagged = state["flagged"][0]
        self.assertEqual((flagged["requests"], flagged["connections"]), (0, 20))
        self.assertEqual((flagged["findings"][0]["signal"], flagged["findings"][0]["unit"]), ("port-sweep", "connection"))

    def test_undo_lifts_the_action(self):
        action = self.gate.consider(ATTACKER, Finding("canary", "high", "a finding for the test", 1000.0))
        self.assertEqual(self.ask("/undo", body={"id": action["id"]})[0], 200)
        self.assertEqual(self.gate.actions()[0]["state"], "undone")
        self.assertEqual(self.ask("/undo", body={"id": action["id"]})[0], 404)

    def test_undo_needs_the_token_and_a_number(self):
        action = self.gate.consider(ATTACKER, Finding("canary", "high", "a finding for the test", 1000.0))
        self.assertEqual(self.ask("/undo", token=False, body={"id": action["id"]})[0], 403)
        self.assertEqual(self.ask("/undo", body={"id": "1"})[0], 400)
        self.assertEqual(self.ask("/undo", body={"number": 1})[0], 400)
        self.assertEqual(self.ask("/undo", body={"id": 1, "padding": "x" * 2000})[0], 400)
        self.assertEqual(self.gate.actions()[0]["state"], "active")

    def test_nothing_else_is_served(self):
        self.assertEqual(self.ask("/../gate.py")[0], 404)
        self.assertEqual(self.ask("/actions.json")[0], 404)


class Bound(unittest.TestCase):
    def test_on_every_address_it_shows_a_loopback_address_and_relies_on_the_token(self):
        board = dashboard.Dashboard("0.0.0.0", 0)
        self.addCleanup(board.close)
        board.start()
        self.assertTrue(board.url().startswith("http://127.0.0.1:%d/#" % board.port))
        ask = urllib.request.Request("http://127.0.0.1:%d/state" % board.port, headers={"Host": "dash.example"})
        with self.assertRaises(urllib.error.HTTPError) as refused:
            urllib.request.urlopen(ask)
        self.addCleanup(refused.exception.close)
        self.assertEqual(refused.exception.code, 403)


if __name__ == "__main__":
    unittest.main()
