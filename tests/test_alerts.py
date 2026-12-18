"""Alerts to a webhook, against a small server that stands in for Slack."""
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from anti_artex import alerts


class Receiver:
    """A webhook on this machine that keeps what it is sent."""

    def __init__(self, status=200):
        self.got = []
        receiver = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                receiver.got.append((self.headers["Content-Type"], json.loads(body)))
                self.send_response(status)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d/hook" % self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class Sending(unittest.TestCase):
    def setUp(self):
        self.receiver = Receiver()
        self.addCleanup(self.receiver.close)

    def test_lines_gathered_between_sends_go_as_one_slack_message(self):
        out = alerts.Alerts(self.receiver.url, name="edge-1")
        out.add("action 1: block 198.51.100.5")
        out.add("action 2: slow 198.51.100.6")
        out.flush()
        self.assertEqual(self.receiver.got, [("application/json", {
            "text": "anti-artex on edge-1\naction 1: block 198.51.100.5\naction 2: slow 198.51.100.6"})])

    def test_nothing_gathered_sends_nothing(self):
        alerts.Alerts(self.receiver.url).flush()
        self.assertEqual(self.receiver.got, [])

    def test_an_attackers_text_cannot_mention_the_channel_or_make_a_link(self):
        out = alerts.Alerts(self.receiver.url, name="edge-1")
        out.add("GET /<!channel>  [<https://evil.example|click here> & more]")
        out.flush()
        text = self.receiver.got[0][1]["text"]
        self.assertNotIn("<", text)
        self.assertNotIn(">", text)
        self.assertIn("&lt;!channel&gt;", text)
        self.assertIn("&amp; more", text)

    def test_a_flood_is_cut_short_and_says_so(self):
        out = alerts.Alerts(self.receiver.url, name="edge-1")
        for number in range(500):
            out.add("action %d" % number)
        out.flush()
        lines = self.receiver.got[0][1]["text"].splitlines()
        self.assertEqual(len(lines), 1 + alerts.LINES_SHOWN + 1)
        self.assertEqual(lines[-1], "and 480 more, in the audit log")

    def test_closing_sends_what_is_left(self):
        out = alerts.Alerts(self.receiver.url, name="edge-1")
        out.start()
        out.add("action 1: block 198.51.100.5")
        out.close()
        self.assertEqual(len(self.receiver.got), 1)


class Failing(unittest.TestCase):
    def test_a_webhook_that_refuses_is_a_problem_that_does_not_name_the_address(self):
        receiver = Receiver(status=403)
        self.addCleanup(receiver.close)
        out = alerts.Alerts(receiver.url)
        out.add("action 1")
        out.flush()
        self.assertIn("could not be sent", out.problem)
        self.assertNotIn("/hook", out.problem)

    def test_a_webhook_that_is_not_there_is_a_problem_and_the_next_send_clears_it(self):
        calls = []

        def send(url, payload):
            calls.append(payload)
            if len(calls) == 1:
                raise OSError("connection refused")

        out = alerts.Alerts("https://hooks.example/T000/B000/secret", send=send)
        out.add("action 1")
        out.flush()
        self.assertEqual(out.problem, "an alert could not be sent: connection refused")
        out.add("action 2")
        out.flush()
        self.assertIsNone(out.problem)
        self.assertNotIn("action 1", calls[1]["text"])

    def test_a_plain_http_address_elsewhere_is_refused(self):
        with self.assertRaises(ValueError):
            alerts.Alerts("http://hooks.example/T000/B000/secret")


if __name__ == "__main__":
    unittest.main()
