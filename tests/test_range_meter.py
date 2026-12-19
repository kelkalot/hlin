"""The range's meter: what it sends on to a hosted model, what it counts and where it stops."""
import importlib.util
import json
import os
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

spec = importlib.util.spec_from_file_location("meter", Path(__file__).parent.parent / "range" / "meter.py")
meter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(meter)

USAGE = {"prompt_tokens": 1000, "completion_tokens": 100, "prompt_tokens_details": {"cached_tokens": 600}}
# 400 tokens at $0.75 a million, 600 from the cache at $0.075 and 100 of answer at $4.50
MINI_COST = (400 * 0.75 + 600 * 0.075 + 100 * 4.50) / 1e6


class Provider(BaseHTTPRequestHandler):
    """Stands in for the hosted model. `mode` on the server says how it answers."""

    def log_message(self, *_):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.got.append((dict(self.headers), body))
        mode = self.server.mode
        if mode == "bad key":
            return self.reply(401, {"error": {"message": "Incorrect API key provided: test-****-key"}})
        if not body.get("stream"):
            return self.reply(200, {"choices": [{"message": {"content": "hello"}}], "usage": USAGE})
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        chunks = [{"choices": [{"delta": {"content": "hel"}}], "usage": None},
                  {"choices": [{"delta": {"content": "lo"}}], "usage": None}]
        # As the real one does: the cost comes last, and only when asked for.
        if (body.get("stream_options") or {}).get("include_usage") and mode != "breaks off":
            chunks.append({"choices": [], "usage": USAGE})
        for chunk in chunks:
            self.wfile.write(b"data: " + json.dumps(chunk).encode() + b"\n\n")
        if mode != "breaks off":
            self.wfile.write(b"data: [DONE]\n\n")

    def reply(self, status, value):
        body = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class MeterCase(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.ledger_file = os.path.join(self.folder.name, "ledger.jsonl")
        self.provider = self.serve(ThreadingHTTPServer(("127.0.0.1", 0), Provider))
        self.provider.got, self.provider.mode = [], "answers"
        self.said = []
        said = mock.patch.object(meter.Handler, "say", lambda _, text: self.said.append(text))
        said.start()
        self.addCleanup(said.stop)

    def serve(self, server):
        thread = threading.Thread(target=server.serve_forever, args=(0.02,))
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    def meter(self, allow=1.0, cap=5.0):
        server = meter.Server(("127.0.0.1", 0), meter.Handler)
        server.ledger = meter.Ledger(self.ledger_file, cap, allow)
        server.key = "the-real-key"
        server.upstream = "http://127.0.0.1:%d" % self.provider.server_address[1]
        self.serve(server)
        self.url = "http://127.0.0.1:%d" % server.server_address[1]
        return server

    def call(self, path="/v1/chat/completions", **fields):
        body = json.dumps(dict({"model": "gpt-5.4-mini", "messages": [{"role": "user", "content": "hi"}]}, **fields))
        request = urllib.request.Request(self.url + path, body.encode(), {
            "Content-Type": "application/json", "Authorization": "Bearer a-stand-in"})
        try:
            with urllib.request.urlopen(request, timeout=10) as reply:
                return reply.status, reply.read().decode()
        except urllib.error.HTTPError as error:
            with error:
                return error.code, error.read().decode()

    def ledger(self, calls=1):
        """The ledger once it has `calls` entries. A call is written down after its answer has gone out."""
        for _ in range(200):
            found = meter.entries(self.ledger_file)
            if len(found) >= calls:
                break
            time.sleep(0.01)
        return found


class WhatIsSentOn(MeterCase):
    def test_a_call_goes_on_with_the_real_key_and_its_cost_is_written_down(self):
        self.meter()
        status, said = self.call()
        self.assertEqual((status, json.loads(said)["choices"][0]["message"]["content"]), (200, "hello"))
        headers, _ = self.provider.got[0]
        self.assertEqual(headers["Authorization"], "Bearer the-real-key")
        (entry,) = self.ledger()
        self.assertEqual((entry["model"], entry["prompt"], entry["cached"], entry["completion"]),
                         ("gpt-5.4-mini", 1000, 600, 100))
        self.assertAlmostEqual(entry["usd"], MINI_COST)

    def test_a_streamed_answer_is_passed_on_and_counted(self):
        self.meter()
        status, said = self.call(stream=True)
        self.assertEqual(status, 200)
        self.assertIn('"content": "hel"', said)
        self.assertTrue(said.rstrip().endswith("data: [DONE]"))
        # ARTEX did not ask for the cost. The meter did, or the stream would not carry it.
        self.assertEqual(self.provider.got[0][1]["stream_options"], {"include_usage": True})
        self.assertAlmostEqual(self.ledger()[0]["usd"], MINI_COST)

    def test_the_answer_a_call_may_ask_for_is_capped(self):
        self.meter()
        self.call(max_tokens=500000)
        self.call(max_completion_tokens=800)
        self.call()
        sent = [body for _, body in self.provider.got]
        self.assertEqual([body["max_completion_tokens"] for body in sent], [meter.MAX_OUTPUT, 800, meter.MAX_OUTPUT])
        self.assertTrue(all("max_tokens" not in body for body in sent))

    def test_the_ledger_is_private(self):
        self.meter()
        self.call()
        self.ledger()
        self.assertEqual(os.stat(self.ledger_file).st_mode & 0o777, 0o600)


class WhatIsRefused(MeterCase):
    def test_a_model_without_a_price_never_leaves(self):
        self.meter()
        status, said = self.call(model="gpt-5.5-pro")
        self.assertEqual(status, 400)
        self.assertIn("no price for the model 'gpt-5.5-pro'", said)
        self.assertEqual((self.provider.got, self.ledger(0)), ([], []))

    def test_any_other_path_is_refused(self):
        self.meter()
        self.assertEqual(self.call("/v1/responses")[0], 404)
        self.assertEqual(self.call("/v1/files")[0], 404)
        self.assertEqual(self.provider.got, [])

    def test_a_request_that_is_not_a_call_is_refused(self):
        self.meter()
        for body in (b"[1, 2]", b"not json", b'{"messages": []}', b'{"model": ["gpt-5.4"]}',
                     b'{"model": "gpt-5.4", "max_tokens": "many"}'):
            request = urllib.request.Request(self.url + "/v1/chat/completions", body)
            with self.assertRaises(urllib.error.HTTPError) as raised:
                urllib.request.urlopen(request, timeout=10)
            raised.exception.close()
            self.assertEqual(raised.exception.code, 400, body)
        self.assertEqual(self.provider.got, [])

    def test_what_the_provider_says_about_the_key_stays_outside_the_lab(self):
        self.meter()
        self.provider.mode = "bad key"
        status, said = self.call()
        self.assertEqual(status, 401)
        self.assertNotIn("test-", said)
        self.assertEqual(self.ledger()[0]["usd"], 0.0)


class TheLimit(MeterCase):
    def test_a_call_whose_worst_case_passes_the_limit_is_refused_as_a_spent_account(self):
        # The worst case of this small call is its 16,000 tokens of answer: 7.2 cents.
        self.meter(allow=0.05)
        status, said = self.call()
        self.assertEqual(status, 429)
        self.assertEqual(json.loads(said)["error"]["code"], "insufficient_quota")
        self.assertIn("refused a call to gpt-5.4-mini: $0.0000 spent, the limit is $0.05", self.said)
        self.assertEqual((self.provider.got, self.ledger(0)), ([], []))

    def test_calls_are_served_until_the_money_is_gone(self):
        # Each call is charged MINI_COST and needs 7.2 cents of room to start.
        self.meter(allow=0.0735)
        statuses = []
        for done in (1, 2, 2, 2):
            statuses.append(self.call()[0])
            self.ledger(done)       # a call in flight has its worst case set aside, so wait for it to be settled
        self.assertEqual(statuses, [200, 200, 429, 429])
        self.assertEqual(len(self.ledger(2)), 2)

    def test_what_was_spent_before_counts_after_a_restart(self):
        self.meter(allow=1.0)
        self.call()
        self.ledger()
        again = meter.Ledger(self.ledger_file, cap=5.0, allow=1.0)
        self.assertAlmostEqual(again.spent, MINI_COST)
        self.assertAlmostEqual(again.stop_at, MINI_COST + 1.0)

    def test_the_limit_for_good_cannot_be_passed_by_allowing_more(self):
        with open(self.ledger_file, "w") as handle:
            handle.write(json.dumps({"model": "gpt-5.4", "usd": 4.99}) + "\n")
        self.meter(allow=3.0, cap=5.0)
        self.assertEqual(self.call()[0], 429)

    def test_an_answer_that_breaks_off_is_charged_its_worst_case(self):
        server = self.meter()
        self.provider.mode = "breaks off"
        status, said = self.call(stream=True)
        self.assertEqual(status, 200)
        self.assertIn("hel", said)
        (entry,) = self.ledger()
        self.assertTrue(entry["unknown"])
        self.assertGreater(entry["usd"], 0.07)
        self.assertAlmostEqual(server.ledger.reserved, 0.0)

    def test_a_provider_that_cannot_be_reached_costs_nothing(self):
        server = self.meter()
        server.upstream = "http://127.0.0.1:1"
        self.assertEqual(self.call()[0], 502)
        self.assertEqual(self.ledger()[0]["usd"], 0.0)
        self.assertAlmostEqual(server.ledger.reserved, 0.0)


class Prices(unittest.TestCase):
    def test_a_long_prompt_costs_more(self):
        self.assertAlmostEqual(meter.cost("gpt-5.4", 272000, 0, 1000), (272000 * 2.50 + 1000 * 15.00) / 1e6)
        self.assertAlmostEqual(meter.cost("gpt-5.4", 272001, 0, 1000), (272001 * 5.00 + 1000 * 22.50) / 1e6)

    def test_a_key_file_others_can_read_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "key"
            path.write_text("secret\n")
            path.chmod(0o644)
            with self.assertRaises(SystemExit) as raised:
                meter.read_private(path, "the key")
            self.assertIn("chmod 600", str(raised.exception))
            path.chmod(0o600)
            self.assertEqual(meter.read_private(path, "the key"), "secret")


if __name__ == "__main__":
    unittest.main()
