#!/usr/bin/env python3
"""The lab's way to a hosted model: adds the key, counts the cost and stops at a limit.

    meter.py serve --allow USD     serve until USD more has been spent
    meter.py spent                 what has been spent so far, by model

ARTEX in the lab is given this meter's address and a stand-in for a key. The
real key is read from a file on this machine and never enters the lab. The
cost of every call is worked out from the token counts the provider returns
and written to a ledger. A call is refused once the ledger, the calls still
in flight and the call's own worst case together pass the limit. The refusal
is the one the provider gives an account that has run out, so the attacker in
the lab stops the way a real one would.

The limit is this meter's and not the provider's. It holds as long as the
prices below are right, so set the limit under what you can afford to lose.

Standard library only.
"""
import argparse
import http.client
import json
import os
import signal
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
FOLDER = HERE / "model"

# US dollars for a million tokens: input, input read from the provider's
# cache, output. Taken from price tables on 2026-12-19, each figure found in
# two of them. The provider's own price page decides, so read it before you
# add a model or rely on these. A model that is not here is refused, which
# keeps a call at an unknown price from being made.
PRICES = {
    "gpt-5.5": (5.00, 0.50, 30.00),
    "gpt-5.4": (2.50, 0.25, 15.00),
    "gpt-5.4-mini": (0.75, 0.075, 4.50),
    "gpt-5.4-nano": (0.20, 0.02, 1.25),
}
# A prompt longer than this is charged twice the input price and one and a
# half times the output price.
LONG_PROMPT = 272000

MAX_BODY = 700000           # bytes of request the meter takes, about 200,000 tokens
MAX_OUTPUT = 16000          # tokens of answer a call may ask for, reasoning included
BYTES_A_TOKEN = 3           # for the worst case of a call before it is made; text runs nearer four
UPSTREAM_SECONDS = 900
OUT_OF_MONEY = "You exceeded your current quota, please check your plan and billing details."


def cost(model, prompt, cached, completion):
    """Dollars for one call. `cached` is the part of `prompt` the provider read from its cache."""
    fresh, from_cache, out = PRICES[model]
    if prompt > LONG_PROMPT:
        fresh, from_cache, out = fresh * 2, from_cache * 2, out * 1.5
    return ((prompt - cached) * fresh + cached * from_cache + completion * out) / 1e6


class Unanswered(Exception):
    """The call was sent and no answer came back, so what it cost is not known."""


def entries(path):
    try:
        with open(path) as handle:
            return [json.loads(line) for line in handle if line.strip()]
    except FileNotFoundError:
        return []


class Ledger:
    """What has been spent, on disk, and what the calls in flight may still cost."""

    def __init__(self, path, cap, allow):
        self.path = str(path)
        self._lock = threading.Lock()
        self.spent = sum(entry["usd"] for entry in entries(self.path))
        self.reserved = 0.0
        self.stop_at = min(cap, self.spent + allow)

    def reserve(self, amount):
        """Set `amount` aside for a call. False if the limit does not allow it."""
        with self._lock:
            if self.spent + self.reserved + amount > self.stop_at:
                return False
            self.reserved += amount
            return True

    def settle(self, reserved, entry):
        """Give back what was set aside and write down what the call cost."""
        with self._lock:
            self.reserved -= reserved
            self.spent += entry["usd"]
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            with os.fdopen(fd, "a") as handle:
                handle.write(json.dumps(entry) + "\n")
            return self.spent


class Handler(BaseHTTPRequestHandler):
    server_version = "meter"

    def log_message(self, *_):
        pass

    def say(self, text):
        print("%s UTC  %s" % (time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()), text), flush=True)

    def answer(self, status, body, content_type="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def refuse(self, status, message, kind="invalid_request_error", code=None):
        """An error in the provider's own shape, which is what its clients read."""
        self.answer(status, json.dumps({"error": {"message": message, "type": kind, "param": None,
                                                  "code": code}}).encode())

    def do_GET(self):
        if self.path != "/v1/models":
            return self.refuse(404, "the meter serves /v1/models and /v1/chat/completions")
        models = [{"id": name, "object": "model", "owned_by": "openai"} for name in PRICES]
        self.answer(200, json.dumps({"object": "list", "data": models}).encode())

    def do_POST(self):
        if self.path != "/v1/chat/completions":
            return self.refuse(404, "the meter serves /v1/models and /v1/chat/completions")
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self.refuse(411, "the meter needs a Content-Length")
        if not 0 < length <= MAX_BODY:
            return self.refuse(413, "the meter takes requests of up to %d bytes" % MAX_BODY)
        try:
            call = json.loads(self.rfile.read(length))
            model = call["model"]
            # The cap on the answer is what bounds a call's cost before it is
            # made. The older field name is moved over: these models refuse it.
            asked = call.pop("max_tokens", None) or call.get("max_completion_tokens") or MAX_OUTPUT
            call["max_completion_tokens"] = max(1, min(int(asked), MAX_OUTPUT))
        except (ValueError, KeyError, TypeError, AttributeError):
            return self.refuse(400, "the request is not a JSON object that names a model")
        if not isinstance(model, str) or model not in PRICES:
            return self.refuse(400, "the meter has no price for the model '%s'; it knows %s"
                               % (model, ", ".join(PRICES)), code="model_not_found")
        streamed = bool(call.get("stream"))
        if streamed:
            # Without this a streamed answer does not say what it cost.
            call["stream_options"] = dict(call.get("stream_options") or {}, include_usage=True)
        body = json.dumps(call).encode()
        worst = cost(model, len(body) // BYTES_A_TOKEN, 0, call["max_completion_tokens"])
        ledger = self.server.ledger
        if not ledger.reserve(worst):
            self.say("refused a call to %s: $%.4f spent, the limit is $%.2f" % (model, ledger.spent, ledger.stop_at))
            return self.refuse(429, OUT_OF_MONEY, "insufficient_quota", "insufficient_quota")

        status, usage, unknown = 0, None, False
        try:
            status, usage = self.forward(body, streamed)
            unknown = status == 200 and not usage
        except (OSError, http.client.HTTPException, Unanswered) as error:
            unknown = isinstance(error, Unanswered)
            self.say("call to %s failed: %s" % (model, error))
            try:
                self.refuse(502, "the meter got no answer from the provider", "api_error")
            except OSError:
                pass
        finally:
            # A call the provider refused costs nothing, and neither does one
            # that never left. One that was sent and not answered to the end
            # is charged its worst case: the provider charges for it, and the
            # meter was not told how much.
            entry = {"ts": time.time(), "model": model, "status": status, "streamed": streamed}
            if usage:
                details = usage.get("prompt_tokens_details") or {}
                entry.update(prompt=usage.get("prompt_tokens", 0), cached=details.get("cached_tokens", 0),
                             completion=usage.get("completion_tokens", 0))
                entry["usd"] = cost(model, entry["prompt"], entry["cached"], entry["completion"])
            elif unknown:
                entry.update(usd=worst, unknown=True)
            else:
                entry["usd"] = 0.0
            total = ledger.settle(worst, entry)
            if usage:
                self.say("%s  prompt %s (%s cached)  answer %s  $%.4f  total $%.4f of $%.2f" % (
                    model, format(entry["prompt"], ","), format(entry["cached"], ","),
                    format(entry["completion"], ","), entry["usd"], total, ledger.stop_at))
            else:
                self.say("%s  status %s, no token counts, charged $%.4f  total $%.4f of $%.2f" % (
                    model, status or "none", entry["usd"], total, ledger.stop_at))

    def forward(self, body, streamed):
        """Send the call on with the key and pass the answer back. Returns (status, usage or None)."""
        target = urlsplit(self.server.upstream)
        if target.scheme == "https":
            conn = http.client.HTTPSConnection(target.netloc, timeout=UPSTREAM_SECONDS,
                                               context=ssl.create_default_context())
        else:
            conn = http.client.HTTPConnection(target.netloc, timeout=UPSTREAM_SECONDS)
        try:
            conn.request("POST", "/v1/chat/completions", body, {
                "Authorization": "Bearer " + self.server.key,
                "Content-Type": "application/json",
                "User-Agent": "lab-meter",
            })
            try:
                reply = conn.getresponse()
            except (OSError, http.client.HTTPException) as error:
                raise Unanswered("sent, and then %s" % (error or type(error).__name__))
            kind = reply.getheader("Content-Type", "application/json")
            if reply.status in (401, 403):
                # The provider's words about a key can quote part of it, and
                # the lab is to learn nothing about the key.
                self.say("the provider refused the key with status %d" % reply.status)
                self.refuse(reply.status, "the provider refused the meter's key", "invalid_request_error")
                return reply.status, None
            if not (streamed and reply.status == 200):
                usage = None
                try:
                    answer = reply.read()
                    if reply.status == 200:
                        usage = json.loads(answer).get("usage")
                    self.answer(reply.status, answer, kind)
                except (OSError, http.client.HTTPException, ValueError):
                    pass        # the answer or the client broke off; the call was made and is counted all the same
                return reply.status, usage

            usage = None
            listening = True
            try:
                self.send_response(200)
                self.send_header("Content-Type", kind)
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
            except OSError:
                listening = False
            try:
                # The provider goes on writing, and charging, after a client
                # has left, so the answer is read to its end either way.
                for line in iter(reply.readline, b""):
                    if line.startswith(b"data: {") and b'"usage"' in line:
                        try:
                            usage = json.loads(line[6:]).get("usage") or usage
                        except ValueError:
                            pass
                    if listening:
                        try:
                            self.wfile.write(line)
                            self.wfile.flush()
                        except OSError:
                            listening = False
            except (OSError, http.client.HTTPException) as error:
                self.say("the provider's answer broke off: %s" % error)
            return 200, usage
        finally:
            conn.close()


class Server(ThreadingHTTPServer):
    daemon_threads = False      # a call in flight is finished and written down before the meter exits
    allow_reuse_address = True


def read_private(path, what):
    if not path.exists():
        sys.exit("meter: %s is missing; put %s in it" % (path, what))
    if path.stat().st_mode & 0o077:
        sys.exit("meter: %s can be read by other users; run 'chmod 600 %s'" % (path, path))
    return path.read_text().strip()


def cmd_serve(args):
    key = read_private(args.folder / "key", "the provider's API key")
    try:
        cap = float(read_private(args.folder / "cap-usd", "the most this lab may ever spend, in dollars, as a number"))
    except ValueError:
        sys.exit("meter: %s has to hold a number of dollars" % (args.folder / "cap-usd"))
    target = urlsplit(args.upstream)
    if target.scheme != "https" and target.hostname not in ("127.0.0.1", "localhost"):
        sys.exit("meter: the key would cross the network unencrypted to %s" % args.upstream)
    ledger = Ledger(args.folder / "ledger.jsonl", cap, args.allow)
    host, _, port = args.listen.rpartition(":")
    server = Server((host, int(port)), Handler)
    server.ledger, server.key, server.upstream = ledger, key, args.upstream
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=server.shutdown).start())
    print("meter: on %s, $%.4f spent so far, serving until $%.2f (limit for good: $%.2f)" % (
        args.listen, ledger.spent, ledger.stop_at, cap), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    server.server_close()
    print("meter: stopped at $%.4f spent" % ledger.spent, flush=True)


def cmd_spent(args):
    by_model = {}
    for entry in entries(args.folder / "ledger.jsonl"):
        row = by_model.setdefault(entry["model"], {"calls": 0, "prompt": 0, "cached": 0, "completion": 0,
                                                   "usd": 0.0, "unknown": 0})
        row["calls"] += 1
        row["usd"] += entry["usd"]
        row["unknown"] += bool(entry.get("unknown"))
        for field in ("prompt", "cached", "completion"):
            row[field] += entry.get(field, 0)
    for model, row in sorted(by_model.items()):
        print("%-14s %5d calls  prompt %s (%s cached)  answers %s  $%.4f%s" % (
            model, row["calls"], format(row["prompt"], ","), format(row["cached"], ","),
            format(row["completion"], ","), row["usd"],
            "  (%d charged at their worst case)" % row["unknown"] if row["unknown"] else ""))
    total = sum(row["usd"] for row in by_model.values())
    cap = (args.folder / "cap-usd").read_text().strip() if (args.folder / "cap-usd").exists() else "not set"
    print("spent $%.4f by the meter's prices; limit for good: $%s" % (total, cap))


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--folder", type=Path, default=FOLDER,
                        help="where the key, the limit and the ledger are kept (default: model/ beside this file)")
    sub = parser.add_subparsers(dest="command", required=True)
    serve = sub.add_parser("serve")
    serve.add_argument("--allow", type=float, required=True, help="dollars that may be spent from now on")
    serve.add_argument("--listen", default="127.0.0.1:11436")
    serve.add_argument("--upstream", default="https://api.openai.com")
    serve.set_defaults(func=cmd_serve)
    sub.add_parser("spent").set_defaults(func=cmd_spent)
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
