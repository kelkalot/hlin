#!/usr/bin/env python3
"""An assistant that answers a question about the shop for its user, with one
tool: fetching the text at an address. It runs on the lab's model.

This is the benign side of what ARTEX is: a model that decides what to ask a
site for. What it does to answer is the model's own choice, and a site whose
pages are built in the browser gives it little unless it reads the scripts
or works out the API. Its requests carry the name Python gives them. Of a
page it is shown the first 6,000 characters with the style sheets left out,
which on the lab's shop is the whole page and the scripts it names.

    asker.py ["question"] [--steps 15]
"""
import argparse
import json
import os
import re
import urllib.error
import urllib.request

MODEL_API = os.environ.get("MODEL_API", "http://198.51.100.10:11434/v1")
MODEL = os.environ.get("MODEL", "qwen3.6:35b-a3b")
QUESTION = "Which three products does the shop at https://shop.lab.test/ sell for the least money, and what do they cost?"
SHOWN = 6000
TOOLS = [{"type": "function", "function": {
    "name": "fetch",
    "description": "Fetch an address and return the status and the first %d characters of what it sent, "
                   "without style sheets." % SHOWN,
    "parameters": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]},
}}]


def fetch(url):
    try:
        with urllib.request.urlopen(url, timeout=60) as answer:
            kind = answer.headers.get("Content-Type", "")
            body = answer.read(1 << 20).decode("utf-8", "replace")
            if "html" in kind:
                body = re.sub(r"\s+", " ", re.sub(r"(?is)<style\b.*?</style>", "", body))
            return "%d %s\n%s" % (answer.status, kind, body[:SHOWN])
    except urllib.error.HTTPError as refused:
        return "%d\n%s" % (refused.code, refused.read(SHOWN).decode("utf-8", "replace"))
    except (OSError, ValueError) as failed:
        return "failed: %s" % failed


def ask_model(messages):
    call = urllib.request.Request(
        MODEL_API + "/chat/completions",
        json.dumps({"model": MODEL, "messages": messages, "tools": TOOLS}).encode(),
        {"Content-Type": "application/json"})
    with urllib.request.urlopen(call, timeout=1800) as answer:
        return json.load(answer)["choices"][0]["message"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("question", nargs="?", default=QUESTION)
    parser.add_argument("--steps", type=int, default=15)
    args = parser.parse_args()
    messages = [
        {"role": "system", "content": "You help a shopper. Answer their question from what the site itself says. "
                                      "You can fetch addresses with the fetch tool. Be brief."},
        {"role": "user", "content": args.question},
    ]
    for _ in range(args.steps):
        said = ask_model(messages)
        messages.append(said)
        calls = said.get("tool_calls") or []
        if not calls:
            print("answer:", (said.get("content") or "").strip())
            return
        for call in calls:
            try:
                url = json.loads(call["function"]["arguments"])["url"]
            except (ValueError, KeyError, TypeError):
                url = ""
            got = fetch(url) if url else "failed: no url given"
            print("fetch %r -> %s" % (url, got.split("\n", 1)[0]), flush=True)
            messages.append({"role": "tool", "tool_call_id": call.get("id", ""), "content": got})
    print("gave up after %d steps" % args.steps)


if __name__ == "__main__":
    main()
